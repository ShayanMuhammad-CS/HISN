"""Security hardening tests for auth, Kerberos-style tickets, replay, and RBAC."""

import base64
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from app.api.deps import GATEWAY_SERVICE_NAME
from app.core.clock import format_utc_iso
from app.core.config import Settings
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.exceptions import AuthenticationError
from app.core.passwords import hash_password
from app.core.passwords import verify_password as real_verify_password
from app.main import create_app
from app.models import GENESIS_HASH, AuditChainHead, User, UserRole
from app.services.ticket_service import TicketService

_AS_KEY = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
_SVC_KEY = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def _setup_auth_env(tmp_path: Path):
    db_file = tmp_path / "auth_hardening.sqlite"
    engine = create_db_engine(f"sqlite+pysqlite:///{db_file.as_posix()}")

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _record) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    clock = _FakeClock(datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC))
    settings = Settings(
        _env_file=None,
        environment="testing",
        as_ticket_key=_AS_KEY,
        service_ticket_key=_SVC_KEY,
    )

    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
        pw_hash = hash_password("StrongDemo@Pass2026!")
        db.add_all(
            [
                User(
                    username="alice",
                    email="alice@example.test",
                    password_hash=pw_hash,
                    role=UserRole.CUSTOMER,
                    is_active=True,
                ),
                User(
                    username="inactive_user",
                    email="inactive@example.test",
                    password_hash=pw_hash,
                    role=UserRole.CUSTOMER,
                    is_active=False,
                ),
                User(
                    username="bob",
                    email="bob@example.test",
                    password_hash=pw_hash,
                    role=UserRole.BANK_OFFICER,
                    is_active=True,
                ),
                User(
                    username="secadmin",
                    email="admin@example.test",
                    password_hash=pw_hash,
                    role=UserRole.SECURITY_ADMIN,
                    is_active=True,
                ),
            ]
        )

    app = create_app(settings=settings, session_factory=factory, clock=clock)
    return engine, factory, app, clock


def _issue_service_headers(
    client: TestClient,
    username: str,
    password: str,
    clock: _FakeClock,
    nonce: str,
) -> tuple[str, dict[str, str]]:
    login_resp = client.post("/auth/login", json={"username": username, "password": password})
    assert login_resp.status_code == 200
    tgt = login_resp.json()["tgt_token"]

    tgs_resp = client.post(
        "/auth/ticket",
        json={
            "tgt_token": tgt,
            "service_name": GATEWAY_SERVICE_NAME,
            "authenticator_timestamp": format_utc_iso(clock()),
            "authenticator_nonce": f"tgs-{nonce}",
        },
    )
    assert tgs_resp.status_code == 200
    st = tgs_resp.json()["service_token"]
    headers = {
        "X-Service-Ticket": st,
        "X-Authenticator-Timestamp": format_utc_iso(clock()),
        "X-Authenticator-Nonce": f"api-{nonce}",
    }
    return tgt, headers


def test_login_equalizes_verification_and_hides_user_existence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verify_calls = 0

    def _spy_verify(password: str, encoded_hash: str) -> bool:
        nonlocal verify_calls
        verify_calls += 1
        return real_verify_password(password, encoded_hash)

    monkeypatch.setattr("app.api.auth.verify_password", _spy_verify)
    engine, _factory, app, _clock = _setup_auth_env(tmp_path)
    try:
        client = TestClient(app)

        # Unknown username
        r_unknown = client.post(
            "/auth/login",
            json={"username": "no_such_user", "password": "wrong-password"},
        )
        # Wrong password for existing user
        r_wrong_pw = client.post(
            "/auth/login",
            json={"username": "alice", "password": "wrong-password"},
        )
        # Inactive user with correct password
        r_inactive = client.post(
            "/auth/login",
            json={"username": "inactive_user", "password": "StrongDemo@Pass2026!"},
        )
        # Whitespace-only password returns 401 (never 500)
        r_blank = client.post(
            "/auth/login",
            json={"username": "alice", "password": "   "},
        )

        for resp in (r_unknown, r_wrong_pw, r_inactive, r_blank):
            assert resp.status_code == 401
            assert resp.json() == {"detail": "Invalid username or password."}

        # Argon2id ran for unknown, wrong-pw, and inactive users alike.
        assert verify_calls == 3
    finally:
        engine.dispose()


def test_tampered_ticket_and_expired_ticket_rejected(tmp_path: Path) -> None:
    engine, _factory, app, clock = _setup_auth_env(tmp_path)
    try:
        client = TestClient(app)
        _tgt, headers = _issue_service_headers(
            client, "alice", "StrongDemo@Pass2026!", clock, "n1"
        )

        # Tamper with ciphertext segment
        parts = headers["X-Service-Ticket"].split(".")
        flipped = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        tampered = {**headers, "X-Service-Ticket": f"{parts[0]}.{parts[1]}.{flipped}"}
        r_tampered = client.get("/api/auth/me", headers=tampered)
        assert r_tampered.status_code == 401

        # Advance past default 15-minute service ticket TTL
        clock.advance(timedelta(minutes=16))
        expired = {
            **headers,
            "X-Authenticator-Timestamp": format_utc_iso(clock()),
            "X-Authenticator-Nonce": "api-expired-n1",
        }
        r_expired = client.get("/api/auth/me", headers=expired)
        assert r_expired.status_code == 401
    finally:
        engine.dispose()


def test_revoked_tgt_invalidates_child_service_ticket(tmp_path: Path) -> None:
    engine, factory, app, clock = _setup_auth_env(tmp_path)
    try:
        client = TestClient(app)
        login_resp = client.post(
            "/auth/login",
            json={"username": "alice", "password": "StrongDemo@Pass2026!"},
        )
        tgt_jti = login_resp.json()["jti"]
        tgt_token = login_resp.json()["tgt_token"]

        tgs_resp = client.post(
            "/auth/ticket",
            json={
                "tgt_token": tgt_token,
                "service_name": GATEWAY_SERVICE_NAME,
                "authenticator_timestamp": format_utc_iso(clock()),
                "authenticator_nonce": "tgs-rev-1",
            },
        )
        st = tgs_resp.json()["service_token"]

        svc: TicketService = app.state.ticket_service
        with session_scope(factory) as db:
            svc.revoke_ticket(db, jti=tgt_jti)

        resp = client.get(
            "/api/auth/me",
            headers={
                "X-Service-Ticket": st,
                "X-Authenticator-Timestamp": format_utc_iso(clock()),
                "X-Authenticator-Nonce": "api-rev-1",
            },
        )
        assert resp.status_code == 401
        assert "revoked" in resp.json()["detail"].lower()
    finally:
        engine.dispose()


def test_concurrent_authenticator_nonce_consumption_allows_only_one(tmp_path: Path) -> None:
    engine, factory, app, clock = _setup_auth_env(tmp_path)
    try:
        client = TestClient(app)
        _tgt, headers = _issue_service_headers(
            client, "alice", "StrongDemo@Pass2026!", clock, "race"
        )
        svc: TicketService = app.state.ticket_service
        st = headers["X-Service-Ticket"]
        ts = clock()
        barrier = threading.Barrier(2)

        def _consume() -> str:
            barrier.wait(timeout=5)
            try:
                with session_scope(factory) as db:
                    svc.validate_service_ticket(
                        db,
                        service_token=st,
                        service_name=GATEWAY_SERVICE_NAME,
                        authenticator_timestamp=ts,
                        authenticator_nonce="shared-nonce-once",
                    )
                return "ok"
            except AuthenticationError:
                return "replayed"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: _consume(), range(2)))

        assert sorted(outcomes) == ["ok", "replayed"]
    finally:
        engine.dispose()


def test_role_escalation_attempts_denied_with_403(tmp_path: Path) -> None:
    engine, _factory, app, clock = _setup_auth_env(tmp_path)
    try:
        client = TestClient(app)
        _t1, customer_headers = _issue_service_headers(
            client, "alice", "StrongDemo@Pass2026!", clock, "cust"
        )
        _t2, officer_headers = _issue_service_headers(
            client, "bob", "StrongDemo@Pass2026!", clock, "off"
        )

        # Customer cannot verify audit chain (SECURITY_ADMIN only)
        r_cust_audit = client.get("/api/audit/verify", headers=customer_headers)
        assert r_cust_audit.status_code == 403

        # Customer cannot execute a transaction (BANK_OFFICER only)
        r_cust_exec = client.post(
            "/api/transactions/nonexistent-tx/execute",
            headers={**customer_headers, "X-Authenticator-Nonce": "api-cust-2"},
        )
        assert r_cust_exec.status_code == 403

        # Bank officer cannot revoke keys (SECURITY_ADMIN only)
        r_off_revoke = client.post(
            "/api/keys/1/revoke",
            json={"reason": "attempt escalation"},
            headers=officer_headers,
        )
        assert r_off_revoke.status_code == 403
    finally:
        engine.dispose()
