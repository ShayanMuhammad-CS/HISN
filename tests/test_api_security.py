"""API security, mass-assignment, cross-user access, and frontend XSS hardening tests."""

import base64
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from app.api.deps import GATEWAY_SERVICE_NAME
from app.core.clock import format_utc_iso
from app.core.config import Settings
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.passwords import hash_password
from app.main import create_app
from app.models import GENESIS_HASH, Account, AuditChainHead, User, UserRole

_AS_KEY = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
_SVC_KEY = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


def _fixed_clock() -> datetime:
    return datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)


def _setup_api_sec_env(tmp_path: Path):
    engine = create_db_engine(f"sqlite+pysqlite:///{(tmp_path / 'api_sec.sqlite').as_posix()}")

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _record) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    settings = Settings(
        _env_file=None,
        environment="testing",
        as_ticket_key=_AS_KEY,
        service_ticket_key=_SVC_KEY,
    )

    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
        pw_hash = hash_password("StrongSec@Pass2026!")
        alice = User(
            username="alice",
            email="alice@example.test",
            password_hash=pw_hash,
            role=UserRole.CUSTOMER,
        )
        charlie = User(
            username="charlie",
            email="charlie@example.test",
            password_hash=pw_hash,
            role=UserRole.CUSTOMER,
        )
        db.add_all([alice, charlie])
        db.flush()

        a1 = Account(account_number="PK00HISN40000001", owner_id=alice.id, balance=Decimal("100.00"))
        c1 = Account(
            account_number="PK00HISN40000002", owner_id=charlie.id, balance=Decimal("200.00")
        )
        db.add_all([a1, c1])
        db.flush()
        ids = {"alice_acct": a1.id, "charlie_acct": c1.id}

    app = create_app(settings=settings, session_factory=factory, clock=_fixed_clock)
    return engine, app, ids


def _login_headers(client: TestClient, username: str, nonce: str) -> dict[str, str]:
    login = client.post(
        "/auth/login", json={"username": username, "password": "StrongSec@Pass2026!"}
    )
    assert login.status_code == 200
    tgs = client.post(
        "/auth/ticket",
        json={
            "tgt_token": login.json()["tgt_token"],
            "service_name": GATEWAY_SERVICE_NAME,
            "authenticator_timestamp": format_utc_iso(_fixed_clock()),
            "authenticator_nonce": f"tgs-{nonce}",
        },
    )
    assert tgs.status_code == 200
    return {
        "X-Service-Ticket": tgs.json()["service_token"],
        "X-Authenticator-Timestamp": format_utc_iso(_fixed_clock()),
        "X-Authenticator-Nonce": f"api-{nonce}",
    }


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/auth/me"),
        ("GET", "/api/accounts"),
        ("GET", "/api/accounts/1"),
        ("GET", "/api/keys"),
        ("POST", "/api/keys"),
        ("POST", "/api/keys/1/replace"),
        ("POST", "/api/keys/1/revoke"),
        ("GET", "/api/transactions"),
        ("POST", "/api/transactions"),
        ("GET", "/api/transactions/some-id"),
        ("POST", "/api/transactions/some-id/challenge"),
        ("POST", "/api/transactions/some-id/approve"),
        ("POST", "/api/transactions/some-id/execute"),
        ("POST", "/api/transactions/some-id/reject"),
        ("GET", "/api/audit"),
        ("GET", "/api/audit/verify"),
    ],
)
def test_every_protected_endpoint_requires_authentication(
    tmp_path: Path, method: str, path: str
) -> None:
    engine, app, _ids = _setup_api_sec_env(tmp_path)
    try:
        client = TestClient(app)
        resp = client.request(method, path)
        assert resp.status_code == 401
    finally:
        engine.dispose()


def test_cross_user_account_access_and_mass_assignment_blocked(tmp_path: Path) -> None:
    engine, app, ids = _setup_api_sec_env(tmp_path)
    try:
        client = TestClient(app)
        headers = _login_headers(client, "alice", "u1")

        # Cross-user account read denied with 403
        r_cross = client.get(f"/api/accounts/{ids['charlie_acct']}", headers=headers)
        assert r_cross.status_code == 403

        # Extra unexpected field (mass-assignment attempt) rejected with 422
        r_extra = client.post(
            "/api/transactions",
            json={
                "sender_account_id": ids["alice_acct"],
                "recipient_account_id": ids["charlie_acct"],
                "amount": "10.00",
                "state": "EXECUTED",
            },
            headers={**headers, "X-Authenticator-Nonce": "api-u2"},
        )
        assert r_extra.status_code == 422
    finally:
        engine.dispose()


def test_frontend_js_prevents_dom_xss_and_clears_expired_session() -> None:
    app_js = Path("app/static/js/app.js").read_text(encoding="utf-8")
    api_js = Path("app/static/js/api.js").read_text(encoding="utf-8")

    # Zero raw innerHTML row templates (dynamic data rendered strictly via textContent/textCell).
    assert "tr.innerHTML" not in app_js
    assert "function textCell(" in app_js
    assert "td.textContent =" in app_js

    # Header-based auth (no cookie auth) and stale session cleared on 401.
    assert "if (resp.status === 401)" in api_js
    assert "clearSession();" in api_js
    assert "X-Service-Ticket" in api_js
    assert "document.cookie" not in api_js
