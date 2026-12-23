import base64
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from sqlalchemy import event, text

from app.core.clock import format_utc_iso
from app.core.config import Settings
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.passwords import hash_password
from app.main import create_app
from app.models import GENESIS_HASH, Account, AuditChainHead, User, UserRole

AS_KEY_B64 = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
SVC_KEY_B64 = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def _rsa_keypair() -> tuple[rsa.RSAPrivateKey, str]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv, pub_pem


def _sign_b64url(private_key: rsa.RSAPrivateKey, payload: bytes) -> str:
    sig = private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    return base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")


@pytest.fixture(scope="module")
def customer_keys() -> tuple[rsa.RSAPrivateKey, str]:
    return _rsa_keypair()


@pytest.fixture()
def api_env(tmp_path: Path):
    db_file = tmp_path / "api_test.sqlite"
    db_url = f"sqlite+pysqlite:///{db_file.as_posix()}"
    engine = create_db_engine(db_url)

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_conn, _record) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))

    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
        pw_hash = hash_password("synthetic-demo-pass-1")
        customer = User(
            username="alice",
            email="alice@example.test",
            password_hash=pw_hash,
            role=UserRole.CUSTOMER,
        )
        officer = User(
            username="bob",
            email="bob@example.test",
            password_hash=pw_hash,
            role=UserRole.BANK_OFFICER,
        )
        admin = User(
            username="secadmin",
            email="admin@example.test",
            password_hash=pw_hash,
            role=UserRole.SECURITY_ADMIN,
        )
        db.add_all([customer, officer, admin])
        db.flush()

        sender = Account(
            account_number="PK00HISN00000001",
            owner_id=customer.id,
            balance=Decimal("5000.00"),
        )
        recipient = Account(
            account_number="PK00HISN00000002",
            owner_id=officer.id,
            balance=Decimal("1000.00"),
        )
        db.add_all([sender, recipient])
        db.flush()
        ids = {
            "customer_id": customer.id,
            "officer_id": officer.id,
            "admin_id": admin.id,
            "sender_id": sender.id,
            "recipient_id": recipient.id,
        }

    settings = Settings(
        _env_file=None,
        environment="testing",
        database_url=db_url,
        as_ticket_key=AS_KEY_B64,
        service_ticket_key=SVC_KEY_B64,
    )
    app = create_app(settings=settings, session_factory=factory, clock=clock)
    with TestClient(app) as client:
        yield client, engine, clock, ids
    engine.dispose()


def _login_and_get_service_ticket(
    client: TestClient,
    clock: _FakeClock,
    username: str,
    nonce_prefix: str,
) -> str:
    login_resp = client.post(
        "/auth/login",
        json={"username": username, "password": "synthetic-demo-pass-1"},
    )
    assert login_resp.status_code == 200
    tgt_token = login_resp.json()["tgt_token"]

    st_resp = client.post(
        "/auth/ticket",
        json={
            "tgt_token": tgt_token,
            "service_name": "hisn-tx-gateway",
            "authenticator_timestamp": format_utc_iso(clock.current),
            "authenticator_nonce": f"{nonce_prefix}-tgs",
        },
    )
    assert st_resp.status_code == 200
    return st_resp.json()["service_token"]


def _auth_headers(service_token: str, clock: _FakeClock, nonce: str) -> dict[str, str]:
    return {
        "X-Service-Ticket": service_token,
        "X-Authenticator-Timestamp": format_utc_iso(clock.current),
        "X-Authenticator-Nonce": nonce,
    }


def test_health_endpoint_no_auth_required(api_env) -> None:
    client, _, _, _ = api_env
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_missing_forged_and_replayed_ticket_rejected(api_env) -> None:
    client, _, clock, _ = api_env

    assert client.get("/api/auth/me").status_code == 401
    assert (
        client.get("/api/auth/me", headers=_auth_headers("forged.bad.tok", clock, "n1")).status_code
        == 401
    )

    st = _login_and_get_service_ticket(client, clock, "alice", "alice-1")
    ok = client.get("/api/auth/me", headers=_auth_headers(st, clock, "gw-nonce-1"))
    assert ok.status_code == 200
    assert ok.json()["username"] == "alice"

    replay = client.get("/api/auth/me", headers=_auth_headers(st, clock, "gw-nonce-1"))
    assert replay.status_code == 401


def test_end_to_end_transfer_flow_and_audit_verification(api_env, customer_keys) -> None:
    client, _, clock, ids = api_env
    priv, pub_pem = customer_keys

    alice_st = _login_and_get_service_ticket(client, clock, "alice", "e2e-alice")
    bob_st = _login_and_get_service_ticket(client, clock, "bob", "e2e-bob")
    admin_st = _login_and_get_service_ticket(client, clock, "secadmin", "e2e-admin")

    # Register public key
    key_resp = client.post(
        "/api/keys",
        headers=_auth_headers(alice_st, clock, "k-reg-1"),
        json={"key_pem": pub_pem},
    )
    assert key_resp.status_code == 201
    key_id = key_resp.json()["id"]

    # Create draft transfer
    tx_resp = client.post(
        "/api/transactions",
        headers=_auth_headers(alice_st, clock, "tx-create-1"),
        json={
            "sender_account_id": ids["sender_id"],
            "recipient_account_id": ids["recipient_id"],
            "amount": "250.50",
        },
    )
    assert tx_resp.status_code == 201
    tx_id = tx_resp.json()["id"]
    assert tx_resp.json()["state"] == "DRAFT"

    # Issue challenge
    ch_resp = client.post(
        f"/api/transactions/{tx_id}/challenge",
        headers=_auth_headers(alice_st, clock, "tx-ch-1"),
    )
    assert ch_resp.status_code == 200
    ch = ch_resp.json()

    # Client-side RSA-PSS approval
    sig = _sign_b64url(priv, ch["canonical_payload_json"].encode("utf-8"))
    app_resp = client.post(
        f"/api/transactions/{tx_id}/approve",
        headers=_auth_headers(alice_st, clock, "tx-app-1"),
        json={"challenge_id": ch["challenge_id"], "key_id": key_id, "signature_b64": sig},
    )
    assert app_resp.status_code == 200
    assert app_resp.json()["state"] == "APPROVED"

    # Customer forbidden from executing own transfer
    denied = client.post(
        f"/api/transactions/{tx_id}/execute",
        headers=_auth_headers(alice_st, clock, "tx-exec-denied"),
    )
    assert denied.status_code == 403

    # Bank Officer executes atomically
    exec_resp = client.post(
        f"/api/transactions/{tx_id}/execute",
        headers=_auth_headers(bob_st, clock, "tx-exec-1"),
    )
    assert exec_resp.status_code == 200
    assert exec_resp.json()["executed"] is True
    assert exec_resp.json()["transaction"]["state"] == "EXECUTED"

    # Verify balances
    sender_acct = client.get(
        f"/api/accounts/{ids['sender_id']}",
        headers=_auth_headers(alice_st, clock, "acct-1"),
    )
    assert sender_acct.json()["balance"] == "4749.50"

    # Admin verifies audit chain
    verify = client.get("/api/audit/verify", headers=_auth_headers(admin_st, clock, "aud-1"))
    assert verify.status_code == 200
    assert verify.json()["is_valid"] is True

    # Customer forbidden from audit logs
    assert (
        client.get("/api/audit", headers=_auth_headers(alice_st, clock, "aud-denied")).status_code
        == 403
    )


def test_tampering_and_revoked_key_blocked_via_api(api_env, customer_keys) -> None:
    client, engine, clock, ids = api_env
    priv, pub_pem = customer_keys

    alice_st = _login_and_get_service_ticket(client, clock, "alice", "atk-alice")
    bob_st = _login_and_get_service_ticket(client, clock, "bob", "atk-bob")
    admin_st = _login_and_get_service_ticket(client, clock, "secadmin", "atk-admin")

    key_id = client.post(
        "/api/keys",
        headers=_auth_headers(alice_st, clock, "atk-k1"),
        json={"key_pem": pub_pem},
    ).json()["id"]

    # Extra state override rejected by strict schema
    bad_create = client.post(
        "/api/transactions",
        headers=_auth_headers(alice_st, clock, "atk-bad-1"),
        json={
            "sender_account_id": ids["sender_id"],
            "recipient_account_id": ids["recipient_id"],
            "amount": "10.00",
            "state": "EXECUTED",
        },
    )
    assert bad_create.status_code == 422

    # Float amount rejected by strict schema
    bad_float = client.post(
        "/api/transactions",
        headers=_auth_headers(alice_st, clock, "atk-bad-2"),
        json={
            "sender_account_id": ids["sender_id"],
            "recipient_account_id": ids["recipient_id"],
            "amount": 10.5,
        },
    )
    assert bad_float.status_code == 422

    # Tampered transaction returns 409 Conflict with REJECTED state
    tx_id = client.post(
        "/api/transactions",
        headers=_auth_headers(alice_st, clock, "atk-tx-1"),
        json={
            "sender_account_id": ids["sender_id"],
            "recipient_account_id": ids["recipient_id"],
            "amount": "100.00",
        },
    ).json()["id"]
    ch = client.post(
        f"/api/transactions/{tx_id}/challenge",
        headers=_auth_headers(alice_st, clock, "atk-ch-1"),
    ).json()
    sig = _sign_b64url(priv, ch["canonical_payload_json"].encode("utf-8"))
    client.post(
        f"/api/transactions/{tx_id}/approve",
        headers=_auth_headers(alice_st, clock, "atk-app-1"),
        json={"challenge_id": ch["challenge_id"], "key_id": key_id, "signature_b64": sig},
    )

    with engine.begin() as conn:
        conn.execute(text("UPDATE transactions SET amount = 999.00 WHERE id = :id"), {"id": tx_id})

    tamper_resp = client.post(
        f"/api/transactions/{tx_id}/execute",
        headers=_auth_headers(bob_st, clock, "atk-exec-1"),
    )
    assert tamper_resp.status_code == 409
    assert tamper_resp.json()["executed"] is False
    assert tamper_resp.json()["transaction"]["state"] == "REJECTED"

    # Key revocation blocks pending APPROVED transaction
    tx2_id = client.post(
        "/api/transactions",
        headers=_auth_headers(alice_st, clock, "atk-tx-2"),
        json={
            "sender_account_id": ids["sender_id"],
            "recipient_account_id": ids["recipient_id"],
            "amount": "50.00",
        },
    ).json()["id"]
    ch2 = client.post(
        f"/api/transactions/{tx2_id}/challenge",
        headers=_auth_headers(alice_st, clock, "atk-ch-2"),
    ).json()
    sig2 = _sign_b64url(priv, ch2["canonical_payload_json"].encode("utf-8"))
    client.post(
        f"/api/transactions/{tx2_id}/approve",
        headers=_auth_headers(alice_st, clock, "atk-app-2"),
        json={"challenge_id": ch2["challenge_id"], "key_id": key_id, "signature_b64": sig2},
    )

    rev_resp = client.post(
        f"/api/keys/{key_id}/revoke",
        headers=_auth_headers(admin_st, clock, "atk-rev-1"),
        json={"reason": "Compromised key"},
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["blocked_transaction_ids"] == [tx2_id]

    verify = client.get("/api/audit/verify", headers=_auth_headers(admin_st, clock, "atk-aud"))
    assert verify.json()["is_valid"] is True
