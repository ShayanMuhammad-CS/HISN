"""Additional crypto and key-management hardening tests (backend + Web Crypto contract)."""

import base64
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import event

from app.core.config import Settings
from app.core.crypto import verify_rsa_pss_signature
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.exceptions import SecurityError
from app.core.passwords import hash_password
from app.models import GENESIS_HASH, Account, AuditChainHead, User, UserRole
from app.services.audit_service import AuditService
from app.services.key_service import KeyService
from app.services.transaction_service import TransactionService

_AS_KEY = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
_SVC_KEY = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


def _fixed_clock() -> datetime:
    return datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)


def _rsa_keypair() -> tuple[rsa.RSAPrivateKey, str]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    return priv, pub_pem


def _sign_b64url(private_key: rsa.RSAPrivateKey, payload: bytes) -> str:
    sig = private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    return base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")


def _setup_env(tmp_path: Path):
    engine = create_db_engine(f"sqlite+pysqlite:///{(tmp_path / 'crypto.sqlite').as_posix()}")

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
    audit = AuditService(clock=_fixed_clock)
    key_svc = KeyService(audit_service=audit, clock=_fixed_clock)
    tx_svc = TransactionService(settings, audit_service=audit, clock=_fixed_clock)

    priv1, pub1 = _rsa_keypair()
    priv2, pub2 = _rsa_keypair()

    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
        pw_hash = hash_password("synthetic-test-pass")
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
        admin = User(
            username="secadmin",
            email="admin@example.test",
            password_hash=pw_hash,
            role=UserRole.SECURITY_ADMIN,
        )
        db.add_all([alice, charlie, admin])
        db.flush()

        sender = Account(
            account_number="PK00HISN20000001", owner_id=alice.id, balance=Decimal("1000.00")
        )
        recipient = Account(
            account_number="PK00HISN20000002", owner_id=charlie.id, balance=Decimal("0.00")
        )
        db.add_all([sender, recipient])
        db.flush()

        k_alice = key_svc.register_public_key(db, user=alice, key_pem=pub1)
        k_charlie = key_svc.register_public_key(db, user=charlie, key_pem=pub2)
        ids = {
            "alice_id": alice.id,
            "charlie_id": charlie.id,
            "admin_id": admin.id,
            "sender_id": sender.id,
            "recipient_id": recipient.id,
            "alice_key_id": k_alice.id,
            "charlie_key_id": k_charlie.id,
        }

    return engine, factory, key_svc, tx_svc, priv1, pub1, priv2, ids


def test_empty_signature_returns_false_safely() -> None:
    _priv, pub_pem = _rsa_keypair()
    assert verify_rsa_pss_signature(pub_pem, b"payload", b"") is False


def test_revoked_key_cannot_approve_new_transaction(tmp_path: Path) -> None:
    engine, factory, key_svc, tx_svc, priv1, _pub1, _priv2, ids = _setup_env(tmp_path)
    try:
        with session_scope(factory) as db:
            admin = db.get(User, ids["admin_id"])
            assert admin is not None
            key_svc.revoke_public_key(
                db, key_id=ids["alice_key_id"], actor=admin, reason="Device lost"
            )

        with session_scope(factory) as db:
            alice = db.get(User, ids["alice_id"])
            assert alice is not None
            tx = tx_svc.create_draft(
                db,
                customer=alice,
                sender_account_id=ids["sender_id"],
                recipient_account_id=ids["recipient_id"],
                amount=Decimal("50.00"),
            )
            pkg = tx_svc.issue_approval_challenge(db, customer=alice, transaction_id=tx.id)
            sig = _sign_b64url(priv1, pkg.canonical_payload)
            with pytest.raises(SecurityError, match="not active"):
                tx_svc.approve_transaction(
                    db,
                    customer=alice,
                    transaction_id=tx.id,
                    challenge_id=pkg.challenge_id,
                    key_id=ids["alice_key_id"],
                    signature_b64=sig,
                )
    finally:
        engine.dispose()


def test_customer_cannot_approve_with_another_customers_key(tmp_path: Path) -> None:
    engine, factory, _key_svc, tx_svc, _priv1, _pub1, priv2, ids = _setup_env(tmp_path)
    try:
        with session_scope(factory) as db:
            alice = db.get(User, ids["alice_id"])
            assert alice is not None
            tx = tx_svc.create_draft(
                db,
                customer=alice,
                sender_account_id=ids["sender_id"],
                recipient_account_id=ids["recipient_id"],
                amount=Decimal("25.00"),
            )
            pkg = tx_svc.issue_approval_challenge(db, customer=alice, transaction_id=tx.id)
            sig = _sign_b64url(priv2, pkg.canonical_payload)
            with pytest.raises(SecurityError, match="unowned"):
                tx_svc.approve_transaction(
                    db,
                    customer=alice,
                    transaction_id=tx.id,
                    challenge_id=pkg.challenge_id,
                    key_id=ids["charlie_key_id"],
                    signature_b64=sig,
                )
    finally:
        engine.dispose()


def test_web_crypto_signing_js_security_contract() -> None:
    js_path = Path("app/static/js/signing.js")
    source = js_path.read_text(encoding="utf-8")

    # Matches backend RSA-PSS / SHA-256 / saltLength=32 / 2048-bit parameters.
    assert 'name: "RSA-PSS"' in source
    assert "modulusLength: 2048" in source
    assert 'hash: "SHA-256"' in source
    assert "saltLength: 32" in source

    # Private keys are non-extractable and never exported.
    assert "false, // extractable: false" in source
    assert 'exportKey("spki"' in source
    assert 'exportKey("pkcs8"' not in source
    assert 'exportKey("jwk"' not in source
    assert 'exportKey("raw"' not in source

    # Defensive browser environment and IndexedDB lifecycle handling.
    assert "ensureWebCryptoSupport" in source
    assert "ensureIndexedDbSupport" in source
    assert "onblocked" in source
    assert "onabort" in source
    assert "db.close()" in source
