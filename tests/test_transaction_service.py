import base64
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import event, text
from sqlalchemy.engine import Engine

from app.core.config import Settings
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.exceptions import AuthorizationError, SecurityError
from app.models import (
    GENESIS_HASH,
    Account,
    AuditChainHead,
    Transaction,
    TransactionState,
    User,
    UserRole,
)
from app.services.audit_service import AuditService
from app.services.key_service import KeyService
from app.services.transaction_service import TransactionService


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def _rsa_keypair() -> tuple[rsa.RSAPrivateKey, bytes]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub_pem


def _sign_b64url(private_key: rsa.RSAPrivateKey, payload: bytes) -> str:
    sig = private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    return base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")


@pytest.fixture(scope="module")
def customer_keypair() -> tuple[rsa.RSAPrivateKey, bytes]:
    return _rsa_keypair()


@pytest.fixture()
def sqlite_engine() -> Engine:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_conn, _record) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
    try:
        yield engine
    finally:
        engine.dispose()


def _seed(factory, pub_pem: bytes, *, sender_balance: str = "5000.00"):
    with session_scope(factory) as db:
        customer = User(
            username="alice",
            email="alice@example.test",
            password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
            role=UserRole.CUSTOMER,
        )
        officer = User(
            username="bob",
            email="bob@example.test",
            password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
            role=UserRole.BANK_OFFICER,
        )
        admin = User(
            username="secadmin",
            email="admin@example.test",
            password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
            role=UserRole.SECURITY_ADMIN,
        )
        db.add_all([customer, officer, admin])
        db.flush()

        sender = Account(
            account_number="PK00HISN00000001",
            owner_id=customer.id,
            balance=Decimal(sender_balance),
        )
        recipient = Account(
            account_number="PK00HISN00000002",
            owner_id=officer.id,
            balance=Decimal("1000.00"),
        )
        db.add_all([sender, recipient])
        db.flush()

        key = KeyService().register_public_key(db, user=customer, key_pem=pub_pem)
        return customer.id, officer.id, admin.id, sender.id, recipient.id, key.id


def test_full_valid_transfer_lifecycle_and_audit_chain(
    sqlite_engine: Engine,
    customer_keypair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    priv, pub_pem = customer_keypair
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    audit = AuditService(clock=clock)
    tx_svc = TransactionService(Settings(_env_file=None), audit_service=audit, clock=clock)
    factory = create_session_factory(sqlite_engine)
    customer_id, officer_id, _, sender_id, recipient_id, key_id = _seed(factory, pub_pem)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        officer = db.get(User, officer_id)

        tx = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("250.50"),
        )
        assert tx.state is TransactionState.DRAFT

        pkg = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx.id)
        sig_b64 = _sign_b64url(priv, pkg.canonical_payload)

        tx_svc.approve_transaction(
            db,
            customer=customer,
            transaction_id=tx.id,
            challenge_id=pkg.challenge_id,
            key_id=key_id,
            signature_b64=sig_b64,
        )
        assert tx.state is TransactionState.APPROVED

        result = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx.id)
        assert result.executed is True
        assert result.transaction.state is TransactionState.EXECUTED

        assert db.get(Account, sender_id).balance == Decimal("4749.50")
        assert db.get(Account, recipient_id).balance == Decimal("1250.50")
        assert audit.verify_chain(db).is_valid is True

        # Re-execution attempt denied.
        replay = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx.id)
        assert replay.executed is False
        assert db.get(Account, sender_id).balance == Decimal("4749.50")


def test_tampered_amount_detected_at_execution_and_balances_unchanged(
    sqlite_engine: Engine,
    customer_keypair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    priv, pub_pem = customer_keypair
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    audit = AuditService(clock=clock)
    tx_svc = TransactionService(Settings(_env_file=None), audit_service=audit, clock=clock)
    factory = create_session_factory(sqlite_engine)
    customer_id, officer_id, _, sender_id, recipient_id, key_id = _seed(factory, pub_pem)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        tx = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("100.00"),
        )
        pkg = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx.id)
        tx_svc.approve_transaction(
            db,
            customer=customer,
            transaction_id=tx.id,
            challenge_id=pkg.challenge_id,
            key_id=key_id,
            signature_b64=_sign_b64url(priv, pkg.canonical_payload),
        )
        tx_id = tx.id

    # Direct DB tampering after approval.
    with sqlite_engine.begin() as conn:
        conn.execute(
            text("UPDATE transactions SET amount = 999.00 WHERE id = :id"),
            {"id": tx_id},
        )

    with session_scope(factory) as db:
        officer = db.get(User, officer_id)
        result = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx_id)
        assert result.executed is False
        assert result.transaction.state is TransactionState.REJECTED
        assert db.get(Account, sender_id).balance == Decimal("5000.00")
        assert db.get(Account, recipient_id).balance == Decimal("1000.00")
        assert audit.verify_chain(db).is_valid is True


def test_challenge_replay_and_invalid_signature_rejected(
    sqlite_engine: Engine,
    customer_keypair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    priv, pub_pem = customer_keypair
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    tx_svc = TransactionService(Settings(_env_file=None), clock=clock)
    factory = create_session_factory(sqlite_engine)
    customer_id, _, _, sender_id, recipient_id, key_id = _seed(factory, pub_pem)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        tx1 = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("50.00"),
        )
        pkg = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx1.id)
        valid_sig = _sign_b64url(priv, pkg.canonical_payload)

        tx_svc.approve_transaction(
            db,
            customer=customer,
            transaction_id=tx1.id,
            challenge_id=pkg.challenge_id,
            key_id=key_id,
            signature_b64=valid_sig,
        )

        # Replay challenge on a second draft transaction fails.
        tx2 = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("50.00"),
        )
        with pytest.raises(SecurityError, match="Challenge"):
            tx_svc.approve_transaction(
                db,
                customer=customer,
                transaction_id=tx2.id,
                challenge_id=pkg.challenge_id,
                key_id=key_id,
                signature_b64=valid_sig,
            )

        # Wrong signature on fresh challenge fails.
        pkg2 = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx2.id)
        with pytest.raises(SecurityError, match="signature"):
            tx_svc.approve_transaction(
                db,
                customer=customer,
                transaction_id=tx2.id,
                challenge_id=pkg2.challenge_id,
                key_id=key_id,
                signature_b64=valid_sig,
            )


def test_expired_transaction_transitions_to_expired_without_balance_change(
    sqlite_engine: Engine,
    customer_keypair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    priv, pub_pem = customer_keypair
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    audit = AuditService(clock=clock)
    tx_svc = TransactionService(Settings(_env_file=None), audit_service=audit, clock=clock)
    factory = create_session_factory(sqlite_engine)
    customer_id, officer_id, _, sender_id, recipient_id, key_id = _seed(factory, pub_pem)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        tx = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("75.00"),
        )
        pkg = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx.id)
        tx_svc.approve_transaction(
            db,
            customer=customer,
            transaction_id=tx.id,
            challenge_id=pkg.challenge_id,
            key_id=key_id,
            signature_b64=_sign_b64url(priv, pkg.canonical_payload),
        )
        tx_id = tx.id

    clock.advance(timedelta(minutes=31))
    with session_scope(factory) as db:
        officer = db.get(User, officer_id)
        result = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx_id)
        assert result.executed is False
        assert result.transaction.state is TransactionState.EXPIRED
        assert db.get(Account, sender_id).balance == Decimal("5000.00")
        assert audit.verify_chain(db).is_valid is True


def test_revoked_key_blocks_execution_and_rbac_enforced(
    sqlite_engine: Engine,
    customer_keypair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    priv, pub_pem = customer_keypair
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    audit = AuditService(clock=clock)
    key_svc = KeyService(audit_service=audit, clock=clock)
    tx_svc = TransactionService(Settings(_env_file=None), audit_service=audit, clock=clock)
    factory = create_session_factory(sqlite_engine)
    customer_id, officer_id, admin_id, sender_id, recipient_id, key_id = _seed(factory, pub_pem)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        officer = db.get(User, officer_id)
        admin = db.get(User, admin_id)

        # Officer cannot create drafts.
        with pytest.raises(AuthorizationError):
            tx_svc.create_draft(
                db,
                customer=officer,
                sender_account_id=sender_id,
                recipient_account_id=recipient_id,
                amount=Decimal("25.00"),
            )

        tx = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("25.00"),
        )
        pkg = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx.id)
        tx_svc.approve_transaction(
            db,
            customer=customer,
            transaction_id=tx.id,
            challenge_id=pkg.challenge_id,
            key_id=key_id,
            signature_b64=_sign_b64url(priv, pkg.canonical_payload),
        )

        # Customer cannot execute own transfer.
        with pytest.raises(AuthorizationError):
            tx_svc.execute_transaction(db, officer=customer, transaction_id=tx.id)

        # Admin revokes signing key -> pending APPROVED transaction blocked.
        key_svc.revoke_public_key(db, key_id=key_id, actor=admin, reason="Key compromised")
        assert tx.state is TransactionState.REJECTED

        result = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx.id)
        assert result.executed is False
        assert db.get(Account, sender_id).balance == Decimal("5000.00")
        assert audit.verify_chain(db).is_valid is True


def test_insufficient_balance_rejects_and_manual_reject_works(
    sqlite_engine: Engine,
    customer_keypair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    priv, pub_pem = customer_keypair
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    audit = AuditService(clock=clock)
    tx_svc = TransactionService(Settings(_env_file=None), audit_service=audit, clock=clock)
    factory = create_session_factory(sqlite_engine)
    customer_id, officer_id, _, sender_id, recipient_id, key_id = _seed(
        factory, pub_pem, sender_balance="100.00"
    )

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        officer = db.get(User, officer_id)

        tx = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("250.00"),
        )
        pkg = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx.id)
        tx_svc.approve_transaction(
            db,
            customer=customer,
            transaction_id=tx.id,
            challenge_id=pkg.challenge_id,
            key_id=key_id,
            signature_b64=_sign_b64url(priv, pkg.canonical_payload),
        )
        res = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx.id)
        assert res.executed is False
        assert res.transaction.state is TransactionState.REJECTED
        assert "Insufficient" in (res.reason or "")
        assert db.get(Account, sender_id).balance == Decimal("100.00")

        tx_manual = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("10.00"),
        )
        rejected = tx_svc.reject_transaction(
            db, officer=officer, transaction_id=tx_manual.id, reason="Suspicious transfer"
        )
        assert rejected.state is TransactionState.REJECTED
        assert db.get(Transaction, tx_manual.id).failure_reason == "Suspicious transfer"
        assert audit.verify_chain(db).is_valid is True
