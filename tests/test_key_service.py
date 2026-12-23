from datetime import UTC, datetime
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from sqlalchemy import event
from sqlalchemy.engine import Engine

from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.exceptions import AuthorizationError, SecurityError
from app.models import (
    GENESIS_HASH,
    Account,
    AuditChainHead,
    PublicKey,
    PublicKeyStatus,
    Transaction,
    TransactionState,
    User,
    UserRole,
)
from app.services.audit_service import AuditService
from app.services.key_service import KeyService


def _rsa_keypair(bits: int = 2048) -> tuple[rsa.RSAPrivateKey, bytes]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub_pem


@pytest.fixture(scope="module")
def key1_pair() -> tuple[rsa.RSAPrivateKey, bytes]:
    return _rsa_keypair(2048)


@pytest.fixture(scope="module")
def key2_pair() -> tuple[rsa.RSAPrivateKey, bytes]:
    return _rsa_keypair(2048)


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


def _seed_actors_and_accounts(factory) -> tuple[int, int, int, int]:
    with session_scope(factory) as db:
        customer = User(
            username="alice",
            email="alice@example.test",
            password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
            role=UserRole.CUSTOMER,
        )
        admin = User(
            username="secadmin",
            email="admin@example.test",
            password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
            role=UserRole.SECURITY_ADMIN,
        )
        db.add_all([customer, admin])
        db.flush()

        a1 = Account(
            account_number="PK00HISN00000001",
            owner_id=customer.id,
            balance=Decimal("5000.00"),
        )
        a2 = Account(
            account_number="PK00HISN00000002",
            owner_id=admin.id,
            balance=Decimal("1000.00"),
        )
        db.add_all([a1, a2])
        db.flush()
        return customer.id, admin.id, a1.id, a2.id


def test_register_public_key_and_duplicate_rejected(
    sqlite_engine: Engine,
    key1_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    _, pub_pem = key1_pair
    audit = AuditService()
    svc = KeyService(audit_service=audit)
    factory = create_session_factory(sqlite_engine)
    customer_id, _, _, _ = _seed_actors_and_accounts(factory)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        record = svc.register_public_key(db, user=customer, key_pem=pub_pem)
        assert record.status is PublicKeyStatus.ACTIVE
        assert record.modulus_bits == 2048
        assert len(record.fingerprint_sha256) == 64
        assert record.algorithm == "RSA-PSS-SHA256"

        active = svc.get_active_public_key(db, key_id=record.id, user_id=customer_id)
        assert active.id == record.id

        # Duplicate key rejected.
        with pytest.raises(SecurityError, match="already registered"):
            svc.register_public_key(db, user=customer, key_pem=pub_pem)

        assert audit.verify_chain(db).is_valid is True


def test_register_rejects_invalid_private_non_rsa_and_weak_keys(
    sqlite_engine: Engine,
    key1_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    priv_key, _ = key1_pair
    private_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ec_pub_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _, weak_pub_pem = _rsa_keypair(1024)

    svc = KeyService()
    factory = create_session_factory(sqlite_engine)
    customer_id, _, _, _ = _seed_actors_and_accounts(factory)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        for bad_pem in (b"not-a-pem", private_pem, ec_pub_pem, weak_pub_pem):
            with pytest.raises(ValueError):
                svc.register_public_key(db, user=customer, key_pem=bad_pem)


def test_replace_key_blocks_pending_approved_transactions_only(
    sqlite_engine: Engine,
    key1_pair: tuple[rsa.RSAPrivateKey, bytes],
    key2_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    _, pub1 = key1_pair
    _, pub2 = key2_pair
    audit = AuditService()
    svc = KeyService(audit_service=audit, clock=lambda: datetime(2026, 12, 23, 15, 0, tzinfo=UTC))
    factory = create_session_factory(sqlite_engine)
    customer_id, admin_id, a1_id, a2_id = _seed_actors_and_accounts(factory)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        admin = db.get(User, admin_id)
        old_key = svc.register_public_key(db, user=customer, key_pem=pub1)

        tx_approved = Transaction(
            customer_id=customer_id,
            sender_account_id=a1_id,
            recipient_account_id=a2_id,
            amount=Decimal("100.00"),
            state=TransactionState.APPROVED,
            signing_key_id=old_key.id,
        )
        tx_draft = Transaction(
            customer_id=customer_id,
            sender_account_id=a1_id,
            recipient_account_id=a2_id,
            amount=Decimal("50.00"),
            state=TransactionState.DRAFT,
            signing_key_id=old_key.id,
        )
        tx_executed = Transaction(
            customer_id=customer_id,
            sender_account_id=a1_id,
            recipient_account_id=a2_id,
            amount=Decimal("75.00"),
            state=TransactionState.EXECUTED,
            signing_key_id=old_key.id,
        )
        db.add_all([tx_approved, tx_draft, tx_executed])
        db.flush()

        replaced, new_key, blocked_ids = svc.replace_public_key(
            db,
            old_key_id=old_key.id,
            new_key_pem=pub2,
            actor=admin,
            reason="Routine rotation",
        )

        assert replaced.status is PublicKeyStatus.REPLACED
        assert replaced.replaced_by_key_id == new_key.id
        assert new_key.status is PublicKeyStatus.ACTIVE
        assert blocked_ids == [tx_approved.id]
        assert tx_approved.state is TransactionState.REJECTED
        assert tx_draft.state is TransactionState.DRAFT
        assert tx_executed.state is TransactionState.EXECUTED
        assert audit.verify_chain(db).is_valid is True

        with pytest.raises(SecurityError, match="not active"):
            svc.get_active_public_key(db, key_id=old_key.id, user_id=customer_id)


def test_revoke_key_blocks_pending_approved_transactions_and_requires_admin(
    sqlite_engine: Engine,
    key1_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    _, pub1 = key1_pair
    audit = AuditService()
    svc = KeyService(audit_service=audit)
    factory = create_session_factory(sqlite_engine)
    customer_id, admin_id, a1_id, a2_id = _seed_actors_and_accounts(factory)

    with session_scope(factory) as db:
        customer = db.get(User, customer_id)
        admin = db.get(User, admin_id)
        key = svc.register_public_key(db, user=customer, key_pem=pub1)

        tx1 = Transaction(
            customer_id=customer_id,
            sender_account_id=a1_id,
            recipient_account_id=a2_id,
            amount=Decimal("200.00"),
            state=TransactionState.APPROVED,
            signing_key_id=key.id,
        )
        tx2 = Transaction(
            customer_id=customer_id,
            sender_account_id=a1_id,
            recipient_account_id=a2_id,
            amount=Decimal("300.00"),
            state=TransactionState.APPROVED,
            signing_key_id=key.id,
        )
        db.add_all([tx1, tx2])
        db.flush()

        # Non-admin denied.
        with pytest.raises(AuthorizationError):
            svc.revoke_public_key(db, key_id=key.id, actor=customer, reason="Not allowed")

        revoked, blocked_ids = svc.revoke_public_key(
            db,
            key_id=key.id,
            actor=admin,
            reason="Suspected device compromise",
        )

        assert revoked.status is PublicKeyStatus.REVOKED
        assert revoked.revoked_at is not None
        assert set(blocked_ids) == {tx1.id, tx2.id}
        assert tx1.state is TransactionState.REJECTED
        assert tx2.state is TransactionState.REJECTED
        assert db.get(PublicKey, key.id).status is PublicKeyStatus.REVOKED
        assert audit.verify_chain(db).is_valid is True
