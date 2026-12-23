from decimal import Decimal

import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from app.core.clock import utc_now
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.models import (
    Account,
    AccountStatus,
    PublicKey,
    PublicKeyStatus,
    User,
    UserRole,
)


@pytest.fixture()
def sqlite_engine() -> Engine:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_conn, _record) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def _sample_user(
    username: str = "alice",
    email: str = "alice@example.test",
    role: UserRole = UserRole.CUSTOMER,
) -> User:
    return User(
        username=username,
        email=email,
        password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
        role=role,
    )


def test_metadata_contains_expected_tables_constraints_and_indexes() -> None:
    assert {"users", "accounts", "public_keys"}.issubset(Base.metadata.tables.keys())

    accounts_table = Base.metadata.tables["accounts"]
    account_checks = {c.name for c in accounts_table.constraints if c.name}
    assert "ck_accounts_balance_non_negative" in account_checks
    assert "ck_accounts_currency_pkr" in account_checks
    assert "ix_accounts_owner_id_status" in {idx.name for idx in accounts_table.indexes}

    pk_table = Base.metadata.tables["public_keys"]
    pk_checks = {c.name for c in pk_table.constraints if c.name}
    assert "ck_public_keys_modulus_bits_min_2048" in pk_checks
    assert not any("private" in col.name.lower() for col in pk_table.columns)


def test_user_roles_and_unique_constraints(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        db.add(_sample_user("alice", "alice@example.test", UserRole.CUSTOMER))
        db.add(_sample_user("bob", "bob@example.test", UserRole.BANK_OFFICER))
        db.add(_sample_user("secadmin", "admin@example.test", UserRole.SECURITY_ADMIN))

    with session_scope(factory) as db:
        alice = db.query(User).filter_by(username="alice").one()
        assert alice.is_active is True
        assert alice.role is UserRole.CUSTOMER
        assert alice.created_at is not None

    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(_sample_user("alice", "alice2@example.test"))

    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(_sample_user("alice2", "alice@example.test"))


def test_account_creation_relationship_and_constraints(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        owner = _sample_user()
        db.add(owner)
        db.flush()
        acct = Account(
            account_number="PK00HISN00000001",
            owner_id=owner.id,
            balance=Decimal("12500.50"),
        )
        db.add(acct)

    with session_scope(factory) as db:
        loaded = db.query(Account).filter_by(account_number="PK00HISN00000001").one()
        assert loaded.currency == "PKR"
        assert loaded.balance == Decimal("12500.50")
        assert loaded.status is AccountStatus.ACTIVE
        assert loaded.owner.username == "alice"
        assert len(loaded.owner.accounts) == 1

    # Negative balance rejected by CHECK constraint.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        owner = db.query(User).filter_by(username="alice").one()
        db.add(
            Account(
                account_number="PK00HISN00000002",
                owner_id=owner.id,
                balance=Decimal("-1.00"),
            )
        )

    # Non-PKR currency rejected by CHECK constraint.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        owner = db.query(User).filter_by(username="alice").one()
        db.add(
            Account(
                account_number="PK00HISN00000003",
                owner_id=owner.id,
                currency="USD",
                balance=Decimal("10.00"),
            )
        )

    # Non-existent owner_id rejected by foreign key.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            Account(
                account_number="PK00HISN00000004",
                owner_id=99999,
                balance=Decimal("10.00"),
            )
        )


def test_public_key_lifecycle_constraints_and_replacement(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)
    sample_pem = "-----BEGIN PUBLIC KEY-----\nSYNTHETIC_PEM_PLACEHOLDER\n-----END PUBLIC KEY-----"

    with session_scope(factory) as db:
        owner = _sample_user()
        db.add(owner)
        db.flush()

        old_key = PublicKey(
            user_id=owner.id,
            key_pem=sample_pem,
            fingerprint_sha256="a" * 64,
            modulus_bits=2048,
        )
        new_key = PublicKey(
            user_id=owner.id,
            key_pem=sample_pem,
            fingerprint_sha256="b" * 64,
            modulus_bits=3072,
        )
        db.add_all([old_key, new_key])
        db.flush()

        old_key.status = PublicKeyStatus.REPLACED
        old_key.replaced_by_key_id = new_key.id
        old_key.revoked_at = utc_now()
        old_key.revocation_reason = "Scheduled key replacement"

    with session_scope(factory) as db:
        loaded_old = db.query(PublicKey).filter_by(fingerprint_sha256="a" * 64).one()
        assert loaded_old.algorithm == "RSA-PSS-SHA256"
        assert loaded_old.status is PublicKeyStatus.REPLACED
        assert loaded_old.replaced_by_key is not None
        assert loaded_old.replaced_by_key.fingerprint_sha256 == "b" * 64
        assert loaded_old.user.username == "alice"
        assert loaded_old.revocation_reason == "Scheduled key replacement"

    # Unique fingerprint enforced.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        owner = db.query(User).filter_by(username="alice").one()
        db.add(
            PublicKey(
                user_id=owner.id,
                key_pem=sample_pem,
                fingerprint_sha256="b" * 64,
                modulus_bits=2048,
            )
        )

    # Modulus below 2048 bits rejected by CHECK constraint.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        owner = db.query(User).filter_by(username="alice").one()
        db.add(
            PublicKey(
                user_id=owner.id,
                key_pem=sample_pem,
                fingerprint_sha256="c" * 64,
                modulus_bits=1024,
            )
        )

    # Invalid user_id rejected by foreign key.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            PublicKey(
                user_id=99999,
                key_pem=sample_pem,
                fingerprint_sha256="d" * 64,
                modulus_bits=2048,
            )
        )
