from datetime import timedelta
from decimal import Decimal

import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from app.core.clock import utc_now
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.models import (
    Account,
    ApprovalChallenge,
    PublicKey,
    Transaction,
    TransactionState,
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


def _seed_entities(factory) -> tuple[int, int, int, int, int]:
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
        db.add_all([customer, officer])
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
        key = PublicKey(
            user_id=customer.id,
            key_pem="-----BEGIN PUBLIC KEY-----\nSYNTHETIC\n-----END PUBLIC KEY-----",
            fingerprint_sha256="a" * 64,
            modulus_bits=2048,
        )
        db.add_all([sender, recipient, key])
        db.flush()
        return customer.id, officer.id, sender.id, recipient.id, key.id


def test_metadata_contains_expected_transaction_and_challenge_constraints() -> None:
    assert {"transactions", "approval_challenges"}.issubset(Base.metadata.tables.keys())

    tx_table = Base.metadata.tables["transactions"]
    tx_checks = {c.name for c in tx_table.constraints if c.name}
    assert "ck_transactions_amount_positive" in tx_checks
    assert "ck_transactions_currency_pkr" in tx_checks
    assert "ck_transactions_distinct_accounts" in tx_checks
    tx_indexes = {idx.name for idx in tx_table.indexes}
    assert "ix_transactions_state_expires_at" in tx_indexes
    assert "ix_transactions_customer_id_created_at" in tx_indexes

    ch_table = Base.metadata.tables["approval_challenges"]
    assert ch_table.c.nonce_b64.unique is True


def test_transaction_and_challenge_circular_relationships(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)
    customer_id, officer_id, sender_id, recipient_id, key_id = _seed_entities(factory)

    with session_scope(factory) as db:
        tx = Transaction(
            customer_id=customer_id,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("250.00"),
        )
        db.add(tx)
        db.flush()

        assert tx.state is TransactionState.DRAFT
        assert tx.currency == "PKR"
        assert tx.expires_at > tx.created_at + timedelta(minutes=29)

        challenge = ApprovalChallenge(
            transaction_id=tx.id,
            customer_id=customer_id,
            nonce_b64="dGVzdC1ub25jZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDAw",
        )
        db.add(challenge)
        db.flush()

        tx.challenge_id = challenge.id
        tx.signing_key_id = key_id
        tx.state = TransactionState.APPROVED
        tx.approved_at = utc_now()
        tx.executed_by_id = officer_id
        challenge.consumed_at = utc_now()

        tx_id = tx.id
        ch_id = challenge.id

    with session_scope(factory) as db:
        loaded_tx = db.get(Transaction, tx_id)
        assert loaded_tx is not None
        assert loaded_tx.amount == Decimal("250.00")
        assert loaded_tx.state is TransactionState.APPROVED
        assert loaded_tx.customer.username == "alice"
        assert loaded_tx.executed_by is not None
        assert loaded_tx.executed_by.username == "bob"
        assert loaded_tx.sender_account.account_number == "PK00HISN00000001"
        assert loaded_tx.recipient_account.account_number == "PK00HISN00000002"
        assert loaded_tx.signing_key is not None
        assert loaded_tx.signing_key.fingerprint_sha256 == "a" * 64
        assert loaded_tx.approved_challenge is not None
        assert loaded_tx.approved_challenge.id == ch_id
        assert len(loaded_tx.challenges) == 1
        assert loaded_tx.challenges[0].transaction.id == tx_id


def test_transaction_check_constraints_and_fks(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)
    customer_id, _, sender_id, recipient_id, _ = _seed_entities(factory)

    # Non-positive amount rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            Transaction(
                customer_id=customer_id,
                sender_account_id=sender_id,
                recipient_account_id=recipient_id,
                amount=Decimal("0.00"),
            )
        )

    # Same sender and recipient rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            Transaction(
                customer_id=customer_id,
                sender_account_id=sender_id,
                recipient_account_id=sender_id,
                amount=Decimal("10.00"),
            )
        )

    # Non-PKR currency rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            Transaction(
                customer_id=customer_id,
                sender_account_id=sender_id,
                recipient_account_id=recipient_id,
                amount=Decimal("10.00"),
                currency="USD",
            )
        )

    # Invalid FK rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            Transaction(
                customer_id=99999,
                sender_account_id=sender_id,
                recipient_account_id=recipient_id,
                amount=Decimal("10.00"),
            )
        )


def test_approval_challenge_unique_nonce_and_fk(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)
    customer_id, _, sender_id, recipient_id, _ = _seed_entities(factory)

    with session_scope(factory) as db:
        tx = Transaction(
            customer_id=customer_id,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("50.00"),
        )
        db.add(tx)
        db.flush()
        tx_id = tx.id

        db.add(
            ApprovalChallenge(
                transaction_id=tx_id,
                customer_id=customer_id,
                nonce_b64="unique-nonce-value-1",
            )
        )

    # Duplicate nonce rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            ApprovalChallenge(
                transaction_id=tx_id,
                customer_id=customer_id,
                nonce_b64="unique-nonce-value-1",
            )
        )

    # Invalid transaction_id FK rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            ApprovalChallenge(
                transaction_id="00000000-0000-0000-0000-000000000000",
                customer_id=customer_id,
                nonce_b64="unique-nonce-value-2",
            )
        )


def test_all_documented_transaction_states_persist(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)
    customer_id, _, sender_id, recipient_id, _ = _seed_entities(factory)

    with session_scope(factory) as db:
        for state in TransactionState:
            db.add(
                Transaction(
                    customer_id=customer_id,
                    sender_account_id=sender_id,
                    recipient_account_id=recipient_id,
                    amount=Decimal("10.00"),
                    state=state,
                )
            )

    with session_scope(factory) as db:
        states = {tx.state for tx in db.query(Transaction).all()}
    assert states == {
        TransactionState.DRAFT,
        TransactionState.APPROVED,
        TransactionState.EXECUTED,
        TransactionState.REJECTED,
        TransactionState.EXPIRED,
    }


def test_transaction_nonexistent_challenge_id_raises_integrity_error(
    sqlite_engine: Engine,
) -> None:
    factory = create_session_factory(sqlite_engine)
    customer_id, _, sender_id, recipient_id, _ = _seed_entities(factory)

    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            Transaction(
                customer_id=customer_id,
                sender_account_id=sender_id,
                recipient_account_id=recipient_id,
                amount=Decimal("25.00"),
                challenge_id="00000000-0000-0000-0000-000000000099",
            )
        )


def test_transaction_duplicate_challenge_id_raises_integrity_error(
    sqlite_engine: Engine,
) -> None:
    factory = create_session_factory(sqlite_engine)
    customer_id, _, sender_id, recipient_id, _ = _seed_entities(factory)

    with session_scope(factory) as db:
        tx1 = Transaction(
            customer_id=customer_id,
            sender_account_id=sender_id,
            recipient_account_id=recipient_id,
            amount=Decimal("25.00"),
        )
        db.add(tx1)
        db.flush()

        challenge = ApprovalChallenge(
            transaction_id=tx1.id,
            customer_id=customer_id,
            nonce_b64="shared-challenge-nonce-test-0001",
        )
        db.add(challenge)
        db.flush()

        tx1.challenge_id = challenge.id
        shared_challenge_id = challenge.id

    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            Transaction(
                customer_id=customer_id,
                sender_account_id=sender_id,
                recipient_account_id=recipient_id,
                amount=Decimal("30.00"),
                challenge_id=shared_challenge_id,
            )
        )
