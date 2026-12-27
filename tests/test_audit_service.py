from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import event, text
from sqlalchemy.engine import Engine

from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.models import GENESIS_HASH, AuditChainHead, AuditLog, AuditOutcome, User, UserRole
from app.services.audit_service import AuditService


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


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


def _create_user(factory) -> int:
    with session_scope(factory) as db:
        user = User(
            username="alice",
            email="alice@example.test",
            password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
            role=UserRole.CUSTOMER,
        )
        db.add(user)
        db.flush()
        return user.id


def test_verify_empty_chain_is_valid(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is True
    assert result.checked_count == 0
    assert result.head_sequence_no == 0


def test_append_links_entries_updates_head_and_verifies(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = AuditService(clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        e1 = svc.append_event(
            db,
            event_type="AUTH_LOGIN",
            outcome=AuditOutcome.SUCCESS,
            actor_id=user_id,
            actor_role="CUSTOMER",
            target_type="USER",
            target_id=str(user_id),
            event_data={"method": "password"},
        )
        clock.advance(timedelta(seconds=10))
        e2 = svc.append_event(
            db,
            event_type="TX_APPROVE",
            outcome=AuditOutcome.SUCCESS,
            actor_id=user_id,
            actor_role="CUSTOMER",
            target_type="TRANSACTION",
            target_id="tx-1",
            event_data={"amount": "250.00", "currency": "PKR"},
        )
        head = db.get(AuditChainHead, 1)
        result = svc.verify_chain(db)

    assert e1.sequence_no == 1
    assert e1.prev_hash == GENESIS_HASH
    assert e2.sequence_no == 2
    assert e2.prev_hash == e1.entry_hash
    assert head is not None
    assert head.last_sequence_no == 2
    assert head.last_entry_hash == e2.entry_hash
    assert result.is_valid is True
    assert result.checked_count == 2


def test_rollback_leaves_no_gap_in_sequence_or_head(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        svc.append_event(db, event_type="FIRST", outcome=AuditOutcome.SUCCESS)

    with pytest.raises(RuntimeError, match="abort"), session_scope(factory) as db:
        svc.append_event(db, event_type="ROLLED_BACK", outcome=AuditOutcome.FAILED)
        raise RuntimeError("abort")

    with session_scope(factory) as db:
        e2 = svc.append_event(db, event_type="SECOND", outcome=AuditOutcome.SUCCESS)
        head = db.get(AuditChainHead, 1)
        result = svc.verify_chain(db)

    assert e2.sequence_no == 2
    assert head is not None and head.last_sequence_no == 2
    assert result.is_valid is True
    assert result.checked_count == 2


def test_verify_chain_detects_modified_row(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        svc.append_event(db, event_type="E1", outcome=AuditOutcome.SUCCESS)
        svc.append_event(
            db,
            event_type="E2",
            outcome=AuditOutcome.SUCCESS,
            event_data={"amount": "100.00"},
        )
        svc.append_event(db, event_type="E3", outcome=AuditOutcome.SUCCESS)

    # Simulate direct unauthorized SQL modification.
    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE audit_logs SET event_data_json = '{\"amount\":\"999.00\"}' "
                "WHERE sequence_no = 2"
            )
        )

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is False
    assert result.first_compromised_sequence_no == 2
    assert "mismatch" in (result.reason or "").lower()


def test_verify_chain_detects_deleted_middle_row(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        svc.append_event(db, event_type="E1", outcome=AuditOutcome.SUCCESS)
        svc.append_event(db, event_type="E2", outcome=AuditOutcome.SUCCESS)
        svc.append_event(db, event_type="E3", outcome=AuditOutcome.SUCCESS)

    with sqlite_engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_logs WHERE sequence_no = 2"))

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is False
    assert result.first_compromised_sequence_no == 2
    assert "gap" in (result.reason or "").lower()


def test_verify_chain_detects_deleted_tail_row_via_head_mismatch(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        svc.append_event(db, event_type="E1", outcome=AuditOutcome.SUCCESS)
        svc.append_event(db, event_type="E2", outcome=AuditOutcome.SUCCESS)

    with sqlite_engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_logs WHERE sequence_no = 2"))

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is False
    assert result.first_compromised_sequence_no == 2
    assert "head" in (result.reason or "").lower()


def test_append_fails_clearly_when_chain_head_missing() -> None:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    svc = AuditService()
    try:
        with pytest.raises(RuntimeError, match="audit_chain_head"), session_scope(factory) as db:
            svc.append_event(db, event_type="E1", outcome=AuditOutcome.SUCCESS)

        with session_scope(factory) as db:
            result = svc.verify_chain(db)
        assert result.is_valid is False
        assert db.query(AuditLog).count() == 0
    finally:
        engine.dispose()


def test_append_rejects_non_finite_event_data(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with pytest.raises(ValueError), session_scope(factory) as db:
        svc.append_event(
            db,
            event_type="BAD_JSON",
            outcome=AuditOutcome.FAILED,
            event_data={"bad": float("nan")},
        )


def test_verify_chain_detects_reordered_rows(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        svc.append_event(db, event_type="FIRST", outcome=AuditOutcome.SUCCESS)
        svc.append_event(db, event_type="SECOND", outcome=AuditOutcome.SUCCESS)

    # Swap sequence numbers of rows 1 and 2 via a temporary placeholder.
    with sqlite_engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET sequence_no = 999 WHERE sequence_no = 1"))
        conn.execute(text("UPDATE audit_logs SET sequence_no = 1 WHERE sequence_no = 2"))
        conn.execute(text("UPDATE audit_logs SET sequence_no = 2 WHERE sequence_no = 999"))

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is False
    assert result.first_compromised_sequence_no == 1


def test_verify_chain_detects_corrupted_entry_hash(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        svc.append_event(db, event_type="E1", outcome=AuditOutcome.SUCCESS)
        svc.append_event(db, event_type="E2", outcome=AuditOutcome.SUCCESS)

    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE audit_logs SET entry_hash = :fake WHERE sequence_no = 2"
            ),
            {"fake": "f" * 64},
        )

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is False
    assert result.first_compromised_sequence_no == 2
    assert "mismatch" in (result.reason or "").lower()


def test_verify_chain_detects_broken_prev_hash(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        svc.append_event(db, event_type="E1", outcome=AuditOutcome.SUCCESS)
        svc.append_event(db, event_type="E2", outcome=AuditOutcome.SUCCESS)

    with sqlite_engine.begin() as conn:
        conn.execute(
            text("UPDATE audit_logs SET prev_hash = :fake WHERE sequence_no = 2"),
            {"fake": "a" * 64},
        )

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is False
    assert result.first_compromised_sequence_no == 2
    assert "prev_hash" in (result.reason or "").lower()


def test_verify_chain_detects_tampered_empty_head(sqlite_engine: Engine) -> None:
    svc = AuditService()
    factory = create_session_factory(sqlite_engine)

    with sqlite_engine.begin() as conn:
        conn.execute(
            text("UPDATE audit_chain_head SET last_entry_hash = :fake WHERE id = 1"),
            {"fake": "b" * 64},
        )

    with session_scope(factory) as db:
        result = svc.verify_chain(db)

    assert result.is_valid is False
    assert "head" in (result.reason or "").lower()


def test_concurrent_audit_appends_produce_valid_chain(tmp_path) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    engine = create_db_engine(f"sqlite+pysqlite:///{(tmp_path / 'audit_conc.sqlite').as_posix()}")
    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))

    svc = AuditService()
    num_threads = 6
    barrier = threading.Barrier(num_threads)

    def _append(idx: int) -> int:
        barrier.wait(timeout=5)
        with session_scope(factory) as db:
            entry = svc.append_event(
                db,
                event_type=f"CONCURRENT_{idx}",
                outcome=AuditOutcome.SUCCESS,
                event_data={"worker": idx},
            )
            return entry.sequence_no

    try:
        with ThreadPoolExecutor(max_workers=num_threads) as pool:
            seq_nos = list(pool.map(_append, range(num_threads)))

        assert sorted(seq_nos) == list(range(1, num_threads + 1))

        with session_scope(factory) as db:
            result = svc.verify_chain(db)
        assert result.is_valid is True
        assert result.checked_count == num_threads
        assert result.head_sequence_no == num_threads
    finally:
        engine.dispose()
