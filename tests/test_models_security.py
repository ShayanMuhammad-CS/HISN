from datetime import timedelta

import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from app.core.clock import utc_now
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.models import (
    GENESIS_HASH,
    AuditChainHead,
    AuditLog,
    AuditOutcome,
    AuthTicket,
    TicketAuthenticatorNonce,
    TicketType,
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


def _seed_user(factory) -> int:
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


def test_metadata_contains_all_nine_architecture_tables_and_constraints() -> None:
    expected = {
        "users",
        "accounts",
        "public_keys",
        "transactions",
        "approval_challenges",
        "auth_tickets",
        "ticket_authenticator_nonces",
        "audit_chain_head",
        "audit_logs",
    }
    assert expected == set(Base.metadata.tables.keys())

    head_table = Base.metadata.tables["audit_chain_head"]
    head_checks = {c.name for c in head_table.constraints if c.name}
    assert "ck_audit_chain_head_singleton_id" in head_checks

    audit_table = Base.metadata.tables["audit_logs"]
    assert audit_table.c.sequence_no.autoincrement is False

    nonce_table = Base.metadata.tables["ticket_authenticator_nonces"]
    nonce_uqs = {c.name for c in nonce_table.constraints if c.name}
    assert "uq_ticket_authenticator_nonces_ticket_jti_nonce_b64" in nonce_uqs


def test_auth_ticket_hierarchy_and_authenticator_replay_protection(
    sqlite_engine: Engine,
) -> None:
    factory = create_session_factory(sqlite_engine)
    user_id = _seed_user(factory)
    now = utc_now()

    with session_scope(factory) as db:
        tgt = AuthTicket(
            user_id=user_id,
            ticket_type=TicketType.TGT,
            session_key_hash="a" * 64,
            issued_at=now,
            expires_at=now + timedelta(hours=8),
        )
        db.add(tgt)
        db.flush()

        st = AuthTicket(
            user_id=user_id,
            ticket_type=TicketType.SERVICE,
            service_name="hisn-tx-gateway",
            parent_tgt_jti=tgt.jti,
            session_key_hash="b" * 64,
            issued_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        db.add(st)
        db.flush()
        st_jti = st.jti

        db.add(
            TicketAuthenticatorNonce(
                ticket_jti=st_jti,
                nonce_b64="auth-nonce-0001",
                expires_at=now + timedelta(minutes=15),
            )
        )

    with session_scope(factory) as db:
        loaded_st = db.get(AuthTicket, st_jti)
        assert loaded_st is not None
        assert loaded_st.ticket_type is TicketType.SERVICE
        assert loaded_st.parent_tgt is not None
        assert loaded_st.parent_tgt.ticket_type is TicketType.TGT
        assert len(loaded_st.authenticator_nonces) == 1
        assert loaded_st.authenticator_nonces[0].nonce_b64 == "auth-nonce-0001"

    # Duplicate (ticket_jti, nonce_b64) rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            TicketAuthenticatorNonce(
                ticket_jti=st_jti,
                nonce_b64="auth-nonce-0001",
                expires_at=now + timedelta(minutes=15),
            )
        )

    # Same nonce for a different ticket is allowed.
    with session_scope(factory) as db:
        other_tgt = db.query(AuthTicket).filter_by(ticket_type=TicketType.TGT).one()
        db.add(
            TicketAuthenticatorNonce(
                ticket_jti=other_tgt.jti,
                nonce_b64="auth-nonce-0001",
                expires_at=now + timedelta(hours=8),
            )
        )

    # Invalid parent_tgt_jti rejected by FK.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            AuthTicket(
                user_id=user_id,
                ticket_type=TicketType.SERVICE,
                parent_tgt_jti="00000000-0000-0000-0000-000000000000",
                session_key_hash="c" * 64,
                issued_at=now,
                expires_at=now + timedelta(minutes=15),
            )
        )


def test_audit_chain_head_singleton_constraint(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)

    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1))

    with session_scope(factory) as db:
        head = db.get(AuditChainHead, 1)
        assert head is not None
        assert head.last_sequence_no == 0
        assert head.last_entry_hash == GENESIS_HASH
        assert len(head.last_entry_hash) == 64

    # id != 1 rejected by CHECK constraint.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(AuditChainHead(id=2))

    # Duplicate id=1 rejected by PK.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(AuditChainHead(id=1))


def test_audit_logs_chain_structure_and_uniqueness(sqlite_engine: Engine) -> None:
    factory = create_session_factory(sqlite_engine)
    user_id = _seed_user(factory)

    with session_scope(factory) as db:
        entry1 = AuditLog(
            sequence_no=1,
            event_type="AUTH_LOGIN",
            actor_id=user_id,
            actor_role="CUSTOMER",
            target_type="USER",
            target_id=str(user_id),
            outcome=AuditOutcome.SUCCESS,
            event_data_json="{}",
            prev_hash=GENESIS_HASH,
            entry_hash="1" * 64,
        )
        entry2 = AuditLog(
            sequence_no=2,
            event_type="TX_EXECUTE",
            actor_id=None,
            actor_role=None,
            target_type="TRANSACTION",
            target_id="tx-1",
            outcome=AuditOutcome.DENIED,
            event_data_json='{"reason":"expired"}',
            prev_hash="1" * 64,
            entry_hash="2" * 64,
        )
        db.add_all([entry1, entry2])

    with session_scope(factory) as db:
        loaded = db.get(AuditLog, 1)
        assert loaded is not None
        assert loaded.actor is not None
        assert loaded.actor.username == "alice"
        assert loaded.prev_hash == GENESIS_HASH
        assert loaded.outcome is AuditOutcome.SUCCESS

        loaded2 = db.get(AuditLog, 2)
        assert loaded2 is not None
        assert loaded2.actor is None
        assert loaded2.prev_hash == loaded.entry_hash

    # Duplicate entry_hash rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            AuditLog(
                sequence_no=3,
                event_type="DUPE_HASH",
                outcome=AuditOutcome.FAILED,
                event_data_json="{}",
                prev_hash="2" * 64,
                entry_hash="2" * 64,
            )
        )

    # Duplicate sequence_no rejected.
    with pytest.raises(IntegrityError), session_scope(factory) as db:
        db.add(
            AuditLog(
                sequence_no=2,
                event_type="DUPE_SEQ",
                outcome=AuditOutcome.FAILED,
                event_data_json="{}",
                prev_hash="2" * 64,
                entry_hash="3" * 64,
            )
        )
