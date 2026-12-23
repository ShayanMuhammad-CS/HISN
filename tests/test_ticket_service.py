import base64
import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine

from app.core.config import Settings
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.exceptions import AuthenticationError
from app.models import AuthTicket, TicketAuthenticatorNonce, TicketType, User, UserRole
from app.services.ticket_service import TicketService

AS_KEY_B64 = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
SVC_KEY_B64 = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def _make_settings() -> Settings:
    return Settings(
        _env_file=None,
        environment="testing",
        database_url="sqlite+pysqlite:///:memory:",
        as_ticket_key=AS_KEY_B64,
        as_ticket_key_id="as-key-1",
        service_ticket_key=SVC_KEY_B64,
        service_ticket_key_id="svc-key-1",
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


def _create_user(factory, *, username: str = "alice", is_active: bool = True) -> int:
    with session_scope(factory) as db:
        user = User(
            username=username,
            email=f"{username}@example.test",
            password_hash="$argon2id$v=19$m=19456,t=2,p=1$synthetic$hash",
            role=UserRole.CUSTOMER,
            is_active=is_active,
        )
        db.add(user)
        db.flush()
        return user.id


def test_tgt_issue_and_validate_stores_only_session_key_hash(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        user = db.get(User, user_id)
        issued = svc.issue_tgt(db, user=user)

    assert issued.ticket_type is TicketType.TGT
    assert issued.expires_at == issued.issued_at + timedelta(hours=8)

    # Confirm DB stores only SHA-256 hash, never plaintext session key.
    raw_sk = base64.urlsafe_b64decode(
        (issued.session_key_b64 + "=" * (-len(issued.session_key_b64) % 4)).encode("ascii")
    )
    expected_hash = hashlib.sha256(raw_sk).hexdigest()
    with session_scope(factory) as db:
        row = db.get(AuthTicket, issued.jti)
        assert row is not None
        assert row.session_key_hash == expected_hash
        assert row.session_key_hash != issued.session_key_b64

        validated = svc.validate_tgt(db, tgt_token=issued.token)
        assert validated.jti == issued.jti
        assert validated.user_id == user_id
        assert validated.role == "CUSTOMER"
        assert validated.session_key == raw_sk


def test_service_ticket_exchange_and_validation_flow(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        user = db.get(User, user_id)
        tgt = svc.issue_tgt(db, user=user)
        st = svc.issue_service_ticket(
            db,
            tgt_token=tgt.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="tgs-nonce-0001",
        )

    assert st.ticket_type is TicketType.SERVICE
    assert st.service_name == "hisn-tx-gateway"
    assert st.expires_at == st.issued_at + timedelta(minutes=15)

    with session_scope(factory) as db:
        validated = svc.validate_service_ticket(
            db,
            service_token=st.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current + timedelta(seconds=30),
            authenticator_nonce="gw-nonce-0001",
        )
        assert validated.jti == st.jti
        assert validated.parent_tgt_jti == tgt.jti
        assert validated.service_name == "hisn-tx-gateway"


def test_service_ticket_wrong_service_name_rejected(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        user = db.get(User, user_id)
        tgt = svc.issue_tgt(db, user=user)
        st = svc.issue_service_ticket(
            db,
            tgt_token=tgt.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="tgs-nonce-0002",
        )

    with pytest.raises(AuthenticationError), session_scope(factory) as db:
        svc.validate_service_ticket(
            db,
            service_token=st.token,
            service_name="other-service",
            authenticator_timestamp=clock.current,
            authenticator_nonce="gw-nonce-0002",
        )


def test_authenticator_replay_and_clock_skew_rejected(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        user = db.get(User, user_id)
        tgt = svc.issue_tgt(db, user=user)
        st = svc.issue_service_ticket(
            db,
            tgt_token=tgt.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="tgs-nonce-replay",
        )

        # Replay on TGS rejected.
        with pytest.raises(AuthenticationError, match="replay"):
            svc.issue_service_ticket(
                db,
                tgt_token=tgt.token,
                service_name="hisn-tx-gateway",
                authenticator_timestamp=clock.current,
                authenticator_nonce="tgs-nonce-replay",
            )

        # First gateway use succeeds.
        svc.validate_service_ticket(
            db,
            service_token=st.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="gw-nonce-replay",
        )

        # Replay on gateway rejected.
        with pytest.raises(AuthenticationError, match="replay"):
            svc.validate_service_ticket(
                db,
                service_token=st.token,
                service_name="hisn-tx-gateway",
                authenticator_timestamp=clock.current,
                authenticator_nonce="gw-nonce-replay",
            )

        # Clock skew beyond ±60s rejected.
        with pytest.raises(AuthenticationError, match="skew"):
            svc.validate_service_ticket(
                db,
                service_token=st.token,
                service_name="hisn-tx-gateway",
                authenticator_timestamp=clock.current + timedelta(seconds=61),
                authenticator_nonce="gw-nonce-skew",
            )


def test_ticket_expiry_and_service_ticket_capped_by_parent_tgt(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        user = db.get(User, user_id)
        tgt = svc.issue_tgt(db, user=user)

    # Move clock to 5 minutes before TGT expires -> ST must be capped at TGT expiry.
    clock.advance(timedelta(hours=7, minutes=55))
    with session_scope(factory) as db:
        st = svc.issue_service_ticket(
            db,
            tgt_token=tgt.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="tgs-nonce-cap",
        )
    assert st.expires_at == tgt.expires_at

    # Advance past expiry -> both TGT and ST rejected.
    clock.advance(timedelta(minutes=5))
    with pytest.raises(AuthenticationError, match="expired"), session_scope(factory) as db:
        svc.validate_tgt(db, tgt_token=tgt.token)

    with pytest.raises(AuthenticationError, match="expired"), session_scope(factory) as db:
        svc.validate_service_ticket(
            db,
            service_token=st.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="gw-nonce-exp",
        )


def test_revoke_tgt_cascades_to_child_service_tickets(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        user = db.get(User, user_id)
        tgt = svc.issue_tgt(db, user=user)
        st = svc.issue_service_ticket(
            db,
            tgt_token=tgt.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="tgs-nonce-rev",
        )
        svc.revoke_ticket(db, jti=tgt.jti, revoke_children=True)

    with pytest.raises(AuthenticationError, match="revoked"), session_scope(factory) as db:
        svc.validate_tgt(db, tgt_token=tgt.token)

    with pytest.raises(AuthenticationError, match="revoked"), session_scope(factory) as db:
        svc.validate_service_ticket(
            db,
            service_token=st.token,
            service_name="hisn-tx-gateway",
            authenticator_timestamp=clock.current,
            authenticator_nonce="gw-nonce-rev",
        )


def test_inactive_user_cannot_issue_or_use_ticket(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory, is_active=False)

    with pytest.raises(AuthenticationError, match="inactive"), session_scope(factory) as db:
        user = db.get(User, user_id)
        svc.issue_tgt(db, user=user)

    active_id = _create_user(factory, username="bob", is_active=True)
    with session_scope(factory) as db:
        bob = db.get(User, active_id)
        tgt = svc.issue_tgt(db, user=bob)
        bob.is_active = False

    with pytest.raises(AuthenticationError, match="inactive"), session_scope(factory) as db:
        svc.validate_tgt(db, tgt_token=tgt.token)


def test_prune_expired_nonces_removes_only_expired_rows(sqlite_engine: Engine) -> None:
    clock = _FakeClock(datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC))
    svc = TicketService(_make_settings(), clock=clock)
    factory = create_session_factory(sqlite_engine)
    user_id = _create_user(factory)

    with session_scope(factory) as db:
        user = db.get(User, user_id)
        tgt = svc.issue_tgt(db, user=user)
        db.add(
            TicketAuthenticatorNonce(
                ticket_jti=tgt.jti,
                nonce_b64="old-nonce-1",
                expires_at=clock.current + timedelta(minutes=1),
            )
        )
        db.add(
            TicketAuthenticatorNonce(
                ticket_jti=tgt.jti,
                nonce_b64="fresh-nonce-1",
                expires_at=clock.current + timedelta(minutes=10),
            )
        )

    clock.advance(timedelta(minutes=2))
    with session_scope(factory) as db:
        deleted = svc.prune_expired_nonces(db)
        remaining = db.query(TicketAuthenticatorNonce).all()

    assert deleted == 1
    assert [r.nonce_b64 for r in remaining] == ["fresh-nonce-1"]
