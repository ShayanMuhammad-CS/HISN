"""Additional boundary, state-machine, and replay hardening tests for transactions."""

import base64
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import event

from app.core.config import Settings
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.exceptions import AuthorizationError, SecurityError, ValidationError
from app.core.passwords import hash_password
from app.models import (
    GENESIS_HASH,
    Account,
    AccountStatus,
    AuditChainHead,
    TransactionState,
    User,
    UserRole,
)
from app.services.audit_service import AuditService
from app.services.key_service import KeyService
from app.services.transaction_service import TransactionService, _validate_amount

_AS_KEY = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
_SVC_KEY = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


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


def _setup_tx_env(tmp_path: Path):
    engine = create_db_engine(f"sqlite+pysqlite:///{(tmp_path / 'tx_hard.sqlite').as_posix()}")

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _record) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    clock = _FakeClock(datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC))
    settings = Settings(
        _env_file=None,
        environment="testing",
        as_ticket_key=_AS_KEY,
        service_ticket_key=_SVC_KEY,
    )
    audit = AuditService(clock=clock)
    key_svc = KeyService(audit_service=audit, clock=clock)
    tx_svc = TransactionService(settings, audit_service=audit, clock=clock)
    priv, pub_pem = _rsa_keypair()

    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
        pw_hash = hash_password("synthetic-test-pass")
        alice = User(
            username="alice",
            email="alice@example.test",
            password_hash=pw_hash,
            role=UserRole.CUSTOMER,
        )
        other = User(
            username="other",
            email="other@example.test",
            password_hash=pw_hash,
            role=UserRole.CUSTOMER,
        )
        officer = User(
            username="bob",
            email="bob@example.test",
            password_hash=pw_hash,
            role=UserRole.BANK_OFFICER,
        )
        db.add_all([alice, other, officer])
        db.flush()

        sender = Account(
            account_number="PK00HISN30000001",
            owner_id=alice.id,
            balance=Decimal("500.00"),
            status=AccountStatus.ACTIVE,
        )
        recipient = Account(
            account_number="PK00HISN30000002",
            owner_id=other.id,
            balance=Decimal("0.00"),
            status=AccountStatus.ACTIVE,
        )
        frozen = Account(
            account_number="PK00HISN30000003",
            owner_id=other.id,
            balance=Decimal("0.00"),
            status=AccountStatus.FROZEN,
        )
        db.add_all([sender, recipient, frozen])
        db.flush()

        key = key_svc.register_public_key(db, user=alice, key_pem=pub_pem)
        ids = {
            "alice_id": alice.id,
            "other_id": other.id,
            "officer_id": officer.id,
            "sender_id": sender.id,
            "recipient_id": recipient.id,
            "frozen_id": frozen.id,
            "key_id": key.id,
        }

    return engine, factory, clock, tx_svc, priv, ids


@pytest.mark.parametrize(
    "bad_amount",
    [
        10.5,  # float
        True,  # bool
        Decimal("0.00"),
        Decimal("-1.00"),
        Decimal("NaN"),
        Decimal("Infinity"),
        Decimal("1.234"),  # 3 decimal places
        Decimal("10000000000000000.00"),  # exceeds DECIMAL(18,2)
        Decimal("1e30"),  # previously raised InvalidOperation in quantize()
    ],
)
def test_validate_amount_rejects_invalid_and_extreme_values(bad_amount: object) -> None:
    with pytest.raises(ValidationError):
        _validate_amount(bad_amount)


def test_create_draft_rejects_frozen_recipient_and_unowned_sender(tmp_path: Path) -> None:
    engine, factory, _clock, tx_svc, _priv, ids = _setup_tx_env(tmp_path)
    try:
        with session_scope(factory) as db:
            alice = db.get(User, ids["alice_id"])
            assert alice is not None
            with pytest.raises(SecurityError, match="ACTIVE"):
                tx_svc.create_draft(
                    db,
                    customer=alice,
                    sender_account_id=ids["sender_id"],
                    recipient_account_id=ids["frozen_id"],
                    amount=Decimal("10.00"),
                )
            with pytest.raises(AuthorizationError, match="does not own"):
                tx_svc.create_draft(
                    db,
                    customer=alice,
                    sender_account_id=ids["recipient_id"],
                    recipient_account_id=ids["sender_id"],
                    amount=Decimal("10.00"),
                )
            with pytest.raises(ValidationError, match="must differ"):
                tx_svc.create_draft(
                    db,
                    customer=alice,
                    sender_account_id=ids["sender_id"],
                    recipient_account_id=ids["sender_id"],
                    amount=Decimal("10.00"),
                )
    finally:
        engine.dispose()


def test_expired_and_replayed_challenge_and_invalid_transitions(tmp_path: Path) -> None:
    engine, factory, clock, tx_svc, priv, ids = _setup_tx_env(tmp_path)
    try:
        with session_scope(factory) as db:
            alice = db.get(User, ids["alice_id"])
            officer = db.get(User, ids["officer_id"])
            assert alice is not None and officer is not None

            tx = tx_svc.create_draft(
                db,
                customer=alice,
                sender_account_id=ids["sender_id"],
                recipient_account_id=ids["recipient_id"],
                amount=Decimal("100.00"),
            )
            # DRAFT cannot be executed directly.
            draft_exec = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx.id)
            assert draft_exec.executed is False

            # Issue challenge and let it expire (default TTL 5 min).
            pkg1 = tx_svc.issue_approval_challenge(db, customer=alice, transaction_id=tx.id)
            sig1 = _sign_b64url(priv, pkg1.canonical_payload)
            clock.advance(timedelta(minutes=6))
            with pytest.raises(SecurityError, match="expired"):
                tx_svc.approve_transaction(
                    db,
                    customer=alice,
                    transaction_id=tx.id,
                    challenge_id=pkg1.challenge_id,
                    key_id=ids["key_id"],
                    signature_b64=sig1,
                )

            # Issue fresh challenge, approve, execute once, reject replay & terminal mutations.
            pkg2 = tx_svc.issue_approval_challenge(db, customer=alice, transaction_id=tx.id)
            sig2 = _sign_b64url(priv, pkg2.canonical_payload)
            tx_svc.approve_transaction(
                db,
                customer=alice,
                transaction_id=tx.id,
                challenge_id=pkg2.challenge_id,
                key_id=ids["key_id"],
                signature_b64=sig2,
            )
            with pytest.raises(SecurityError, match="not in DRAFT"):
                tx_svc.approve_transaction(
                    db,
                    customer=alice,
                    transaction_id=tx.id,
                    challenge_id=pkg2.challenge_id,
                    key_id=ids["key_id"],
                    signature_b64=sig2,
                )

            exec1 = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx.id)
            assert exec1.executed is True
            assert exec1.transaction.state is TransactionState.EXECUTED

            # Sequential duplicate execution denied with zero balance change.
            exec2 = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx.id)
            assert exec2.executed is False

            # Terminal EXECUTED transaction cannot be manually rejected.
            with pytest.raises(SecurityError, match="terminal state"):
                tx_svc.reject_transaction(
                    db,
                    officer=officer,
                    transaction_id=tx.id,
                    reason="too late",
                )
    finally:
        engine.dispose()
