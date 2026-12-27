"""Tests for session isolation, rollback atomicity, and SQLite concurrency safety."""

import base64
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_db
from app.core.config import Settings
from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.passwords import hash_password
from app.main import create_app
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


def _setup_sqlite_env(tmp_path: Path, initial_balance: Decimal = Decimal("100.00")):
    db_file = tmp_path / "concurrency.sqlite"
    engine = create_db_engine(f"sqlite+pysqlite:///{db_file.as_posix()}")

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
    priv, pub_pem = _rsa_keypair()

    with session_scope(factory) as db:
        db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
        pw_hash = hash_password("synthetic-test-pass")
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
        db.add_all([customer, officer])
        db.flush()

        sender = Account(account_number="PK00HISN10000001", owner_id=customer.id, balance=initial_balance)
        recipient = Account(
            account_number="PK00HISN10000002",
            owner_id=customer.id,
            balance=Decimal("0.00"),
        )
        db.add_all([sender, recipient])
        db.flush()
        key = key_svc.register_public_key(db, user=customer, key_pem=pub_pem)
        ids = {
            "customer_id": customer.id,
            "officer_id": officer.id,
            "sender_id": sender.id,
            "recipient_id": recipient.id,
            "key_id": key.id,
        }

    return engine, factory, settings, tx_svc, priv, ids


def _create_approved_tx(factory, tx_svc: TransactionService, priv, ids: dict[str, int], amount: Decimal) -> str:
    with session_scope(factory) as db:
        customer = db.get(User, ids["customer_id"])
        assert customer is not None
        tx = tx_svc.create_draft(
            db,
            customer=customer,
            sender_account_id=ids["sender_id"],
            recipient_account_id=ids["recipient_id"],
            amount=amount,
        )
        pkg = tx_svc.issue_approval_challenge(db, customer=customer, transaction_id=tx.id)
        sig = _sign_b64url(priv, pkg.canonical_payload)
        tx_svc.approve_transaction(
            db,
            customer=customer,
            transaction_id=tx.id,
            challenge_id=pkg.challenge_id,
            key_id=ids["key_id"],
            signature_b64=sig,
        )
        return tx.id


def test_request_sessions_are_isolated_and_always_closed(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite+pysqlite:///{(tmp_path / 'iso.sqlite').as_posix()}")
    seen_sessions: list[Session] = []
    closed_sessions: list[Session] = []

    class _TrackingSession(Session):
        def close(self) -> None:
            closed_sessions.append(self)
            super().close()

    tracked_factory = sessionmaker(
        bind=engine,
        class_=_TrackingSession,
        autoflush=False,
        expire_on_commit=False,
    )

    settings = Settings(_env_file=None, environment="testing")
    app = create_app(settings=settings, session_factory=tracked_factory)

    @app.get("/_test/session-ok")
    def _ok(db: Annotated[Session, Depends(get_db)]) -> dict[str, int]:
        seen_sessions.append(db)
        return {"count": len(seen_sessions)}

    @app.get("/_test/session-fail")
    def _fail(db: Annotated[Session, Depends(get_db)]) -> None:
        seen_sessions.append(db)
        raise RuntimeError("boom")

    try:
        client = TestClient(app, raise_server_exceptions=False)
        r1 = client.get("/_test/session-ok")
        r2 = client.get("/_test/session-ok")
        r3 = client.get("/_test/session-fail")

        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 500
        assert len(seen_sessions) == 3
        assert seen_sessions[0] is not seen_sessions[1]
        assert seen_sessions[1] is not seen_sessions[2]
        assert seen_sessions[0] is not seen_sessions[2]
        assert closed_sessions == seen_sessions
    finally:
        engine.dispose()


def test_atomic_transfer_rolls_back_when_audit_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, factory, _settings, tx_svc, priv, ids = _setup_sqlite_env(
        tmp_path,
        initial_balance=Decimal("100.00"),
    )
    try:
        tx_id = _create_approved_tx(factory, tx_svc, priv, ids, Decimal("40.00"))

        def _boom(*_args, **_kwargs):
            raise RuntimeError("simulated audit write failure")

        monkeypatch.setattr(tx_svc, "_audit_event", _boom)

        with pytest.raises(RuntimeError, match="simulated audit write failure"), session_scope(
            factory
        ) as db:
            officer = db.get(User, ids["officer_id"])
            assert officer is not None
            tx_svc.execute_transaction(db, officer=officer, transaction_id=tx_id)

        with session_scope(factory) as db:
            sender = db.get(Account, ids["sender_id"])
            recipient = db.get(Account, ids["recipient_id"])
            tx = db.get(Transaction, tx_id)
            assert sender is not None and sender.balance == Decimal("100.00")
            assert recipient is not None and recipient.balance == Decimal("0.00")
            assert tx is not None and tx.state is TransactionState.APPROVED
    finally:
        engine.dispose()


def test_concurrent_duplicate_execution_executes_once(tmp_path: Path) -> None:
    engine, factory, _settings, tx_svc, priv, ids = _setup_sqlite_env(
        tmp_path,
        initial_balance=Decimal("100.00"),
    )
    try:
        tx_id = _create_approved_tx(factory, tx_svc, priv, ids, Decimal("60.00"))
        barrier = threading.Barrier(2)

        def _exec_worker() -> bool:
            barrier.wait(timeout=5)
            with session_scope(factory) as db:
                officer = db.get(User, ids["officer_id"])
                assert officer is not None
                result = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx_id)
                return result.executed

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: _exec_worker(), range(2)))

        assert sorted(outcomes) == [False, True]

        with session_scope(factory) as db:
            sender = db.get(Account, ids["sender_id"])
            recipient = db.get(Account, ids["recipient_id"])
            tx = db.get(Transaction, tx_id)
            assert sender is not None and sender.balance == Decimal("40.00")
            assert recipient is not None and recipient.balance == Decimal("60.00")
            assert tx is not None and tx.state is TransactionState.EXECUTED
    finally:
        engine.dispose()


def test_concurrent_conflicting_transfers_prevent_negative_balance(tmp_path: Path) -> None:
    engine, factory, _settings, tx_svc, priv, ids = _setup_sqlite_env(
        tmp_path,
        initial_balance=Decimal("100.00"),
    )
    try:
        tx1 = _create_approved_tx(factory, tx_svc, priv, ids, Decimal("80.00"))
        tx2 = _create_approved_tx(factory, tx_svc, priv, ids, Decimal("80.00"))
        barrier = threading.Barrier(2)

        def _exec_worker(tx_id: str) -> bool:
            barrier.wait(timeout=5)
            with session_scope(factory) as db:
                officer = db.get(User, ids["officer_id"])
                assert officer is not None
                result = tx_svc.execute_transaction(db, officer=officer, transaction_id=tx_id)
                return result.executed

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(_exec_worker, [tx1, tx2]))

        assert sorted(outcomes) == [False, True]

        with session_scope(factory) as db:
            sender = db.get(Account, ids["sender_id"])
            recipient = db.get(Account, ids["recipient_id"])
            t1 = db.get(Transaction, tx1)
            t2 = db.get(Transaction, tx2)
            assert sender is not None and sender.balance == Decimal("20.00")
            assert recipient is not None and recipient.balance == Decimal("80.00")
            assert t1 is not None and t2 is not None
            assert sorted([t1.state.value, t2.state.value]) == [
                TransactionState.EXECUTED.value,
                TransactionState.REJECTED.value,
            ]
    finally:
        engine.dispose()
