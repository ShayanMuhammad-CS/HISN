"""Transaction authorization and atomic execution service for HISN.

Implements the server-enforced lifecycle from ``docs/ARCHITECTURE.md``:
``DRAFT`` -> approval challenge -> client-side RSA-PSS/SHA-256 ``APPROVED`` ->
authoritative final atomic verification -> ``EXECUTED`` / ``REJECTED`` / ``EXPIRED``.

All monetary arithmetic uses ``Decimal`` (never ``float``), all timestamps are
server UTC, and failed final-verification checks persist terminal state and
audit records with zero balance change.
"""

import base64
import binascii
import hashlib
import hmac
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.canonical import CanonicalTransactionPayload, serialize_canonical_transaction
from app.core.clock import ensure_utc, utc_now
from app.core.config import Settings
from app.core.crypto import verify_rsa_pss_signature
from app.core.exceptions import AuthorizationError, SecurityError, ValidationError
from app.models.account import Account, AccountStatus
from app.models.approval_challenge import ApprovalChallenge
from app.models.audit_log import AuditOutcome
from app.models.public_key import PublicKey, PublicKeyStatus
from app.models.transaction import Transaction, TransactionState
from app.models.user import User, UserRole
from app.services.audit_service import AuditService

_MAX_REASON_LEN = 255
_NONCE_BYTES = 32
_UNPADDED_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclass(frozen=True, slots=True)
class ApprovalChallengePackage:
    """Challenge and canonical payload returned to the customer browser for signing."""

    challenge_id: str
    transaction_id: str
    nonce_b64: str
    expires_at: datetime
    canonical_payload: bytes
    canonical_payload_dict: dict[str, str | int]


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Outcome of a Bank Officer's authoritative execution attempt."""

    transaction: Transaction
    executed: bool
    reason: str | None = None


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode_strict(value: str) -> bytes:
    if not isinstance(value, str) or not value or not _UNPADDED_B64URL_RE.fullmatch(value):
        raise SecurityError("Invalid Base64URL signature encoding.")
    padded = value + ("=" * (-len(value) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise SecurityError("Invalid Base64URL signature encoding.") from exc
    if _b64url_encode(decoded) != value:
        raise SecurityError("Non-canonical Base64URL signature encoding.")
    return decoded


def _require_role(actor: User, role: UserRole) -> None:
    if not actor.is_active or actor.role is not role:
        raise AuthorizationError(f"Only an active {role.value} may perform this action.")


def _validate_amount(amount: object) -> Decimal:
    if isinstance(amount, (bool, float)) or not isinstance(amount, Decimal):
        raise ValidationError("amount must be a Decimal (never float).")
    if not amount.is_finite() or amount <= 0:
        raise ValidationError("amount must be a positive finite Decimal.")
    if amount > Decimal("9999999999999999.99"):
        raise ValidationError("amount exceeds DECIMAL(18,2) maximum.")
    try:
        quantized = amount.quantize(Decimal("0.01"))
    except InvalidOperation as exc:
        raise ValidationError("amount must have at most 2 decimal places.") from exc
    if quantized != amount:
        raise ValidationError("amount must have at most 2 decimal places.")
    return quantized


def _build_canonical_model(tx: Transaction, nonce_b64: str) -> CanonicalTransactionPayload:
    return CanonicalTransactionPayload(
        version=1,
        transaction_id=tx.id,
        customer_id=tx.customer_id,
        sender_account_id=tx.sender_account_id,
        recipient_account_id=tx.recipient_account_id,
        amount=tx.amount,
        currency="PKR",
        challenge=nonce_b64,
        expires_at=_as_utc(tx.expires_at),
    )


class TransactionService:
    """Enforces HISN transaction lifecycle, signature verification, and atomic execution."""

    def __init__(
        self,
        settings: Settings,
        *,
        audit_service: AuditService | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._settings = settings
        self._audit = audit_service
        self._clock = clock

    def _now(self) -> datetime:
        return ensure_utc(self._clock()).replace(microsecond=0)

    def _audit_event(
        self,
        db: Session,
        *,
        event_type: str,
        outcome: AuditOutcome,
        actor: User | None,
        tx: Transaction,
        extra: dict[str, object] | None = None,
    ) -> None:
        if self._audit is None:
            return
        data: dict[str, object] = {
            "state": tx.state.value,
            "amount": f"{tx.amount:.2f}",
            "currency": tx.currency,
        }
        if extra:
            data.update(extra)
        self._audit.append_event(
            db,
            event_type=event_type,
            outcome=outcome,
            actor_id=actor.id if actor is not None else None,
            actor_role=actor.role.value if actor is not None else None,
            target_type="TRANSACTION",
            target_id=tx.id,
            event_data=data,
        )

    def create_draft(
        self,
        db: Session,
        *,
        customer: User,
        sender_account_id: int,
        recipient_account_id: int,
        amount: Decimal,
    ) -> Transaction:
        """Create a new DRAFT PKR transfer owned by ``customer``."""
        _require_role(customer, UserRole.CUSTOMER)
        valid_amount = _validate_amount(amount)

        if sender_account_id == recipient_account_id:
            raise ValidationError("sender_account_id and recipient_account_id must differ.")

        sender = db.get(Account, sender_account_id)
        recipient = db.get(Account, recipient_account_id)
        if sender is None or recipient is None:
            raise SecurityError("Sender or recipient account not found.")
        if sender.owner_id != customer.id:
            raise AuthorizationError("Customer does not own the sender account.")
        if sender.status is not AccountStatus.ACTIVE or recipient.status is not AccountStatus.ACTIVE:
            raise SecurityError("Both accounts must be ACTIVE.")
        if sender.currency != "PKR" or recipient.currency != "PKR":
            raise SecurityError("Only PKR transfers are supported.")

        now = self._now()
        tx = Transaction(
            customer_id=customer.id,
            sender_account_id=sender.id,
            recipient_account_id=recipient.id,
            amount=valid_amount,
            currency="PKR",
            state=TransactionState.DRAFT,
            expires_at=now + timedelta(seconds=self._settings.transaction_expiry_seconds),
            created_at=now,
            updated_at=now,
        )
        db.add(tx)
        db.flush()

        self._audit_event(db, event_type="TX_CREATE", outcome=AuditOutcome.SUCCESS, actor=customer, tx=tx)
        return tx

    def issue_approval_challenge(
        self,
        db: Session,
        *,
        customer: User,
        transaction_id: str,
    ) -> ApprovalChallengePackage:
        """Issue a one-time 256-bit CSPRNG challenge and canonical payload for signing."""
        _require_role(customer, UserRole.CUSTOMER)

        tx = db.execute(
            select(Transaction).where(Transaction.id == transaction_id).with_for_update()
        ).scalar_one_or_none()
        if tx is None:
            raise SecurityError("Transaction not found.")
        if tx.customer_id != customer.id:
            raise AuthorizationError("Customer does not own this transaction.")
        if tx.state is not TransactionState.DRAFT:
            raise SecurityError(f"Cannot issue challenge for transaction in state {tx.state.value}.")

        now = self._now()
        if now >= _as_utc(tx.expires_at):
            raise SecurityError("Transaction has expired.")

        challenge_exp = min(
            now + timedelta(seconds=self._settings.approval_challenge_ttl_seconds),
            _as_utc(tx.expires_at),
        )
        nonce_b64 = _b64url_encode(os.urandom(_NONCE_BYTES))
        challenge = ApprovalChallenge(
            transaction_id=tx.id,
            customer_id=customer.id,
            nonce_b64=nonce_b64,
            expires_at=challenge_exp,
            created_at=now,
        )
        db.add(challenge)
        db.flush()

        model = _build_canonical_model(tx, nonce_b64)
        canonical_bytes = serialize_canonical_transaction(model)

        self._audit_event(
            db,
            event_type="TX_CHALLENGE_ISSUED",
            outcome=AuditOutcome.SUCCESS,
            actor=customer,
            tx=tx,
            extra={"challenge_id": challenge.id},
        )
        return ApprovalChallengePackage(
            challenge_id=challenge.id,
            transaction_id=tx.id,
            nonce_b64=nonce_b64,
            expires_at=challenge_exp,
            canonical_payload=canonical_bytes,
            canonical_payload_dict=model.to_canonical_dict(),
        )

    def approve_transaction(
        self,
        db: Session,
        *,
        customer: User,
        transaction_id: str,
        challenge_id: str,
        key_id: int,
        signature_b64: str,
    ) -> Transaction:
        """Consume one-time challenge, verify RSA-PSS signature, and mark tx APPROVED."""
        _require_role(customer, UserRole.CUSTOMER)

        tx = db.execute(
            select(Transaction).where(Transaction.id == transaction_id).with_for_update()
        ).scalar_one_or_none()
        if tx is None:
            raise SecurityError("Transaction not found.")
        if tx.customer_id != customer.id:
            raise AuthorizationError("Customer does not own this transaction.")
        if tx.state is not TransactionState.DRAFT:
            raise SecurityError(f"Transaction is not in DRAFT state (got {tx.state.value}).")

        now = self._now()
        if now >= _as_utc(tx.expires_at):
            raise SecurityError("Transaction has expired.")

        key = db.get(PublicKey, key_id)
        if key is None or key.user_id != customer.id or key.status is not PublicKeyStatus.ACTIVE:
            raise SecurityError("Signing public key is missing, unowned, or not active.")

        # Atomic one-time challenge consumption.
        consume_result = db.execute(
            update(ApprovalChallenge)
            .where(
                ApprovalChallenge.id == challenge_id,
                ApprovalChallenge.transaction_id == tx.id,
                ApprovalChallenge.customer_id == customer.id,
                ApprovalChallenge.consumed_at.is_(None),
                ApprovalChallenge.expires_at > now,
            )
            .values(consumed_at=now)
        )
        if consume_result.rowcount != 1:
            raise SecurityError("Challenge is invalid, expired, or already consumed.")

        challenge = db.get(ApprovalChallenge, challenge_id)
        assert challenge is not None

        model = _build_canonical_model(tx, challenge.nonce_b64)
        canonical_bytes = serialize_canonical_transaction(model)
        signature_bytes = _b64url_decode_strict(signature_b64)

        if not verify_rsa_pss_signature(key.key_pem, canonical_bytes, signature_bytes):
            raise SecurityError("Invalid RSA-PSS transaction approval signature.")

        payload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
        tx.challenge_id = challenge.id
        tx.signing_key_id = key.id
        tx.canonical_payload = canonical_bytes.decode("utf-8")
        tx.payload_sha256 = payload_sha256
        tx.signature_b64 = signature_b64
        tx.approved_at = now
        tx.state = TransactionState.APPROVED
        tx.updated_at = now
        db.flush()

        self._audit_event(
            db,
            event_type="TX_APPROVE",
            outcome=AuditOutcome.SUCCESS,
            actor=customer,
            tx=tx,
            extra={"signing_key_id": key.id, "challenge_id": challenge.id},
        )
        return tx

    def _fail_execution(
        self,
        db: Session,
        *,
        tx: Transaction,
        officer: User,
        new_state: TransactionState,
        event_type: str,
        reason: str,
        now: datetime,
    ) -> ExecutionResult:
        tx.state = new_state
        tx.failure_reason = reason[:_MAX_REASON_LEN]
        tx.updated_at = now
        db.flush()
        self._audit_event(
            db,
            event_type=event_type,
            outcome=AuditOutcome.DENIED,
            actor=officer,
            tx=tx,
            extra={"reason": tx.failure_reason},
        )
        return ExecutionResult(transaction=tx, executed=False, reason=tx.failure_reason)

    def execute_transaction(
        self,
        db: Session,
        *,
        officer: User,
        transaction_id: str,
    ) -> ExecutionResult:
        """Perform authoritative final verification and atomic PKR balance transfer.

        Expected verification failures persist terminal ``EXPIRED`` / ``REJECTED``
        state and audit logs with zero balance change, returning ``executed=False``.
        """
        _require_role(officer, UserRole.BANK_OFFICER)

        tx = db.execute(
            select(Transaction).where(Transaction.id == transaction_id).with_for_update()
        ).scalar_one_or_none()
        if tx is None:
            raise SecurityError("Transaction not found.")

        now = self._now()

        if tx.state is not TransactionState.APPROVED:
            reason = f"Transaction is not executable in state {tx.state.value}."
            self._audit_event(
                db,
                event_type="TX_EXECUTE_DENIED",
                outcome=AuditOutcome.DENIED,
                actor=officer,
                tx=tx,
                extra={"reason": reason},
            )
            return ExecutionResult(transaction=tx, executed=False, reason=reason)

        if now >= _as_utc(tx.expires_at):
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.EXPIRED,
                event_type="TX_EXPIRE",
                reason="Transaction has expired.",
                now=now,
            )

        if (
            tx.signing_key_id is None
            or tx.challenge_id is None
            or not tx.signature_b64
            or not tx.payload_sha256
        ):
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="Transaction is missing required approval metadata.",
                now=now,
            )

        key = db.get(PublicKey, tx.signing_key_id)
        if key is None or key.user_id != tx.customer_id or key.status is not PublicKeyStatus.ACTIVE:
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="Signing key is missing, unowned, or no longer active.",
                now=now,
            )

        challenge = db.get(ApprovalChallenge, tx.challenge_id)
        if (
            challenge is None
            or challenge.transaction_id != tx.id
            or challenge.customer_id != tx.customer_id
            or challenge.consumed_at is None
        ):
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="Approval challenge record is invalid or unconsumed.",
                now=now,
            )

        # Reconstruct canonical payload from the locked authoritative DB row.
        canonical_bytes = serialize_canonical_transaction(
            _build_canonical_model(tx, challenge.nonce_b64)
        )
        recomputed_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
        if not hmac.compare_digest(recomputed_sha256, tx.payload_sha256):
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_TAMPER_DETECTED",
                reason="Canonical payload digest mismatch.",
                now=now,
            )

        try:
            signature_bytes = _b64url_decode_strict(tx.signature_b64)
        except SecurityError:
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_TAMPER_DETECTED",
                reason="Malformed stored signature.",
                now=now,
            )

        if not verify_rsa_pss_signature(key.key_pem, canonical_bytes, signature_bytes):
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_TAMPER_DETECTED",
                reason="RSA-PSS signature verification failed.",
                now=now,
            )

        # Lock both accounts in ascending id order to prevent deadlocks.
        account_ids = sorted([tx.sender_account_id, tx.recipient_account_id])
        locked_accounts = {
            acct.id: acct
            for acct in db.scalars(
                select(Account)
                .where(Account.id.in_(account_ids))
                .order_by(Account.id.asc())
                .with_for_update()
            ).all()
        }
        sender = locked_accounts.get(tx.sender_account_id)
        recipient = locked_accounts.get(tx.recipient_account_id)
        if sender is None or recipient is None:
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="Sender or recipient account not found.",
                now=now,
            )
        if sender.status is not AccountStatus.ACTIVE or recipient.status is not AccountStatus.ACTIVE:
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="One or both accounts are not ACTIVE.",
                now=now,
            )
        if sender.currency != "PKR" or recipient.currency != "PKR":
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="Currency mismatch.",
                now=now,
            )
        if sender.balance < tx.amount:
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="Insufficient balance.",
                now=now,
            )

        # Atomically claim APPROVED -> EXECUTED via conditional UPDATE.
        # Guards against duplicate execution on both MySQL and SQLite (where
        # SELECT ... FOR UPDATE is a no-op).
        claim_result = db.execute(
            update(Transaction)
            .where(
                Transaction.id == tx.id,
                Transaction.state == TransactionState.APPROVED,
            )
            .values(
                state=TransactionState.EXECUTED,
                executed_at=now,
                executed_by_id=officer.id,
                updated_at=now,
            )
        )
        if claim_result.rowcount != 1:
            db.refresh(tx)
            reason = f"Transaction is not executable in state {tx.state.value}."
            self._audit_event(
                db,
                event_type="TX_EXECUTE_DENIED",
                outcome=AuditOutcome.DENIED,
                actor=officer,
                tx=tx,
                extra={"reason": reason},
            )
            return ExecutionResult(transaction=tx, executed=False, reason=reason)

        # Atomic conditional sender debit prevents negative balances under concurrency.
        debit_result = db.execute(
            update(Account)
            .where(
                Account.id == sender.id,
                Account.status == AccountStatus.ACTIVE,
                Account.currency == "PKR",
                Account.balance >= tx.amount,
            )
            .values(balance=Account.balance - tx.amount)
        )
        if debit_result.rowcount != 1:
            # Reset execution metadata and persist terminal REJECTED state.
            db.execute(
                update(Transaction)
                .where(Transaction.id == tx.id)
                .values(
                    state=TransactionState.APPROVED,
                    executed_at=None,
                    executed_by_id=None,
                    updated_at=now,
                )
            )
            db.refresh(tx)
            return self._fail_execution(
                db,
                tx=tx,
                officer=officer,
                new_state=TransactionState.REJECTED,
                event_type="TX_REJECT",
                reason="Insufficient balance.",
                now=now,
            )

        credit_result = db.execute(
            update(Account)
            .where(
                Account.id == recipient.id,
                Account.status == AccountStatus.ACTIVE,
                Account.currency == "PKR",
            )
            .values(balance=Account.balance + tx.amount)
        )
        if credit_result.rowcount != 1:
            # Abort so the outer session rollback reverts both claim and debit atomically.
            raise SecurityError("Recipient account is unavailable for credit.")

        db.refresh(tx)
        db.refresh(sender)
        db.refresh(recipient)

        self._audit_event(
            db,
            event_type="TX_EXECUTE",
            outcome=AuditOutcome.SUCCESS,
            actor=officer,
            tx=tx,
            extra={
                "sender_account_id": sender.id,
                "recipient_account_id": recipient.id,
                "signing_key_id": key.id,
            },
        )
        return ExecutionResult(transaction=tx, executed=True)

    def reject_transaction(
        self,
        db: Session,
        *,
        officer: User,
        transaction_id: str,
        reason: str,
    ) -> Transaction:
        """Manually reject a non-terminal DRAFT or APPROVED transaction."""
        _require_role(officer, UserRole.BANK_OFFICER)
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError("reason must be a non-empty string.")

        tx = db.execute(
            select(Transaction).where(Transaction.id == transaction_id).with_for_update()
        ).scalar_one_or_none()
        if tx is None:
            raise SecurityError("Transaction not found.")
        if tx.state not in (TransactionState.DRAFT, TransactionState.APPROVED):
            raise SecurityError(f"Cannot reject transaction in terminal state {tx.state.value}.")

        now = self._now()
        tx.state = TransactionState.REJECTED
        tx.failure_reason = reason.strip()[:_MAX_REASON_LEN]
        tx.updated_at = now
        db.flush()

        self._audit_event(
            db,
            event_type="TX_REJECT",
            outcome=AuditOutcome.SUCCESS,
            actor=officer,
            tx=tx,
            extra={"reason": tx.failure_reason},
        )
        return tx
