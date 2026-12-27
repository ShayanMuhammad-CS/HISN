"""Public-key lifecycle management service for HISN.

Handles registration, replacement, and revocation of customer RSA (>=2048-bit)
SubjectPublicKeyInfo public keys. Private keys are never accepted or stored.

When a public key is revoked or replaced, every pending ``APPROVED``
transaction approved with that key is immediately transitioned to ``REJECTED``
so execution is blocked and fresh approval with an active key is required.
"""

from collections.abc import Callable
from datetime import datetime

from cryptography.hazmat.primitives import serialization
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.clock import ensure_utc, utc_now
from app.core.crypto import load_rsa_public_key_pem, public_key_fingerprint_sha256
from app.core.exceptions import AuthorizationError, SecurityError, ValidationError
from app.models.audit_log import AuditOutcome
from app.models.public_key import PublicKey, PublicKeyStatus
from app.models.transaction import Transaction, TransactionState
from app.models.user import User, UserRole
from app.services.audit_service import AuditService

_MAX_REASON_LEN = 255


def _require_security_admin(actor: User) -> None:
    if not actor.is_active or actor.role is not UserRole.SECURITY_ADMIN:
        raise AuthorizationError("Only an active Security Administrator can manage key lifecycle.")


def _validate_reason(reason: object) -> str:
    if not isinstance(reason, str):
        raise TypeError("reason must be a string.")
    stripped = reason.strip()
    if not stripped or len(stripped) > _MAX_REASON_LEN:
        raise ValidationError(f"reason must be non-empty and at most {_MAX_REASON_LEN} characters.")
    return stripped


class KeyService:
    """Manages customer public-key registration, replacement, and revocation."""

    def __init__(
        self,
        *,
        audit_service: AuditService | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._audit = audit_service
        self._clock = clock

    def _now(self) -> datetime:
        return ensure_utc(self._clock()).replace(microsecond=0)

    def _block_pending_transactions(
        self,
        db: Session,
        *,
        signing_key_id: int,
        reason: str,
        now: datetime,
    ) -> list[str]:
        """Reject every pending APPROVED transaction bound to ``signing_key_id``."""
        pending = db.scalars(
            select(Transaction)
            .where(
                Transaction.signing_key_id == signing_key_id,
                Transaction.state == TransactionState.APPROVED,
            )
            .with_for_update()
        ).all()

        blocked_ids: list[str] = []
        for tx in pending:
            tx.state = TransactionState.REJECTED
            tx.failure_reason = reason[:_MAX_REASON_LEN]
            tx.updated_at = now
            blocked_ids.append(tx.id)
        return blocked_ids

    def _audit_event(
        self,
        db: Session,
        *,
        event_type: str,
        actor: User | None,
        key: PublicKey,
        outcome: AuditOutcome,
        extra: dict[str, object] | None = None,
    ) -> None:
        if self._audit is None:
            return
        data: dict[str, object] = {
            "owner_id": key.user_id,
            "fingerprint_sha256": key.fingerprint_sha256,
            "status": key.status.value,
        }
        if extra:
            data.update(extra)
        self._audit.append_event(
            db,
            event_type=event_type,
            outcome=outcome,
            actor_id=actor.id if actor is not None else None,
            actor_role=actor.role.value if actor is not None else None,
            target_type="PUBLIC_KEY",
            target_id=str(key.id),
            event_data=data,
        )

    def get_active_public_key(
        self,
        db: Session,
        *,
        key_id: int,
        user_id: int,
    ) -> PublicKey:
        """Return an ACTIVE public key owned by ``user_id``, or raise SecurityError."""
        key = db.get(PublicKey, key_id)
        if key is None:
            raise SecurityError("Public key not found.")
        if key.user_id != user_id:
            raise SecurityError("Public key does not belong to this customer.")
        if key.status is not PublicKeyStatus.ACTIVE:
            raise SecurityError("Public key is not active.")
        return key

    def register_public_key(
        self,
        db: Session,
        *,
        user: User,
        key_pem: str | bytes,
        actor: User | None = None,
    ) -> PublicKey:
        """Validate and register an RSA (>=2048-bit) SPKI public key for ``user``."""
        if not user.is_active:
            raise SecurityError("Cannot register a public key for an inactive user.")

        parsed_key = load_rsa_public_key_pem(key_pem)
        fingerprint = public_key_fingerprint_sha256(parsed_key)
        canonical_pem = parsed_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

        existing = db.execute(
            select(PublicKey.id).where(PublicKey.fingerprint_sha256 == fingerprint)
        ).scalar_one_or_none()
        if existing is not None:
            raise SecurityError("Public key is already registered.")

        now = self._now()
        record = PublicKey(
            user_id=user.id,
            key_pem=canonical_pem,
            fingerprint_sha256=fingerprint,
            algorithm="RSA-PSS-SHA256",
            modulus_bits=parsed_key.key_size,
            status=PublicKeyStatus.ACTIVE,
            created_at=now,
        )
        try:
            with db.begin_nested():
                db.add(record)
                db.flush()
        except IntegrityError as exc:
            raise SecurityError("Public key is already registered.") from exc

        self._audit_event(
            db,
            event_type="KEY_REGISTER",
            actor=actor or user,
            key=record,
            outcome=AuditOutcome.SUCCESS,
        )
        return record

    def replace_public_key(
        self,
        db: Session,
        *,
        old_key_id: int,
        new_key_pem: str | bytes,
        actor: User,
        reason: str = "Scheduled key replacement",
    ) -> tuple[PublicKey, PublicKey, list[str]]:
        """Replace an active public key and reject all pending APPROVED transactions."""
        _require_security_admin(actor)
        valid_reason = _validate_reason(reason)

        old_key = db.execute(
            select(PublicKey).where(PublicKey.id == old_key_id).with_for_update()
        ).scalar_one_or_none()
        if old_key is None:
            raise SecurityError("Public key not found.")
        if old_key.status is not PublicKeyStatus.ACTIVE:
            raise SecurityError("Only an active public key can be replaced.")

        owner = db.get(User, old_key.user_id)
        if owner is None or not owner.is_active:
            raise SecurityError("Key owner is inactive or missing.")

        new_key = self.register_public_key(db, user=owner, key_pem=new_key_pem, actor=actor)
        now = self._now()

        old_key.status = PublicKeyStatus.REPLACED
        old_key.replaced_by_key_id = new_key.id
        old_key.revoked_at = now
        old_key.revocation_reason = valid_reason

        blocked_ids = self._block_pending_transactions(
            db,
            signing_key_id=old_key.id,
            reason=f"Signing key {old_key.id} replaced",
            now=now,
        )
        db.flush()

        self._audit_event(
            db,
            event_type="KEY_REPLACE",
            actor=actor,
            key=old_key,
            outcome=AuditOutcome.SUCCESS,
            extra={
                "replaced_by_key_id": new_key.id,
                "blocked_transaction_count": len(blocked_ids),
            },
        )
        return old_key, new_key, blocked_ids

    def revoke_public_key(
        self,
        db: Session,
        *,
        key_id: int,
        actor: User,
        reason: str,
    ) -> tuple[PublicKey, list[str]]:
        """Revoke a public key and reject all pending APPROVED transactions signed with it."""
        _require_security_admin(actor)
        valid_reason = _validate_reason(reason)

        key = db.execute(
            select(PublicKey).where(PublicKey.id == key_id).with_for_update()
        ).scalar_one_or_none()
        if key is None:
            raise SecurityError("Public key not found.")

        now = self._now()
        if key.status is not PublicKeyStatus.REVOKED:
            key.status = PublicKeyStatus.REVOKED
            key.revoked_at = now
            key.revocation_reason = valid_reason

        blocked_ids = self._block_pending_transactions(
            db,
            signing_key_id=key.id,
            reason=f"Signing key {key.id} revoked",
            now=now,
        )
        db.flush()

        self._audit_event(
            db,
            event_type="KEY_REVOKE",
            actor=actor,
            key=key,
            outcome=AuditOutcome.SUCCESS,
            extra={
                "reason": valid_reason,
                "blocked_transaction_count": len(blocked_ids),
            },
        )
        return key, blocked_ids
