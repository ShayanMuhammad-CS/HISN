"""Tamper-evident SHA-256 hash-chained audit service for HISN.

Serializes appends via ``SELECT ... FOR UPDATE`` on the singleton
``audit_chain_head`` row (``id = 1``) so concurrent transactions cannot fork
the chain and rolled-back transactions do not leave sequence gaps.

Note: Local hash chaining has no external checkpoint anchor in this semester
prototype; see ``docs/ARCHITECTURE.md`` Section 8 for documented limitations.
"""

import hashlib
import hmac
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.clock import ensure_utc, format_utc_iso, utc_now
from app.models.audit_log import GENESIS_HASH, AuditChainHead, AuditLog, AuditOutcome


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    """Outcome of verifying the complete ``audit_logs`` hash chain."""

    is_valid: bool
    checked_count: int
    head_sequence_no: int
    first_compromised_sequence_no: int | None = None
    reason: str | None = None


def _as_utc(value: datetime) -> datetime:
    """Normalize DB-loaded datetimes to UTC (SQLite drops tzinfo on read)."""
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _canonical_event_json(
    *,
    sequence_no: int,
    event_id: str,
    event_type: str,
    actor_id: int | None,
    actor_role: str | None,
    target_type: str | None,
    target_id: str | None,
    outcome: AuditOutcome,
    event_data_json: str,
    occurred_at: datetime,
) -> str:
    return json.dumps(
        {
            "actor_id": actor_id,
            "actor_role": actor_role,
            "event_data_json": event_data_json,
            "event_id": event_id,
            "event_type": event_type,
            "occurred_at": format_utc_iso(_as_utc(occurred_at)),
            "outcome": outcome.value,
            "sequence_no": sequence_no,
            "target_id": target_id,
            "target_type": target_type,
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=False,
    )


def compute_entry_hash(prev_hash: str, canonical_event_string: str) -> str:
    """Compute SHA-256 hex digest for ``prev_hash + '|' + canonical_event_string``."""
    material = f"{prev_hash}|{canonical_event_string}".encode()
    return hashlib.sha256(material).hexdigest()


def _serialize_event_data(event_data: dict[str, Any] | None) -> str:
    if event_data is None:
        return "{}"
    if not isinstance(event_data, dict):
        raise TypeError("event_data must be a dict or None.")
    return json.dumps(
        event_data,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=False,
    )


class AuditService:
    """Appends and verifies tamper-evident audit log entries."""

    def __init__(self, *, clock: Callable[[], datetime] = utc_now) -> None:
        self._clock = clock

    def _now(self) -> datetime:
        return ensure_utc(self._clock()).replace(microsecond=0)

    def append_event(
        self,
        db: Session,
        *,
        event_type: str,
        outcome: AuditOutcome,
        actor_id: int | None = None,
        actor_role: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        event_data: dict[str, Any] | None = None,
    ) -> AuditLog:
        """Append one hash-chained audit record under the ``audit_chain_head`` lock."""
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string.")
        if not isinstance(outcome, AuditOutcome):
            raise TypeError("outcome must be an AuditOutcome enum value.")

        event_data_json = _serialize_event_data(event_data)

        head = db.execute(
            select(AuditChainHead).where(AuditChainHead.id == 1).with_for_update()
        ).scalar_one_or_none()
        if head is None:
            raise RuntimeError("audit_chain_head singleton row (id=1) is missing.")

        prev_sequence_no = head.last_sequence_no
        sequence_no = prev_sequence_no + 1
        prev_hash = head.last_entry_hash
        event_id = str(uuid.uuid4())
        occurred_at = self._now()

        canonical = _canonical_event_json(
            sequence_no=sequence_no,
            event_id=event_id,
            event_type=event_type,
            actor_id=actor_id,
            actor_role=actor_role,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            event_data_json=event_data_json,
            occurred_at=occurred_at,
        )
        entry_hash = compute_entry_hash(prev_hash, canonical)

        entry = AuditLog(
            sequence_no=sequence_no,
            event_id=event_id,
            event_type=event_type,
            actor_id=actor_id,
            actor_role=actor_role,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            event_data_json=event_data_json,
            occurred_at=occurred_at,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        db.add(entry)

        # Conditional update guards against chain forks even if a backend
        # ignores SELECT ... FOR UPDATE.
        head_update = db.execute(
            update(AuditChainHead)
            .where(
                AuditChainHead.id == 1,
                AuditChainHead.last_sequence_no == prev_sequence_no,
                AuditChainHead.last_entry_hash == prev_hash,
            )
            .values(
                last_sequence_no=sequence_no,
                last_entry_hash=entry_hash,
                updated_at=occurred_at,
            )
        )
        if head_update.rowcount != 1:
            raise RuntimeError("Concurrent audit chain head modification detected.")

        db.flush()
        db.refresh(head)
        return entry

    def verify_chain(self, db: Session) -> AuditVerificationResult:
        """Walk all ``audit_logs`` rows and verify sequence, hash links, and head."""
        head = db.execute(
            select(AuditChainHead).where(AuditChainHead.id == 1)
        ).scalar_one_or_none()
        if head is None:
            return AuditVerificationResult(
                is_valid=False,
                checked_count=0,
                head_sequence_no=0,
                first_compromised_sequence_no=None,
                reason="audit_chain_head singleton row (id=1) is missing.",
            )

        rows = db.scalars(select(AuditLog).order_by(AuditLog.sequence_no.asc())).all()
        expected_seq = 1
        expected_prev_hash = GENESIS_HASH
        checked = 0

        for row in rows:
            if row.sequence_no != expected_seq:
                return AuditVerificationResult(
                    is_valid=False,
                    checked_count=checked,
                    head_sequence_no=head.last_sequence_no,
                    first_compromised_sequence_no=expected_seq,
                    reason=f"Sequence gap or mismatch: expected {expected_seq}, "
                    f"found {row.sequence_no}.",
                )

            if not hmac.compare_digest(row.prev_hash, expected_prev_hash):
                return AuditVerificationResult(
                    is_valid=False,
                    checked_count=checked,
                    head_sequence_no=head.last_sequence_no,
                    first_compromised_sequence_no=row.sequence_no,
                    reason=f"Broken prev_hash link at sequence_no {row.sequence_no}.",
                )

            canonical = _canonical_event_json(
                sequence_no=row.sequence_no,
                event_id=row.event_id,
                event_type=row.event_type,
                actor_id=row.actor_id,
                actor_role=row.actor_role,
                target_type=row.target_type,
                target_id=row.target_id,
                outcome=row.outcome,
                event_data_json=row.event_data_json,
                occurred_at=row.occurred_at,
            )
            recomputed = compute_entry_hash(row.prev_hash, canonical)
            if not hmac.compare_digest(row.entry_hash, recomputed):
                return AuditVerificationResult(
                    is_valid=False,
                    checked_count=checked,
                    head_sequence_no=head.last_sequence_no,
                    first_compromised_sequence_no=row.sequence_no,
                    reason=f"Hash mismatch at sequence_no {row.sequence_no}.",
                )

            expected_prev_hash = row.entry_hash
            expected_seq += 1
            checked += 1

        last_seq = expected_seq - 1
        if last_seq != head.last_sequence_no or not hmac.compare_digest(
            expected_prev_hash, head.last_entry_hash
        ):
            return AuditVerificationResult(
                is_valid=False,
                checked_count=checked,
                head_sequence_no=head.last_sequence_no,
                first_compromised_sequence_no=last_seq + 1,
                reason="audit_chain_head does not match final audit_logs entry.",
            )

        return AuditVerificationResult(
            is_valid=True,
            checked_count=checked,
            head_sequence_no=head.last_sequence_no,
        )
