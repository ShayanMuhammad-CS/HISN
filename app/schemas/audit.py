"""Pydantic v2 schemas for tamper-evident audit log endpoints."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.audit_log import AuditOutcome


class AuditLogResponse(BaseModel):
    """Read-only representation of one hash-chained audit record."""

    model_config = ConfigDict(from_attributes=True)

    sequence_no: int
    event_id: str
    event_type: str
    actor_id: int | None
    actor_role: str | None
    target_type: str | None
    target_id: str | None
    outcome: AuditOutcome
    event_data_json: str
    occurred_at: datetime
    prev_hash: str
    entry_hash: str


class AuditVerifyResponse(BaseModel):
    """Result of verifying the complete ``audit_logs`` hash chain."""

    is_valid: bool
    checked_count: int
    head_sequence_no: int
    first_compromised_sequence_no: int | None
    reason: str | None
