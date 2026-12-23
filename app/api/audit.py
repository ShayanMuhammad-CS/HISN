"""Read-only audit log and hash-chain verification endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_audit_service, get_db, require_roles
from app.models.audit_log import AuditLog
from app.models.user import User, UserRole
from app.schemas.audit import AuditLogResponse, AuditVerifyResponse
from app.services.audit_service import AuditService

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("", response_model=list[AuditLogResponse])
def list_audit_logs(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[
        User,
        Depends(require_roles(UserRole.BANK_OFFICER, UserRole.SECURITY_ADMIN)),
    ],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditLogResponse]:
    """Return recent audit log entries (read-only)."""
    rows = db.scalars(
        select(AuditLog).order_by(AuditLog.sequence_no.desc()).limit(limit)
    ).all()
    return [AuditLogResponse.model_validate(row) for row in rows]


@router.get("/verify", response_model=AuditVerifyResponse)
def verify_audit_chain(
    db: Annotated[Session, Depends(get_db)],
    audit_service: Annotated[AuditService, Depends(get_audit_service)],
    _admin: Annotated[User, Depends(require_roles(UserRole.SECURITY_ADMIN))],
) -> AuditVerifyResponse:
    """Verify SHA-256 hash-chain continuity and head integrity."""
    result = audit_service.verify_chain(db)
    return AuditVerifyResponse(
        is_valid=result.is_valid,
        checked_count=result.checked_count,
        head_sequence_no=result.head_sequence_no,
        first_compromised_sequence_no=result.first_compromised_sequence_no,
        reason=result.reason,
    )
