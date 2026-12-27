"""Authentication (AS) and Ticket-Granting Service (TGS) endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_audit_service, get_current_user, get_db, get_ticket_service
from app.core.exceptions import AuthenticationError
from app.core.passwords import hash_password, verify_password
from app.models.audit_log import AuditOutcome
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    LoginResponse,
    ServiceTicketRequest,
    ServiceTicketResponse,
    UserResponse,
)
from app.services.audit_service import AuditService
from app.services.ticket_service import TicketService

router = APIRouter(tags=["auth"])

# Dummy Argon2id hash used to equalize login timing for unknown/inactive users.
_DUMMY_PASSWORD_HASH = hash_password("hisn-dummy-timing-equalizer")


@router.post("/auth/login", response_model=LoginResponse)
def login_as(
    body: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
    ticket_service: Annotated[TicketService, Depends(get_ticket_service)],
    audit_service: Annotated[AuditService, Depends(get_audit_service)],
) -> LoginResponse:
    """AS endpoint: verify Argon2id credentials and issue an 8-hour TGT."""
    user = db.execute(select(User).where(User.username == body.username)).scalar_one_or_none()
    candidate_hash = user.password_hash if user is not None else _DUMMY_PASSWORD_HASH
    password_ok = (
        verify_password(body.password, candidate_hash) if body.password.strip() else False
    )
    if user is None or not user.is_active or not password_ok:
        audit_service.append_event(
            db,
            event_type="AUTH_LOGIN",
            outcome=AuditOutcome.DENIED,
            actor_id=user.id if user is not None else None,
            actor_role=user.role.value if user is not None else None,
            target_type="USER",
            target_id=body.username,
            event_data={"reason": "invalid_credentials"},
        )
        db.commit()
        raise AuthenticationError("Invalid username or password.")

    tgt = ticket_service.issue_tgt(db, user=user)
    audit_service.append_event(
        db,
        event_type="AUTH_LOGIN",
        outcome=AuditOutcome.SUCCESS,
        actor_id=user.id,
        actor_role=user.role.value,
        target_type="TICKET",
        target_id=tgt.jti,
        event_data={"ticket_type": "TGT"},
    )
    db.commit()
    return LoginResponse(
        tgt_token=tgt.token,
        jti=tgt.jti,
        user_id=tgt.user_id,
        role=user.role,
        expires_at=tgt.expires_at,
        session_key_b64=tgt.session_key_b64,
    )


@router.post("/auth/ticket", response_model=ServiceTicketResponse)
def exchange_service_ticket(
    body: ServiceTicketRequest,
    db: Annotated[Session, Depends(get_db)],
    ticket_service: Annotated[TicketService, Depends(get_ticket_service)],
    audit_service: Annotated[AuditService, Depends(get_audit_service)],
) -> ServiceTicketResponse:
    """TGS endpoint: exchange a valid TGT + fresh authenticator for a service ticket."""
    st = ticket_service.issue_service_ticket(
        db,
        tgt_token=body.tgt_token,
        service_name=body.service_name,
        authenticator_timestamp=body.authenticator_timestamp,
        authenticator_nonce=body.authenticator_nonce,
    )
    audit_service.append_event(
        db,
        event_type="TICKET_ISSUE_SERVICE",
        outcome=AuditOutcome.SUCCESS,
        actor_id=st.user_id,
        target_type="TICKET",
        target_id=st.jti,
        event_data={"service_name": st.service_name},
    )
    db.commit()
    return ServiceTicketResponse(
        service_token=st.token,
        jti=st.jti,
        service_name=st.service_name or body.service_name,
        expires_at=st.expires_at,
        session_key_b64=st.session_key_b64,
    )


@router.get("/api/auth/me", response_model=UserResponse)
def get_me(current_user: Annotated[User, Depends(get_current_user)]) -> UserResponse:
    """Return the authenticated user's profile."""
    return UserResponse.model_validate(current_user)
