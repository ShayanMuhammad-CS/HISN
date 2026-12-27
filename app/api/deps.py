"""FastAPI dependencies for DB sessions, service ticket auth, and RBAC."""

import threading
from collections.abc import Callable, Generator
from datetime import datetime
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy.orm import Session, sessionmaker

from app.core.clock import utc_now
from app.core.config import Settings, get_settings
from app.core.database import create_db_engine, create_session_factory, get_db_session
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.models.user import User, UserRole
from app.services.audit_service import AuditService
from app.services.key_service import KeyService
from app.services.ticket_service import TicketService
from app.services.transaction_service import TransactionService

GATEWAY_SERVICE_NAME = "hisn-tx-gateway"
_DEFAULT_SESSION_FACTORY_LOCK = threading.Lock()


def get_app_settings(request: Request) -> Settings:
    """Return configured Settings instance from app.state (or cached default)."""
    settings = getattr(request.app.state, "settings", None)
    return settings if settings is not None else get_settings()


def _get_session_factory(request: Request) -> sessionmaker[Session]:
    state = request.app.state
    factory = getattr(state, "session_factory", None)
    if factory is not None:
        return factory

    lock = getattr(state, "session_factory_lock", _DEFAULT_SESSION_FACTORY_LOCK)
    with lock:
        factory = getattr(state, "session_factory", None)
        if factory is None:
            settings = get_app_settings(request)
            engine = create_db_engine(settings.database_url)
            factory = create_session_factory(engine)
            state.engine = engine
            state.owns_engine = True
            state.session_factory = factory
        return factory


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a managed SQLAlchemy session for the duration of a request."""
    factory = _get_session_factory(request)
    yield from get_db_session(factory)


def get_app_clock(request: Request) -> Callable[[], datetime]:
    """Return configured clock callable from app.state (or default utc_now)."""
    clock = getattr(request.app.state, "clock", None)
    return clock if clock is not None else utc_now


def get_audit_service(request: Request) -> AuditService:
    svc = getattr(request.app.state, "audit_service", None)
    if svc is None:
        svc = AuditService(clock=get_app_clock(request))
        request.app.state.audit_service = svc
    return svc


def get_ticket_service(request: Request) -> TicketService:
    svc = getattr(request.app.state, "ticket_service", None)
    if svc is None:
        svc = TicketService(get_app_settings(request), clock=get_app_clock(request))
        request.app.state.ticket_service = svc
    return svc


def get_key_service(request: Request) -> KeyService:
    svc = getattr(request.app.state, "key_service", None)
    if svc is None:
        svc = KeyService(
            audit_service=get_audit_service(request),
            clock=get_app_clock(request),
        )
        request.app.state.key_service = svc
    return svc


def get_transaction_service(request: Request) -> TransactionService:
    svc = getattr(request.app.state, "transaction_service", None)
    if svc is None:
        svc = TransactionService(
            get_app_settings(request),
            audit_service=get_audit_service(request),
            clock=get_app_clock(request),
        )
        request.app.state.transaction_service = svc
    return svc


def get_current_user(
    db: Annotated[Session, Depends(get_db)],
    ticket_service: Annotated[TicketService, Depends(get_ticket_service)],
    x_service_ticket: Annotated[str | None, Header(alias="X-Service-Ticket")] = None,
    x_authenticator_timestamp: Annotated[
        str | None, Header(alias="X-Authenticator-Timestamp")
    ] = None,
    x_authenticator_nonce: Annotated[str | None, Header(alias="X-Authenticator-Nonce")] = None,
) -> User:
    """Validate simplified Kerberos-style service ticket + authenticator headers."""
    if not x_service_ticket or not x_authenticator_timestamp or not x_authenticator_nonce:
        raise AuthenticationError(
            "Missing service ticket authentication headers."
        )

    try:
        ts_value = datetime.fromisoformat(x_authenticator_timestamp)
    except ValueError as exc:
        raise AuthenticationError("Invalid authenticator timestamp format.") from exc

    validated = ticket_service.validate_service_ticket(
        db,
        service_token=x_service_ticket,
        service_name=GATEWAY_SERVICE_NAME,
        authenticator_timestamp=ts_value,
        authenticator_nonce=x_authenticator_nonce,
    )
    # Persist consumed authenticator nonce even on read-only endpoints.
    db.commit()

    user = db.get(User, validated.user_id)
    if user is None or not user.is_active:
        raise AuthenticationError("Authenticated user is inactive or missing.")
    return user


def require_roles(*allowed_roles: UserRole) -> Callable[..., User]:
    """Return a dependency enforcing that the authenticated user holds an allowed role."""

    def _checker(current_user: Annotated[User, Depends(get_current_user)]) -> User:
        if current_user.role not in allowed_roles:
            raise AuthorizationError("Insufficient role permissions for this endpoint.")
        return current_user

    return _checker
