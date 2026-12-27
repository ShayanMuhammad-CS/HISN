"""FastAPI application factory for HISN — Simulated Banking Security Gateway."""

import logging
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session, sessionmaker

from app.api import (
    accounts_router,
    audit_router,
    auth_router,
    keys_router,
    transactions_router,
)
from app.api.pages import router as pages_router
from app.core.clock import utc_now
from app.core.config import Settings, get_settings
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    SecurityError,
    ValidationError,
)
from app.services.audit_service import AuditService
from app.services.key_service import KeyService
from app.services.ticket_service import TicketService
from app.services.transaction_service import TransactionService

logger = logging.getLogger(__name__)


def create_app(
    *,
    settings: Settings | None = None,
    session_factory: sessionmaker[Session] | None = None,
    clock: Callable[[], datetime] = utc_now,
) -> FastAPI:
    """Create and configure a FastAPI app without connecting to MySQL on import."""
    resolved_settings = settings if settings is not None else get_settings()
    audit_service = AuditService(clock=clock)
    ticket_service = TicketService(resolved_settings, clock=clock)
    key_service = KeyService(audit_service=audit_service, clock=clock)
    transaction_service = TransactionService(
        resolved_settings,
        audit_service=audit_service,
        clock=clock,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            engine = getattr(app.state, "engine", None)
            if engine is not None and getattr(app.state, "owns_engine", False):
                engine.dispose()
                app.state.engine = None
                app.state.session_factory = None
                app.state.owns_engine = False

    application = FastAPI(
        title="HISN — Simulated Banking Security Gateway",
        version="0.1.0",
        debug=resolved_settings.debug,
        lifespan=lifespan,
    )

    application.state.settings = resolved_settings
    application.state.clock = clock
    application.state.engine = None
    application.state.owns_engine = False
    application.state.session_factory = session_factory
    application.state.session_factory_lock = threading.Lock()
    application.state.audit_service = audit_service
    application.state.ticket_service = ticket_service
    application.state.key_service = key_service
    application.state.transaction_service = transaction_service

    @application.exception_handler(AuthenticationError)
    async def _auth_error_handler(_req: Request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": str(exc)},
        )

    @application.exception_handler(AuthorizationError)
    async def _authz_error_handler(_req: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"detail": str(exc)},
        )

    @application.exception_handler(SecurityError)
    async def _security_error_handler(_req: Request, exc: SecurityError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc)},
        )

    @application.exception_handler(ValidationError)
    async def _validation_error_handler(_req: Request, exc: ValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": str(exc)},
        )

    @application.exception_handler(Exception)
    async def _unexpected_error_handler(_req: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled internal exception: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )

    @application.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "app": resolved_settings.app_name}

    application.mount(
        "/static",
        StaticFiles(directory=str(Path(__file__).resolve().parent / "static")),
        name="static",
    )
    application.include_router(pages_router)
    application.include_router(auth_router)
    application.include_router(accounts_router)
    application.include_router(keys_router)
    application.include_router(transactions_router)
    application.include_router(audit_router)

    return application


app = create_app()
