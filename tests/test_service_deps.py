"""Tests for service dependency reuse, clock propagation, and fallback consistency."""

from datetime import UTC, datetime
from types import SimpleNamespace

from app.api.deps import (
    get_app_clock,
    get_audit_service,
    get_key_service,
    get_ticket_service,
    get_transaction_service,
)
from app.core.clock import utc_now
from app.core.config import Settings
from app.main import create_app


def _make_settings() -> Settings:
    return Settings(_env_file=None, environment="testing")


def _fixed_clock() -> datetime:
    return datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)


def test_create_app_propagates_clock_and_reuses_state_services() -> None:
    app = create_app(settings=_make_settings(), clock=_fixed_clock)
    req = SimpleNamespace(app=app)

    assert app.state.clock is _fixed_clock
    assert get_app_clock(req) is _fixed_clock  # type: ignore[arg-type]

    audit_svc = get_audit_service(req)  # type: ignore[arg-type]
    ticket_svc = get_ticket_service(req)  # type: ignore[arg-type]
    key_svc = get_key_service(req)  # type: ignore[arg-type]
    tx_svc = get_transaction_service(req)  # type: ignore[arg-type]

    assert audit_svc is app.state.audit_service
    assert ticket_svc is app.state.ticket_service
    assert key_svc is app.state.key_service
    assert tx_svc is app.state.transaction_service

    assert audit_svc._clock is _fixed_clock
    assert ticket_svc._clock is _fixed_clock
    assert key_svc._clock is _fixed_clock
    assert tx_svc._clock is _fixed_clock

    assert key_svc._audit is audit_svc
    assert tx_svc._audit is audit_svc


def test_fallback_service_construction_preserves_clock_and_caches_instances() -> None:
    app = create_app(settings=_make_settings(), clock=_fixed_clock)
    req = SimpleNamespace(app=app)

    # Simulate missing service entries while keeping app.state.clock.
    app.state.audit_service = None
    app.state.ticket_service = None
    app.state.key_service = None
    app.state.transaction_service = None

    key_svc = get_key_service(req)  # type: ignore[arg-type]
    tx_svc = get_transaction_service(req)  # type: ignore[arg-type]
    audit_svc = get_audit_service(req)  # type: ignore[arg-type]
    ticket_svc = get_ticket_service(req)  # type: ignore[arg-type]

    # Single shared AuditService instance reused everywhere.
    assert key_svc._audit is audit_svc
    assert tx_svc._audit is audit_svc
    assert get_audit_service(req) is audit_svc  # type: ignore[arg-type]
    assert get_ticket_service(req) is ticket_svc  # type: ignore[arg-type]
    assert get_key_service(req) is key_svc  # type: ignore[arg-type]
    assert get_transaction_service(req) is tx_svc  # type: ignore[arg-type]

    # Clock propagated consistently to all fallback-created services.
    assert audit_svc._clock is _fixed_clock
    assert ticket_svc._clock is _fixed_clock
    assert key_svc._clock is _fixed_clock
    assert tx_svc._clock is _fixed_clock


def test_get_app_clock_defaults_to_utc_now_when_unset() -> None:
    app = SimpleNamespace(state=SimpleNamespace())
    req = SimpleNamespace(app=app)

    assert get_app_clock(req) is utc_now  # type: ignore[arg-type]
