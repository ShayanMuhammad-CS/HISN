import base64

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    SecurityError,
    ValidationError,
)
from app.main import create_app

_AS_KEY = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
_SVC_KEY = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


def _make_app():
    settings = Settings(
        _env_file=None,
        environment="testing",
        as_ticket_key=_AS_KEY,
        service_ticket_key=_SVC_KEY,
    )
    return create_app(settings=settings)


def test_exception_inheritance() -> None:
    assert issubclass(SecurityError, Exception)
    assert issubclass(AuthenticationError, SecurityError)
    assert issubclass(AuthorizationError, SecurityError)
    assert issubclass(ValidationError, ValueError)


def test_exceptions_preserve_message() -> None:
    auth_err = AuthenticationError("Invalid credentials.")
    authz_err = AuthorizationError("Insufficient role permissions.")
    val_err = ValidationError("amount must be positive.")

    assert str(auth_err) == "Invalid credentials."
    assert str(authz_err) == "Insufficient role permissions."
    assert str(val_err) == "amount must be positive."
    assert isinstance(auth_err, SecurityError)
    assert isinstance(authz_err, SecurityError)


@pytest.mark.parametrize(
    ("exc", "expected_status", "expected_detail"),
    [
        (AuthenticationError("Invalid credentials."), 401, "Invalid credentials."),
        (AuthorizationError("Insufficient role permissions."), 403, "Insufficient role permissions."),
        (SecurityError("Transaction conflict."), 409, "Transaction conflict."),
        (
            ValidationError("sender_account_id and recipient_account_id must differ."),
            422,
            "sender_account_id and recipient_account_id must differ.",
        ),
    ],
)
def test_http_exception_mapping(
    exc: Exception,
    expected_status: int,
    expected_detail: str,
) -> None:
    app = _make_app()

    @app.get("/_test/raise")
    def _raise() -> None:
        raise exc

    client = TestClient(app, raise_server_exceptions=False)
    resp = client.get("/_test/raise")

    assert resp.status_code == expected_status
    assert resp.json() == {"detail": expected_detail}


@pytest.mark.parametrize(
    "exc",
    [
        ValueError("DATABASE_URL=mysql+pymysql://root:super-secret@127.0.0.1:3306/hisn"),
        RuntimeError("internal secret key LEAK-TOKEN-999"),
    ],
)
def test_unexpected_exceptions_return_safe_500(exc: Exception) -> None:
    app = _make_app()

    @app.get("/_test/boom")
    def _boom() -> None:
        raise exc

    client = TestClient(app, raise_server_exceptions=False)
    resp = client.get("/_test/boom")

    assert resp.status_code == 500
    assert resp.json() == {"detail": "Internal server error."}
    body = resp.text
    assert "super-secret" not in body
    assert "mysql+pymysql" not in body
    assert "LEAK-TOKEN-999" not in body
    assert str(exc) not in body
