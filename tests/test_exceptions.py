from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    SecurityError,
)


def test_exception_inheritance() -> None:
    assert issubclass(SecurityError, Exception)
    assert issubclass(AuthenticationError, SecurityError)
    assert issubclass(AuthorizationError, SecurityError)


def test_exceptions_preserve_message() -> None:
    auth_err = AuthenticationError("Invalid credentials.")
    authz_err = AuthorizationError("Insufficient role permissions.")

    assert str(auth_err) == "Invalid credentials."
    assert str(authz_err) == "Insufficient role permissions."
    assert isinstance(auth_err, SecurityError)
    assert isinstance(authz_err, SecurityError)
