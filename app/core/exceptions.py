"""Centralized security exception hierarchy for HISN."""


class SecurityError(Exception):
    """Base exception for security-related failures in HISN."""


class AuthenticationError(SecurityError):
    """Raised when user or ticket authentication fails."""


class AuthorizationError(SecurityError):
    """Raised when an authenticated principal lacks permission for an action."""


class ValidationError(ValueError):
    """Raised for expected client-input validation failures (mapped to HTTP 422)."""
