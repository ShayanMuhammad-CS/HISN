"""Argon2id password hashing helpers for HISN."""

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Approved Argon2id cost parameters (OWASP baseline for password storage).
ARGON2_TIME_COST = 2
ARGON2_MEMORY_COST = 19456  # KiB (19 MiB)
ARGON2_PARALLELISM = 1

_PASSWORD_HASHER = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    type=Type.ID,
)


def _require_non_empty_password(password: object) -> str:
    """Validate that a password is a non-empty string without exposing its value."""
    if not isinstance(password, str):
        raise TypeError("password must be a string.")
    if not password.strip():
        raise ValueError("password must not be empty.")
    return password


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id with approved cost parameters."""
    validated = _require_non_empty_password(password)
    return _PASSWORD_HASHER.hash(validated)


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id encoded hash.

    Returns ``False`` for mismatched or malformed hashes instead of raising.
    """
    validated = _require_non_empty_password(password)
    if not isinstance(encoded_hash, str):
        raise TypeError("encoded_hash must be a string.")
    if not encoded_hash.strip():
        return False

    try:
        return _PASSWORD_HASHER.verify(encoded_hash, validated)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def needs_rehash(encoded_hash: str) -> bool:
    """Return True if an encoded hash uses outdated parameters or is malformed."""
    if not isinstance(encoded_hash, str):
        raise TypeError("encoded_hash must be a string.")
    if not encoded_hash.strip():
        return True

    try:
        return _PASSWORD_HASHER.check_needs_rehash(encoded_hash)
    except InvalidHashError:
        return True
