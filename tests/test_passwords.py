import pytest
from argon2 import PasswordHasher, Type

from app.core.passwords import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    hash_password,
    needs_rehash,
    verify_password,
)


def test_hash_password_uses_argon2id_with_explicit_parameters() -> None:
    encoded = hash_password("synthetic-test-pass-1")

    assert encoded.startswith("$argon2id$")
    assert f"m={ARGON2_MEMORY_COST}" in encoded
    assert f"t={ARGON2_TIME_COST}" in encoded
    assert f"p={ARGON2_PARALLELISM}" in encoded


def test_hash_password_generates_distinct_salted_hashes() -> None:
    first = hash_password("synthetic-test-pass-2")
    second = hash_password("synthetic-test-pass-2")

    assert first != second
    assert verify_password("synthetic-test-pass-2", first) is True
    assert verify_password("synthetic-test-pass-2", second) is True


def test_verify_password_accepts_correct_and_rejects_wrong_password() -> None:
    encoded = hash_password("synthetic-correct-pass")

    assert verify_password("synthetic-correct-pass", encoded) is True
    assert verify_password("synthetic-wrong-pass", encoded) is False


@pytest.mark.parametrize(
    "bad_hash",
    [
        "",
        "   ",
        "not-a-valid-hash",
        "$2b$12$invalidbcryptformat",
        "$argon2id$v=19$m=19456,t=2,p=1$corrupted",
    ],
)
def test_verify_password_handles_malformed_hashes_safely(bad_hash: str) -> None:
    assert verify_password("synthetic-test-pass-3", bad_hash) is False


def test_needs_rehash_detects_outdated_parameters_and_current_parameters() -> None:
    current_hash = hash_password("synthetic-rehash-pass")
    assert needs_rehash(current_hash) is False

    older_hasher = PasswordHasher(
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
        type=Type.ID,
    )
    older_hash = older_hasher.hash("synthetic-rehash-pass")
    assert needs_rehash(older_hash) is True


def test_needs_rehash_handles_malformed_hash_safely() -> None:
    assert needs_rehash("not-a-valid-hash") is True
    assert needs_rehash("   ") is True


def test_rejects_invalid_input_types_without_exposing_values() -> None:
    with pytest.raises(TypeError) as exc_info:
        hash_password(12345)  # type: ignore[arg-type]
    assert "12345" not in str(exc_info.value)

    with pytest.raises(TypeError) as exc_info:
        verify_password(None, "$argon2id$stub")  # type: ignore[arg-type]
    assert "None" not in str(exc_info.value)

    with pytest.raises(TypeError):
        verify_password("synthetic-pass", 999)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        needs_rehash(999)  # type: ignore[arg-type]


@pytest.mark.parametrize("empty_password", ["", "   ", "\t\n"])
def test_rejects_empty_passwords_without_exposing_values(empty_password: str) -> None:
    with pytest.raises(ValueError, match="password must not be empty"):
        hash_password(empty_password)

    with pytest.raises(ValueError, match="password must not be empty"):
        verify_password(empty_password, "$argon2id$stub")
