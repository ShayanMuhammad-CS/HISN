import base64
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings

VALID_AS_KEY = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode("ascii")
VALID_SERVICE_KEY = base64.urlsafe_b64encode(bytes(range(32, 64))).rstrip(b"=").decode("ascii")


def _encode_unpadded_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _clear_hisn_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "APP_NAME",
        "ENVIRONMENT",
        "DEBUG",
        "CURRENCY",
        "DATABASE_URL",
        "AS_TICKET_KEY",
        "AS_TICKET_KEY_ID",
        "SERVICE_TICKET_KEY",
        "SERVICE_TICKET_KEY_ID",
        "TGT_TTL_SECONDS",
        "SERVICE_TICKET_TTL_SECONDS",
        "APPROVAL_CHALLENGE_TTL_SECONDS",
        "TRANSACTION_EXPIRY_SECONDS",
        "CLOCK_SKEW_TOLERANCE_SECONDS",
    ):
        monkeypatch.delenv(var, raising=False)


def test_default_development_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_hisn_env(monkeypatch)

    settings = Settings(_env_file=None)

    assert settings.app_name == "HISN"
    assert settings.environment == "development"
    assert settings.debug is False
    assert settings.currency == "PKR"
    assert settings.database_url is None
    assert settings.as_ticket_key is None
    assert settings.service_ticket_key is None
    assert settings.tgt_ttl_seconds == 8 * 60 * 60
    assert settings.service_ticket_ttl_seconds == 15 * 60
    assert settings.approval_challenge_ttl_seconds == 5 * 60
    assert settings.transaction_expiry_seconds == 30 * 60
    assert settings.clock_skew_tolerance_seconds == 60


def test_reads_settings_from_environment_and_redacts_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_hisn_env(monkeypatch)
    monkeypatch.setenv("APP_NAME", "HISN Gateway")
    monkeypatch.setenv("ENVIRONMENT", "testing")
    monkeypatch.setenv("DEBUG", "true")
    monkeypatch.setenv("DATABASE_URL", "mysql+pymysql://hisn_user:placeholder@localhost:3306/hisn")
    monkeypatch.setenv("AS_TICKET_KEY", VALID_AS_KEY)
    monkeypatch.setenv("SERVICE_TICKET_KEY", VALID_SERVICE_KEY)
    monkeypatch.setenv("SERVICE_TICKET_TTL_SECONDS", "600")

    settings = Settings(_env_file=None)
    rendered = repr(settings)

    assert settings.app_name == "HISN Gateway"
    assert settings.environment == "testing"
    assert settings.debug is True
    assert settings.database_url is not None
    assert "placeholder" not in rendered
    assert VALID_AS_KEY not in rendered
    assert VALID_SERVICE_KEY not in rendered
    assert settings.service_ticket_ttl_seconds == 600
    assert settings.get_as_ticket_key_bytes() == bytes(range(32))
    assert settings.get_service_ticket_key_bytes() == bytes(range(32, 64))


def test_key_byte_helpers_raise_when_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_hisn_env(monkeypatch)
    settings = Settings(_env_file=None)

    with pytest.raises(ValueError, match="AS_TICKET_KEY is not configured"):
        settings.get_as_ticket_key_bytes()

    with pytest.raises(ValueError, match="SERVICE_TICKET_KEY is not configured"):
        settings.get_service_ticket_key_bytes()


def test_reads_settings_from_env_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _clear_hisn_env(monkeypatch)
    env_file = tmp_path / "test.env"
    env_file.write_text(
        "\n".join(
            [
                "APP_NAME=HISN From EnvFile",
                "ENVIRONMENT=testing",
                "DATABASE_URL=mysql+pymysql://demo_user:demo_pass@127.0.0.1:3306/hisn_demo",
                f"AS_TICKET_KEY={VALID_AS_KEY}",
                f"SERVICE_TICKET_KEY={VALID_SERVICE_KEY}",
            ]
        ),
        encoding="utf-8",
    )

    settings = Settings(_env_file=env_file)

    assert settings.app_name == "HISN From EnvFile"
    assert settings.environment == "testing"
    assert settings.get_as_ticket_key_bytes() == bytes(range(32))
    assert settings.get_service_ticket_key_bytes() == bytes(range(32, 64))
    assert "demo_pass" not in repr(settings)


def test_production_fails_when_required_settings_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_hisn_env(monkeypatch)
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, environment="production")

    message = str(exc_info.value)
    assert "DATABASE_URL" in message
    assert "AS_TICKET_KEY" in message
    assert "SERVICE_TICKET_KEY" in message


def test_production_fails_when_required_settings_are_whitespace() -> None:
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            _env_file=None,
            environment="production",
            database_url="   ",
            as_ticket_key="   ",
            service_ticket_key="\t\n",
        )

    message = str(exc_info.value)
    assert "DATABASE_URL" in message
    assert "AS_TICKET_KEY" in message
    assert "SERVICE_TICKET_KEY" in message


def test_production_rejects_debug_enabled() -> None:
    with pytest.raises(ValidationError, match="DEBUG must be False in production"):
        Settings(
            _env_file=None,
            environment="production",
            debug=True,
            database_url="mysql+pymysql://user:pw@localhost:3306/hisn",
            as_ticket_key=VALID_AS_KEY,
            service_ticket_key=VALID_SERVICE_KEY,
        )


def test_production_accepts_valid_configuration() -> None:
    settings = Settings(
        _env_file=None,
        environment="production",
        debug=False,
        database_url="mysql+pymysql://user:pw@localhost:3306/hisn",
        as_ticket_key=VALID_AS_KEY,
        service_ticket_key=VALID_SERVICE_KEY,
    )

    assert settings.environment == "production"
    assert settings.debug is False
    assert settings.database_url is not None
    assert len(settings.get_as_ticket_key_bytes()) == 32
    assert len(settings.get_service_ticket_key_bytes()) == 32


@pytest.mark.parametrize(
    "bad_key",
    [
        base64.urlsafe_b64encode(bytes(range(32))).decode("ascii"),  # padded with '='
        base64.b64encode(bytes([251, 255] * 16)).rstrip(b"=").decode("ascii"),  # standard + /
        "not!valid@base64url!!!" + "A" * 20,  # invalid characters
        _encode_unpadded_b64url(b"x" * 16),  # 16 bytes (AES-128, not 256)
        _encode_unpadded_b64url(b"x" * 31),  # 31 bytes
        _encode_unpadded_b64url(b"x" * 33),  # 33 bytes
        "a" * 32,  # 32 ASCII chars -> 24 decoded bytes
        VALID_AS_KEY[:-1] + "B",  # non-canonical trailing bits
    ],
)
def test_invalid_ticket_key_rejected_in_every_environment(bad_key: str) -> None:
    for env in ("development", "testing", "production"):
        with pytest.raises(ValidationError) as exc_info:
            Settings(
                _env_file=None,
                environment=env,
                debug=False,
                database_url="mysql+pymysql://user:pw@localhost:3306/hisn",
                as_ticket_key=bad_key,
                service_ticket_key=VALID_SERVICE_KEY,
            )

        message = str(exc_info.value)
        assert "AS_TICKET_KEY" in message
        assert bad_key not in message


def test_identical_ticket_keys_rejected_in_every_environment() -> None:
    for env in ("development", "testing", "production"):
        with pytest.raises(ValidationError) as exc_info:
            Settings(
                _env_file=None,
                environment=env,
                debug=False,
                database_url="mysql+pymysql://user:pw@localhost:3306/hisn",
                as_ticket_key=VALID_AS_KEY,
                service_ticket_key=f"  {VALID_AS_KEY}  ",
            )

        message = str(exc_info.value)
        assert "distinct" in message.lower()
        assert VALID_AS_KEY not in message


@pytest.mark.parametrize("bad_env", ["PRODUCTION", "production ", "staging", "dev"])
def test_invalid_environment_value_rejected(bad_env: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment=bad_env)


def test_currency_is_restricted_to_pkr() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, currency="USD")


def test_lifetimes_must_be_valid() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, transaction_expiry_seconds=0)

    with pytest.raises(ValidationError):
        Settings(_env_file=None, clock_skew_tolerance_seconds=-1)


def test_get_settings_is_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_hisn_env(monkeypatch)
    get_settings.cache_clear()
    monkeypatch.setenv("APP_NAME", "HISN Cached")
    first = get_settings()
    monkeypatch.setenv("APP_NAME", "HISN Changed")
    second = get_settings()

    assert first is second
    assert second.app_name == "HISN Cached"

    get_settings.cache_clear()
    reloaded = get_settings()
    assert reloaded is not first
    assert reloaded.app_name == "HISN Changed"
    get_settings.cache_clear()


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("app_name", "   "),
        ("as_ticket_key_id", ""),
        ("service_ticket_key_id", "\t\n"),
    ],
)
def test_blank_identifier_settings_rejected(field_name: str, value: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field_name: value})


def test_malformed_database_url_rejected_without_leaking_secret() -> None:
    secret = "ultra-secret-db-password-123"
    bad_url = f"not-a-valid-url://{secret}"

    for env in ("development", "testing", "production"):
        with pytest.raises(ValidationError) as exc_info:
            Settings(
                _env_file=None,
                environment=env,
                debug=False,
                database_url=bad_url,
                as_ticket_key=VALID_AS_KEY,
                service_ticket_key=VALID_SERVICE_KEY,
            )
        msg = str(exc_info.value)
        assert "DATABASE_URL has an invalid format." in msg
        assert secret not in msg


def test_blank_database_url_rejected_in_non_production() -> None:
    with pytest.raises(ValidationError, match="DATABASE_URL must not be empty"):
        Settings(_env_file=None, environment="development", database_url="   ")


def test_production_rejects_placeholder_database_password() -> None:
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            _env_file=None,
            environment="production",
            debug=False,
            database_url="mysql+pymysql://hisn_user:CHANGE_ME@127.0.0.1:3306/hisn_prod",
            as_ticket_key=VALID_AS_KEY,
            service_ticket_key=VALID_SERVICE_KEY,
        )
    msg = str(exc_info.value)
    assert "placeholder credentials" in msg
    assert "CHANGE_ME" not in msg


def test_sqlite_database_url_remains_valid_in_dev_and_testing() -> None:
    for env in ("development", "testing"):
        settings = Settings(
            _env_file=None,
            environment=env,
            database_url="sqlite+pysqlite:///./hisn_demo.sqlite",
        )
        assert settings.database_url is not None
