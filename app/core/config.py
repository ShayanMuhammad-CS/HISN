"""Environment-driven application configuration for HISN."""

import base64
import binascii
import re
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

AES_256_KEY_BYTES = 32
_UNPADDED_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _decode_aes256_key(field_name: str, secret: SecretStr) -> bytes:
    """Decode a strict, unpadded Base64URL-encoded AES-256 key to exactly 32 bytes.

    Never includes the secret value in error messages.
    """
    raw = secret.get_secret_value().strip()
    if not raw:
        raise ValueError(f"{field_name} must not be empty.")
    if "=" in raw:
        raise ValueError(f"{field_name} must use unpadded Base64URL encoding.")
    if not _UNPADDED_B64URL_RE.fullmatch(raw):
        raise ValueError(f"{field_name} must use strict Base64URL characters (A-Z, a-z, 0-9, -, _).")

    padded = raw + ("=" * (-len(raw) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(f"{field_name} is not valid Base64URL data.") from exc

    if len(decoded) != AES_256_KEY_BYTES:
        raise ValueError(
            f"{field_name} must decode to exactly {AES_256_KEY_BYTES} bytes for AES-256-GCM."
        )

    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if canonical != raw:
        raise ValueError(f"{field_name} is not canonical unpadded Base64URL.")

    return decoded


class Settings(BaseSettings):
    """Application settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "HISN"
    environment: Literal["development", "testing", "production"] = "development"
    debug: bool = False
    currency: Literal["PKR"] = "PKR"

    # Database and ticket-sealing secrets (never hardcoded; masked by SecretStr).
    database_url: SecretStr | None = None
    as_ticket_key: SecretStr | None = None
    as_ticket_key_id: str = "as-key-1"
    service_ticket_key: SecretStr | None = None
    service_ticket_key_id: str = "svc-key-1"

    # Approved default security lifetimes (seconds; server UTC authoritative).
    tgt_ttl_seconds: int = Field(default=8 * 60 * 60, gt=0)
    service_ticket_ttl_seconds: int = Field(default=15 * 60, gt=0)
    approval_challenge_ttl_seconds: int = Field(default=5 * 60, gt=0)
    transaction_expiry_seconds: int = Field(default=30 * 60, gt=0)
    clock_skew_tolerance_seconds: int = Field(default=60, ge=0)

    def get_as_ticket_key_bytes(self) -> bytes:
        """Return the decoded 32-byte AS ticket encryption key."""
        if self.as_ticket_key is None:
            raise ValueError("AS_TICKET_KEY is not configured.")
        return _decode_aes256_key("AS_TICKET_KEY", self.as_ticket_key)

    def get_service_ticket_key_bytes(self) -> bytes:
        """Return the decoded 32-byte service ticket encryption key."""
        if self.service_ticket_key is None:
            raise ValueError("SERVICE_TICKET_KEY is not configured.")
        return _decode_aes256_key("SERVICE_TICKET_KEY", self.service_ticket_key)

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        """Validate ticket keys in every environment and enforce required production settings."""
        errors: list[str] = []
        decoded_keys: dict[str, bytes] = {}

        if self.environment == "production":
            if self.debug:
                errors.append("DEBUG must be False in production.")

            required_fields = (
                ("DATABASE_URL", self.database_url),
                ("AS_TICKET_KEY", self.as_ticket_key),
                ("SERVICE_TICKET_KEY", self.service_ticket_key),
            )
            missing = [
                name
                for name, value in required_fields
                if value is None or not value.get_secret_value().strip()
            ]
            if missing:
                errors.append(f"Missing required production settings: {', '.join(missing)}.")

        # Validate non-empty identifier/name fields in every environment.
        for field_label, text_value in (
            ("APP_NAME", self.app_name),
            ("AS_TICKET_KEY_ID", self.as_ticket_key_id),
            ("SERVICE_TICKET_KEY_ID", self.service_ticket_key_id),
        ):
            if not text_value.strip():
                errors.append(f"{field_label} must not be empty.")

        # Validate DATABASE_URL whenever supplied without exposing credentials.
        if self.database_url is not None:
            raw_db_url = self.database_url.get_secret_value().strip()
            if not raw_db_url:
                if self.environment != "production":
                    errors.append("DATABASE_URL must not be empty.")
            else:
                try:
                    parsed_db_url = make_url(raw_db_url)
                except ArgumentError:
                    errors.append("DATABASE_URL has an invalid format.")
                else:
                    if (
                        self.environment == "production"
                        and parsed_db_url.password
                        and parsed_db_url.password.strip().upper() == "CHANGE_ME"
                    ):
                        errors.append(
                            "DATABASE_URL must not use placeholder credentials in production."
                        )

        # Validate any supplied ticket key in every environment.
        for name, secret in (
            ("AS_TICKET_KEY", self.as_ticket_key),
            ("SERVICE_TICKET_KEY", self.service_ticket_key),
        ):
            if secret is None:
                continue
            if not secret.get_secret_value().strip():
                if self.environment != "production":
                    errors.append(f"{name} must not be empty.")
                continue
            try:
                decoded_keys[name] = _decode_aes256_key(name, secret)
            except ValueError as exc:
                errors.append(str(exc))

        if (
            "AS_TICKET_KEY" in decoded_keys
            and "SERVICE_TICKET_KEY" in decoded_keys
            and decoded_keys["AS_TICKET_KEY"] == decoded_keys["SERVICE_TICKET_KEY"]
        ):
            errors.append("AS_TICKET_KEY and SERVICE_TICKET_KEY must be distinct keys.")

        if errors:
            raise ValueError(" ".join(errors))

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
