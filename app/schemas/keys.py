"""Pydantic v2 schemas for public-key lifecycle endpoints."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.public_key import PublicKeyStatus


class _StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterKeyRequest(_StrictRequest):
    """Request to register a customer RSA (>=2048-bit) SPKI PEM public key."""

    key_pem: str = Field(min_length=1, max_length=8192)


class ReplaceKeyRequest(_StrictRequest):
    """Security Admin request to replace an active customer public key."""

    new_key_pem: str = Field(min_length=1, max_length=8192)
    reason: str = Field(default="Scheduled key replacement", min_length=1, max_length=255)


class RevokeKeyRequest(_StrictRequest):
    """Security Admin request to revoke a customer public key."""

    reason: str = Field(min_length=1, max_length=255)


class PublicKeyResponse(BaseModel):
    """Registered public-key metadata (never contains private key material)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    fingerprint_sha256: str
    algorithm: str
    modulus_bits: int
    status: PublicKeyStatus
    replaced_by_key_id: int | None
    created_at: datetime
    revoked_at: datetime | None
    revocation_reason: str | None


class ReplaceKeyResponse(BaseModel):
    """Result of replacing a public key and blocking affected pending transactions."""

    old_key: PublicKeyResponse
    new_key: PublicKeyResponse
    blocked_transaction_ids: list[str]


class RevokeKeyResponse(BaseModel):
    """Result of revoking a public key and blocking affected pending transactions."""

    key: PublicKeyResponse
    blocked_transaction_ids: list[str]
