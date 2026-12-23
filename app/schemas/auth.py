"""Pydantic v2 schemas for authentication and ticket endpoints."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.user import UserRole


class _StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(_StrictRequest):
    """Credentials for AS login (``POST /auth/login``)."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    """Issued TGT envelope and basic user metadata."""

    tgt_token: str
    jti: str
    user_id: int
    role: UserRole
    expires_at: datetime
    session_key_b64: str


class ServiceTicketRequest(_StrictRequest):
    """Request to exchange a TGT for a short-lived service ticket (``POST /auth/ticket``)."""

    tgt_token: str = Field(min_length=1)
    service_name: str = Field(default="hisn-tx-gateway", min_length=1, max_length=64)
    authenticator_timestamp: datetime
    authenticator_nonce: str = Field(min_length=1, max_length=64)


class ServiceTicketResponse(BaseModel):
    """Issued short-lived service ticket envelope."""

    service_token: str
    jti: str
    service_name: str
    expires_at: datetime
    session_key_b64: str


class UserResponse(BaseModel):
    """Publicly safe representation of a user account."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    role: UserRole
    is_active: bool
    created_at: datetime
