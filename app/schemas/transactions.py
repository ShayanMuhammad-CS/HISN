"""Pydantic v2 schemas for transaction lifecycle endpoints."""

from datetime import datetime
from decimal import Decimal, InvalidOperation

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from app.models.transaction import TransactionState


class _StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateTransactionRequest(_StrictRequest):
    """Customer request to create a DRAFT PKR transfer."""

    sender_account_id: int = Field(gt=0)
    recipient_account_id: int = Field(gt=0)
    amount: Decimal

    @field_validator("amount", mode="before")
    @classmethod
    def _reject_float_and_bool(cls, value: object) -> Decimal:
        if isinstance(value, (bool, float)):
            raise ValueError("amount must be a decimal string or integer (never float).")  # noqa: TRY004
        if isinstance(value, Decimal):
            dec = value
        elif isinstance(value, int):
            dec = Decimal(value)
        elif isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError("amount must not be empty.")
            try:
                dec = Decimal(stripped)
            except InvalidOperation as exc:
                raise ValueError("amount must be a valid decimal value.") from exc
        else:
            raise ValueError("amount must be a decimal string or integer.")  # noqa: TRY004

        if not dec.is_finite() or dec <= 0:
            raise ValueError("amount must be finite and strictly positive.")
        if dec > Decimal("9999999999999999.99"):
            raise ValueError("amount exceeds DECIMAL(18,2) maximum.")
        try:
            quantized = dec.quantize(Decimal("0.01"))
        except InvalidOperation as exc:
            raise ValueError("amount must have at most 2 decimal places.") from exc
        if quantized != dec:
            raise ValueError("amount must have at most 2 decimal places.")
        return quantized


class ApproveTransactionRequest(_StrictRequest):
    """Customer approval submission containing client-side RSA-PSS signature."""

    challenge_id: str = Field(min_length=1, max_length=36)
    key_id: int = Field(gt=0)
    signature_b64: str = Field(min_length=1, max_length=2048)


class RejectTransactionRequest(_StrictRequest):
    """Bank Officer manual rejection request."""

    reason: str = Field(min_length=1, max_length=255)


class ChallengeResponse(BaseModel):
    """One-time challenge and canonical payload returned to the browser for signing."""

    challenge_id: str
    transaction_id: str
    nonce_b64: str
    expires_at: datetime
    canonical_payload_json: str
    canonical_payload: dict[str, str | int]


class TransactionResponse(BaseModel):
    """Authoritative transaction representation."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    customer_id: int
    sender_account_id: int
    recipient_account_id: int
    amount: Decimal
    currency: str
    state: TransactionState
    expires_at: datetime
    challenge_id: str | None
    signing_key_id: int | None
    payload_sha256: str | None
    approved_at: datetime | None
    executed_at: datetime | None
    executed_by_id: int | None
    failure_reason: str | None
    created_at: datetime
    updated_at: datetime

    @field_serializer("amount")
    def _serialize_amount(self, value: Decimal) -> str:
        return f"{value:.2f}"


class ExecutionResponse(BaseModel):
    """Outcome of a Bank Officer execution attempt."""

    executed: bool
    reason: str | None
    transaction: TransactionResponse
