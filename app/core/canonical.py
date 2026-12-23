"""Deterministic canonical transaction payload serialization for HISN.

Matches the authoritative 9-field payload contract defined in ``docs/ARCHITECTURE.md``:
``version``, ``transaction_id``, ``customer_id``, ``sender_account_id``,
``recipient_account_id``, ``amount``, ``currency``, ``challenge``, and ``expires_at``.
"""

import json
import re
import uuid
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from app.core.clock import ensure_utc, format_utc_iso

_TWO_DP = Decimal("0.01")
_MAX_AMOUNT = Decimal("9999999999999999.99")  # MySQL DECIMAL(18, 2) maximum
_UNPADDED_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class CanonicalTransactionPayload(BaseModel):
    """Canonical representation of transaction fields bound by customer RSA-PSS signatures.

    Excludes private keys, signatures, workflow states, and server-only metadata.
    """

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    transaction_id: str
    customer_id: int
    sender_account_id: int
    recipient_account_id: int
    amount: Decimal
    currency: Literal["PKR"]
    challenge: str
    expires_at: datetime

    @field_validator("transaction_id", mode="before")
    @classmethod
    def validate_transaction_id(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("transaction_id must be a UUID string.")  # noqa: TRY004
        try:
            return str(uuid.UUID(value))
        except ValueError as exc:
            raise ValueError("transaction_id must be a valid UUID.") from exc

    @field_validator("customer_id", "sender_account_id", "recipient_account_id", mode="before")
    @classmethod
    def validate_positive_id(cls, value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("Identifier must be a positive integer.")
        return value

    @field_validator("amount", mode="before")
    @classmethod
    def validate_amount(cls, value: object) -> Decimal:
        if isinstance(value, (bool, float)):
            raise ValueError(  # noqa: TRY004
                "amount must be a Decimal, integer, or decimal string (never float)."
            )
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
            raise ValueError("amount must be a Decimal, integer, or decimal string.")  # noqa: TRY004

        if not dec.is_finite():
            raise ValueError("amount must be finite (NaN and Infinity are not allowed).")
        if dec <= 0:
            raise ValueError("amount must be strictly positive.")
        if dec > _MAX_AMOUNT:
            raise ValueError("amount must not exceed 9999999999999999.99 (DECIMAL(18,2) max).")

        try:
            quantized = dec.quantize(_TWO_DP)
        except InvalidOperation as exc:
            raise ValueError("amount must have at most 2 decimal places.") from exc
        if quantized != dec:
            raise ValueError("amount must have at most 2 decimal places.")
        return quantized

    @field_validator("challenge", mode="before")
    @classmethod
    def validate_challenge(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("challenge must be a string.")  # noqa: TRY004
        if not _UNPADDED_B64URL_RE.fullmatch(value):
            raise ValueError(
                "challenge must be non-empty and contain only unpadded Base64URL characters "
                "(A-Z, a-z, 0-9, -, _)."
            )
        return value

    @field_validator("expires_at", mode="after")
    @classmethod
    def normalize_expires_at(cls, value: datetime) -> datetime:
        return ensure_utc(value).replace(microsecond=0)

    @model_validator(mode="after")
    def validate_distinct_accounts(self) -> "CanonicalTransactionPayload":
        if self.sender_account_id == self.recipient_account_id:
            raise ValueError("sender_account_id and recipient_account_id must differ.")
        return self

    def to_canonical_dict(self) -> dict[str, str | int]:
        """Return a JSON-ready dictionary using canonical types and formatting."""
        return {
            "version": self.version,
            "transaction_id": self.transaction_id,
            "customer_id": self.customer_id,
            "sender_account_id": self.sender_account_id,
            "recipient_account_id": self.recipient_account_id,
            "amount": f"{self.amount:.2f}",
            "currency": self.currency,
            "challenge": self.challenge,
            "expires_at": format_utc_iso(self.expires_at),
        }


def serialize_canonical_transaction(
    payload: CanonicalTransactionPayload | dict[str, object],
) -> bytes:
    """Serialize a canonical transaction payload to deterministic UTF-8 JSON bytes.

    Uses sorted keys, compact separators, and ``allow_nan=False`` so client and
    server produce byte-identical output for equivalent valid transactions.
    """
    model = (
        payload
        if isinstance(payload, CanonicalTransactionPayload)
        else CanonicalTransactionPayload.model_validate(payload)
    )
    text = json.dumps(
        model.to_canonical_dict(),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=False,
    )
    return text.encode("utf-8")
