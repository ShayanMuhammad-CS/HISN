"""Pydantic v2 schemas for simulated bank account endpoints."""

from datetime import datetime
from decimal import Decimal

from pydantic import BaseModel, ConfigDict, field_serializer

from app.models.account import AccountStatus


class AccountResponse(BaseModel):
    """Account details with fixed-point PKR balance serialized as string."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    account_number: str
    owner_id: int
    currency: str
    balance: Decimal
    status: AccountStatus
    created_at: datetime

    @field_serializer("balance")
    def _serialize_balance(self, value: Decimal) -> str:
        return f"{value:.2f}"
