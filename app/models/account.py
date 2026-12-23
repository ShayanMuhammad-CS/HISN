"""Simulated bank account ORM model for HISN."""

from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import (
    CHAR,
    BigInteger,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
)
from sqlalchemy.dialects.mysql import DATETIME as MYSQL_DATETIME
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utc_now
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.user import User

_BIGINT_PK = BigInteger().with_variant(Integer, "sqlite")
_UTC_DATETIME = DateTime(timezone=True).with_variant(MYSQL_DATETIME(fsp=6), "mysql")


class AccountStatus(StrEnum):
    """Lifecycle states for a simulated bank account."""

    ACTIVE = "ACTIVE"
    FROZEN = "FROZEN"


class Account(Base):
    """Simulated PKR bank account owned by a HISN user."""

    __tablename__ = "accounts"
    __table_args__ = (
        CheckConstraint("balance >= 0", name="balance_non_negative"),
        CheckConstraint("currency = 'PKR'", name="currency_pkr"),
        Index("ix_accounts_owner_id_status", "owner_id", "status"),
    )

    id: Mapped[int] = mapped_column(_BIGINT_PK, primary_key=True, autoincrement=True)
    account_number: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    owner_id: Mapped[int] = mapped_column(
        _BIGINT_PK,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    currency: Mapped[str] = mapped_column(
        CHAR(3),
        nullable=False,
        default="PKR",
        server_default="PKR",
    )
    balance: Mapped[Decimal] = mapped_column(
        Numeric(18, 2),
        nullable=False,
        default=Decimal("0.00"),
    )
    status: Mapped[AccountStatus] = mapped_column(
        Enum(AccountStatus, name="account_status", create_constraint=True),
        nullable=False,
        default=AccountStatus.ACTIVE,
    )
    created_at: Mapped[datetime] = mapped_column(
        _UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )

    owner: Mapped["User"] = relationship(back_populates="accounts")
