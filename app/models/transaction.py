"""Transaction ORM model and lifecycle state enum for HISN."""

import uuid
from datetime import datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import (
    CHAR,
    CheckConstraint,
    Enum,
    ForeignKey,
    Index,
    Numeric,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utc_now
from app.core.database import Base
from app.models._types import BIGINT_PK, UTC_DATETIME

if TYPE_CHECKING:
    from app.models.account import Account
    from app.models.approval_challenge import ApprovalChallenge
    from app.models.public_key import PublicKey
    from app.models.user import User

DEFAULT_TRANSACTION_TTL = timedelta(minutes=30)


def _new_uuid() -> str:
    return str(uuid.uuid4())


def _default_expires_at() -> datetime:
    return utc_now() + DEFAULT_TRANSACTION_TTL


class TransactionState(StrEnum):
    """Server-enforced transaction lifecycle states."""

    DRAFT = "DRAFT"
    APPROVED = "APPROVED"
    EXECUTED = "EXECUTED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class Transaction(Base):
    """Simulated PKR transfer governed by HISN state and signature controls."""

    __tablename__ = "transactions"
    __table_args__ = (
        CheckConstraint("amount > 0", name="amount_positive"),
        CheckConstraint("currency = 'PKR'", name="currency_pkr"),
        CheckConstraint("sender_account_id <> recipient_account_id", name="distinct_accounts"),
        Index("ix_transactions_state_expires_at", "state", "expires_at"),
        Index("ix_transactions_customer_id_created_at", "customer_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(CHAR(36), primary_key=True, default=_new_uuid)
    customer_id: Mapped[int] = mapped_column(
        BIGINT_PK,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    sender_account_id: Mapped[int] = mapped_column(
        BIGINT_PK,
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
    )
    recipient_account_id: Mapped[int] = mapped_column(
        BIGINT_PK,
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
    )
    amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    currency: Mapped[str] = mapped_column(
        CHAR(3),
        nullable=False,
        default="PKR",
        server_default="PKR",
    )
    state: Mapped[TransactionState] = mapped_column(
        Enum(TransactionState, name="transaction_state", create_constraint=True),
        nullable=False,
        default=TransactionState.DRAFT,
    )
    expires_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=_default_expires_at,
    )
    # use_alter=True breaks the circular CREATE TABLE cycle with approval_challenges.transaction_id
    # on MySQL 8 and Alembic migrations while keeping full FK metadata.
    challenge_id: Mapped[str | None] = mapped_column(
        CHAR(36),
        ForeignKey(
            "approval_challenges.id",
            ondelete="SET NULL",
            use_alter=True,
            name="fk_transactions_challenge_id_approval_challenges",
        ),
        nullable=True,
        unique=True,
    )
    signing_key_id: Mapped[int | None] = mapped_column(
        BIGINT_PK,
        ForeignKey("public_keys.id", ondelete="RESTRICT"),
        nullable=True,
    )
    canonical_payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload_sha256: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    signature_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(UTC_DATETIME, nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(UTC_DATETIME, nullable=True)
    executed_by_id: Mapped[int | None] = mapped_column(
        BIGINT_PK,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )
    failure_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    customer: Mapped["User"] = relationship(foreign_keys=[customer_id])
    executed_by: Mapped["User | None"] = relationship(foreign_keys=[executed_by_id])
    sender_account: Mapped["Account"] = relationship(foreign_keys=[sender_account_id])
    recipient_account: Mapped["Account"] = relationship(foreign_keys=[recipient_account_id])
    signing_key: Mapped["PublicKey | None"] = relationship(foreign_keys=[signing_key_id])
    challenges: Mapped[list["ApprovalChallenge"]] = relationship(
        back_populates="transaction",
        foreign_keys="ApprovalChallenge.transaction_id",
        cascade="save-update, merge",
    )
    approved_challenge: Mapped["ApprovalChallenge | None"] = relationship(
        foreign_keys=[challenge_id],
        post_update=True,
    )
