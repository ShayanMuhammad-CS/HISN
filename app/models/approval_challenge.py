"""One-time approval challenge ORM model for HISN."""

import uuid
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import CHAR, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utc_now
from app.core.database import Base
from app.models._types import BIGINT_PK, UTC_DATETIME

if TYPE_CHECKING:
    from app.models.transaction import Transaction
    from app.models.user import User

DEFAULT_CHALLENGE_TTL = timedelta(minutes=5)


def _new_uuid() -> str:
    return str(uuid.uuid4())


def _default_expires_at() -> datetime:
    return utc_now() + DEFAULT_CHALLENGE_TTL


class ApprovalChallenge(Base):
    """One-time CSPRNG approval nonce bound to a transaction and customer."""

    __tablename__ = "approval_challenges"

    id: Mapped[str] = mapped_column(CHAR(36), primary_key=True, default=_new_uuid)
    transaction_id: Mapped[str] = mapped_column(
        CHAR(36),
        ForeignKey("transactions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    customer_id: Mapped[int] = mapped_column(
        BIGINT_PK,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=_default_expires_at,
    )
    consumed_at: Mapped[datetime | None] = mapped_column(UTC_DATETIME, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )

    transaction: Mapped["Transaction"] = relationship(
        back_populates="challenges",
        foreign_keys=[transaction_id],
    )
    customer: Mapped["User"] = relationship(foreign_keys=[customer_id])
