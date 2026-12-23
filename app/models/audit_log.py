"""Tamper-evident hash-chained audit ORM models for HISN."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import (
    CHAR,
    BigInteger,
    CheckConstraint,
    Enum,
    ForeignKey,
    SmallInteger,
    String,
    Text,
)
from sqlalchemy.dialects.mysql import TINYINT as MYSQL_TINYINT
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utc_now
from app.core.database import Base
from app.models._types import BIGINT_PK, UTC_DATETIME

if TYPE_CHECKING:
    from app.models.user import User

GENESIS_HASH = "0" * 64
_TINYINT_PK = SmallInteger().with_variant(MYSQL_TINYINT(), "mysql")


def _new_uuid() -> str:
    return str(uuid.uuid4())


class AuditOutcome(StrEnum):
    """Outcome classification for recorded security audit events."""

    SUCCESS = "SUCCESS"
    DENIED = "DENIED"
    FAILED = "FAILED"


class AuditChainHead(Base):
    """Single-row lock table serializing concurrent hash-chained audit appends."""

    __tablename__ = "audit_chain_head"
    __table_args__ = (CheckConstraint("id = 1", name="singleton_id"),)

    id: Mapped[int] = mapped_column(_TINYINT_PK, primary_key=True, autoincrement=False)
    last_sequence_no: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    last_entry_hash: Mapped[str] = mapped_column(
        CHAR(64),
        nullable=False,
        default=GENESIS_HASH,
        server_default=GENESIS_HASH,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )


class AuditLog(Base):
    """Append-only SHA-256 hash-chained audit record.

    ``sequence_no`` intentionally disables AUTO_INCREMENT so it is assigned
    strictly under the ``audit_chain_head`` row lock without rollback gaps.
    """

    __tablename__ = "audit_logs"

    sequence_no: Mapped[int] = mapped_column(
        BigInteger,
        primary_key=True,
        autoincrement=False,
    )
    event_id: Mapped[str] = mapped_column(
        CHAR(36),
        nullable=False,
        unique=True,
        default=_new_uuid,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[int | None] = mapped_column(
        BIGINT_PK,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )
    actor_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[AuditOutcome] = mapped_column(
        Enum(AuditOutcome, name="audit_outcome", create_constraint=True),
        nullable=False,
    )
    event_data_json: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )
    prev_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False, unique=True)

    actor: Mapped["User | None"] = relationship(foreign_keys=[actor_id])
