"""Kerberos-style authentication ticket and authenticator nonce ORM models."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import (
    CHAR,
    Enum,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utc_now
from app.core.database import Base
from app.models._types import BIGINT_PK, UTC_DATETIME

if TYPE_CHECKING:
    from app.models.user import User


def _new_uuid() -> str:
    return str(uuid.uuid4())


class TicketType(StrEnum):
    """Simplified Kerberos-style ticket types."""

    TGT = "TGT"
    SERVICE = "SERVICE"


class AuthTicket(Base):
    """Tracks issued, revoked, and expired TGTs and service tickets.

    Stores only the SHA-256 hash of the session key (never plaintext).
    """

    __tablename__ = "auth_tickets"

    jti: Mapped[str] = mapped_column(CHAR(36), primary_key=True, default=_new_uuid)
    user_id: Mapped[int] = mapped_column(
        BIGINT_PK,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    ticket_type: Mapped[TicketType] = mapped_column(
        Enum(TicketType, name="ticket_type", create_constraint=True),
        nullable=False,
    )
    service_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    parent_tgt_jti: Mapped[str | None] = mapped_column(
        CHAR(36),
        ForeignKey("auth_tickets.jti", ondelete="RESTRICT"),
        nullable=True,
    )
    session_key_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )
    expires_at: Mapped[datetime] = mapped_column(UTC_DATETIME, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(UTC_DATETIME, nullable=True)

    user: Mapped["User"] = relationship(foreign_keys=[user_id])
    parent_tgt: Mapped["AuthTicket | None"] = relationship(
        remote_side="AuthTicket.jti",
        foreign_keys=[parent_tgt_jti],
    )
    authenticator_nonces: Mapped[list["TicketAuthenticatorNonce"]] = relationship(
        back_populates="ticket",
        cascade="save-update, merge",
    )


class TicketAuthenticatorNonce(Base):
    """Tracks consumed authenticator nonces per ticket to prevent replay."""

    __tablename__ = "ticket_authenticator_nonces"
    __table_args__ = (
        UniqueConstraint(
            "ticket_jti",
            "nonce_b64",
            name="uq_ticket_authenticator_nonces_ticket_jti_nonce_b64",
        ),
    )

    id: Mapped[int] = mapped_column(BIGINT_PK, primary_key=True, autoincrement=True)
    ticket_jti: Mapped[str] = mapped_column(
        CHAR(36),
        ForeignKey("auth_tickets.jti", ondelete="RESTRICT"),
        nullable=False,
    )
    nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTC_DATETIME, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )

    ticket: Mapped["AuthTicket"] = relationship(back_populates="authenticator_nonces")
