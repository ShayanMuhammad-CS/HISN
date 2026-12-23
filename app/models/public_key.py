"""Customer public-key ORM model for HISN.

Stores registered RSA public keys and lifecycle metadata only.
No private key material or column exists on the server.
"""

from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import (
    CHAR,
    BigInteger,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.mysql import DATETIME as MYSQL_DATETIME
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utc_now
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.user import User

_BIGINT_PK = BigInteger().with_variant(Integer, "sqlite")
_UTC_DATETIME = DateTime(timezone=True).with_variant(MYSQL_DATETIME(fsp=6), "mysql")


class PublicKeyStatus(StrEnum):
    """Lifecycle states for a registered customer public key."""

    ACTIVE = "ACTIVE"
    REPLACED = "REPLACED"
    REVOKED = "REVOKED"


class PublicKey(Base):
    """Registered customer RSA public key (never stores private keys)."""

    __tablename__ = "public_keys"
    __table_args__ = (CheckConstraint("modulus_bits >= 2048", name="modulus_bits_min_2048"),)

    id: Mapped[int] = mapped_column(_BIGINT_PK, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        _BIGINT_PK,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False, unique=True)
    algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="RSA-PSS-SHA256",
        server_default="RSA-PSS-SHA256",
    )
    modulus_bits: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[PublicKeyStatus] = mapped_column(
        Enum(PublicKeyStatus, name="public_key_status", create_constraint=True),
        nullable=False,
        default=PublicKeyStatus.ACTIVE,
    )
    replaced_by_key_id: Mapped[int | None] = mapped_column(
        _BIGINT_PK,
        ForeignKey("public_keys.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        _UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(_UTC_DATETIME, nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    user: Mapped["User"] = relationship(back_populates="public_keys")
    replaced_by_key: Mapped["PublicKey | None"] = relationship(
        remote_side="PublicKey.id",
        foreign_keys=[replaced_by_key_id],
    )
