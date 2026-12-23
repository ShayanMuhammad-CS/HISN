"""User ORM model and role enum for HISN."""

from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, Boolean, DateTime, Enum, Integer, String
from sqlalchemy.dialects.mysql import DATETIME as MYSQL_DATETIME
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utc_now
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.account import Account
    from app.models.public_key import PublicKey

_BIGINT_PK = BigInteger().with_variant(Integer, "sqlite")
_UTC_DATETIME = DateTime(timezone=True).with_variant(MYSQL_DATETIME(fsp=6), "mysql")


class UserRole(StrEnum):
    """Approved server-enforced user roles."""

    CUSTOMER = "CUSTOMER"
    BANK_OFFICER = "BANK_OFFICER"
    SECURITY_ADMIN = "SECURITY_ADMIN"


class User(Base):
    """Simulated banking user account."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(_BIGINT_PK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, name="user_role", create_constraint=True),
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        _UTC_DATETIME,
        nullable=False,
        default=utc_now,
    )

    accounts: Mapped[list["Account"]] = relationship(
        back_populates="owner",
        cascade="save-update, merge",
    )
    public_keys: Mapped[list["PublicKey"]] = relationship(
        back_populates="user",
        cascade="save-update, merge",
    )
