"""Shared SQLAlchemy 2.x column type helpers for HISN models."""

from sqlalchemy import BigInteger, DateTime, Integer
from sqlalchemy.dialects.mysql import DATETIME as MYSQL_DATETIME

# BIGINT on MySQL 8; INTEGER on SQLite so AUTOINCREMENT primary keys work cleanly.
BIGINT_PK = BigInteger().with_variant(Integer, "sqlite")

# DATETIME(6) on MySQL 8; timezone-aware DateTime on SQLite.
UTC_DATETIME = DateTime(timezone=True).with_variant(MYSQL_DATETIME(fsp=6), "mysql")
