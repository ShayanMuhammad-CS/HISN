"""SQLAlchemy 2.x database foundation (Base, engine, and session lifecycle).

Does not open any database connection during module import.
Never logs or embeds raw database URLs or credentials in error messages.
"""

from collections.abc import Generator
from contextlib import contextmanager

from pydantic import SecretStr
from sqlalchemy import Engine, MetaData, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Reusable declarative base for HISN ORM models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def _resolve_database_url(database_url: SecretStr | str | None) -> str:
    candidate: object = get_settings().database_url if database_url is None else database_url
    if candidate is None:
        raise ValueError("DATABASE_URL is not configured.")
    if isinstance(candidate, SecretStr):
        raw = candidate.get_secret_value()
    elif isinstance(candidate, str):
        raw = candidate
    else:
        raise TypeError("database_url must be a string, SecretStr, or None.")

    stripped = raw.strip()
    if not stripped:
        raise ValueError("DATABASE_URL is not configured.")
    return stripped


def create_db_engine(
    database_url: SecretStr | str | None = None,
    *,
    echo: bool = False,
) -> Engine:
    """Create a SQLAlchemy 2.x Engine without leaking credentials in errors."""
    raw_url = _resolve_database_url(database_url)
    try:
        parsed_url = make_url(raw_url)
    except ArgumentError:
        raise ValueError("Invalid DATABASE_URL format.") from None

    is_sqlite = parsed_url.get_backend_name() == "sqlite"
    connect_args: dict[str, object] = {}
    if is_sqlite:
        # Allow concurrent SQLite writers to wait for the write lock cleanly.
        connect_args["timeout"] = 30.0

    engine = create_engine(
        parsed_url,
        echo=echo,
        pool_pre_ping=True,
        connect_args=connect_args,
    )

    if is_sqlite:
        # Use BEGIN IMMEDIATE so concurrent SQLite transactions serialize
        # cleanly instead of hitting DEFERRED->RESERVED upgrade deadlocks,
        # and enforce foreign-key constraints on every SQLite connection.
        @event.listens_for(engine, "connect")
        def _configure_sqlite_connection(dbapi_conn, _record) -> None:
            dbapi_conn.isolation_level = None
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        @event.listens_for(engine, "begin")
        def _emit_sqlite_begin_immediate(conn) -> None:
            conn.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured SQLAlchemy 2.x session factory."""
    return sessionmaker(
        bind=engine,
        class_=Session,
        autoflush=False,
        expire_on_commit=False,
    )


def get_db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Yield a managed session for dependency injection, rolling back on error."""
    session = session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@contextmanager
def session_scope(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Context manager that commits on success, rolls back on error, and always closes."""
    session = session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
