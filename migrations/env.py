"""Alembic migration environment for HISN.

Loads ``target_metadata`` from ``app.core.database.Base`` (with all ORM models
imported) and resolves ``DATABASE_URL`` dynamically from environment / ``.env``
via ``get_settings()`` without hardcoding or logging credentials.
"""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

import app.models  # noqa: F401  (registers all 9 ORM tables on Base.metadata)
from app.core.config import get_settings
from app.core.database import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _get_database_url() -> str:
    """Resolve DATABASE_URL from Alembic config override or application settings."""
    configured = (config.get_main_option("sqlalchemy.url") or "").strip()
    if configured:
        return configured

    secret = get_settings().database_url
    if secret is None or not secret.get_secret_value().strip():
        raise RuntimeError("DATABASE_URL is not configured for Alembic migrations.")
    return secret.get_secret_value().strip()


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (--sql) without connecting to a database."""
    url = _get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using a live SQLAlchemy engine."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _get_database_url()

    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
