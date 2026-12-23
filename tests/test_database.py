import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import (
    NAMING_CONVENTION,
    Base,
    create_db_engine,
    create_session_factory,
    get_db_session,
    session_scope,
)


def test_base_is_sqlalchemy_declarative_base_with_naming_convention() -> None:
    assert issubclass(Base, DeclarativeBase)
    assert Base.metadata.naming_convention == NAMING_CONVENTION
    for key in ("ix", "uq", "ck", "fk", "pk"):
        assert key in Base.metadata.naming_convention


def test_create_db_engine_fails_when_database_url_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr(
        "app.core.database.get_settings",
        lambda: Settings(_env_file=None),
    )
    get_settings.cache_clear()

    with pytest.raises(ValueError, match="DATABASE_URL is not configured"):
        create_db_engine()

    with pytest.raises(ValueError, match="DATABASE_URL is not configured"):
        create_db_engine("   ")

    with pytest.raises(ValueError, match="DATABASE_URL is not configured"):
        create_db_engine(SecretStr("   "))

    get_settings.cache_clear()


def test_create_db_engine_invalid_url_does_not_leak_secret() -> None:
    fake_secret = "super-secret-db-token-999"
    bad_url = f"not-a-valid-url://{fake_secret}"

    with pytest.raises(ValueError, match="Invalid DATABASE_URL") as exc_info:
        create_db_engine(SecretStr(bad_url))

    assert fake_secret not in str(exc_info.value)


def test_create_db_engine_accepts_secret_str_and_sqlite_memory() -> None:
    engine = create_db_engine(SecretStr("sqlite+pysqlite:///:memory:"))
    try:
        assert isinstance(engine, Engine)
        with engine.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()


def test_create_db_engine_reads_from_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    get_settings.cache_clear()
    engine = create_db_engine()
    try:
        with engine.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()
        get_settings.cache_clear()


def test_session_factory_configuration() -> None:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    try:
        factory = create_session_factory(engine)
        assert isinstance(factory, sessionmaker)
        assert factory.kw.get("autoflush") is False
        assert factory.kw.get("expire_on_commit") is False
    finally:
        engine.dispose()


def test_session_scope_commits_and_rolls_back_cleanly() -> None:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    try:
        factory = create_session_factory(engine)
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)"))

        # Commit path
        with session_scope(factory) as db:
            assert isinstance(db, Session)
            db.execute(text("INSERT INTO items (id, label) VALUES (1, 'committed')"))

        # Rollback path
        with pytest.raises(RuntimeError, match="boom"), session_scope(factory) as db:
            db.execute(text("INSERT INTO items (id, label) VALUES (2, 'rolled-back')"))
            raise RuntimeError("boom")

        with engine.connect() as conn:
            rows = conn.execute(text("SELECT id, label FROM items ORDER BY id")).fetchall()
        assert rows == [(1, "committed")]
    finally:
        engine.dispose()


def test_get_db_session_yields_and_rolls_back_on_error() -> None:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    try:
        factory = create_session_factory(engine)
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)"))

        gen = get_db_session(factory)
        db = next(gen)
        assert isinstance(db, Session)
        db.execute(text("INSERT INTO notes (id, body) VALUES (1, 'uncommitted')"))

        with pytest.raises(RuntimeError, match="request failed"):
            gen.throw(RuntimeError("request failed"))

        with engine.connect() as conn:
            rows = conn.execute(text("SELECT id, body FROM notes")).fetchall()
        assert rows == []
    finally:
        engine.dispose()


def test_create_db_engine_rejects_non_string_url() -> None:
    with pytest.raises(TypeError):
        create_db_engine(12345)  # type: ignore[arg-type]


def test_session_scope_rolls_back_and_closes_on_integrity_error() -> None:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    try:
        factory = create_session_factory(engine)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE ledger ("
                    "id INTEGER PRIMARY KEY, "
                    "ref TEXT NOT NULL UNIQUE"
                    ")"
                )
            )
            conn.execute(text("INSERT INTO ledger (id, ref) VALUES (1, 'tx-1')"))

        captured: list[Session] = []
        with pytest.raises(IntegrityError), session_scope(factory) as db:
            captured.append(db)
            db.execute(text("INSERT INTO ledger (id, ref) VALUES (2, 'tx-2')"))
            db.execute(text("INSERT INTO ledger (id, ref) VALUES (3, 'tx-1')"))

        assert len(captured) == 1
        assert captured[0].in_transaction() is False

        with engine.connect() as conn:
            rows = conn.execute(text("SELECT id, ref FROM ledger ORDER BY id")).fetchall()
        assert rows == [(1, "tx-1")]
    finally:
        engine.dispose()


def test_sequential_session_scopes_are_distinct_and_inactive_after_exit() -> None:
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    try:
        factory = create_session_factory(engine)
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE seq_items (id INTEGER PRIMARY KEY, val TEXT NOT NULL)"))

        with session_scope(factory) as first_db:
            first_db.execute(text("INSERT INTO seq_items (id, val) VALUES (1, 'a')"))
        assert first_db.in_transaction() is False

        with session_scope(factory) as second_db:
            second_db.execute(text("INSERT INTO seq_items (id, val) VALUES (2, 'b')"))
        assert second_db.in_transaction() is False

        assert first_db is not second_db

        with engine.connect() as conn:
            rows = conn.execute(text("SELECT id, val FROM seq_items ORDER BY id")).fetchall()
        assert rows == [(1, "a"), (2, "b")]
    finally:
        engine.dispose()
