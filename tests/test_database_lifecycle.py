"""Tests for lazy DB engine thread safety and FastAPI lifespan disposal."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Annotated

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import _get_session_factory, get_db
from app.core.config import Settings
from app.core.database import create_db_engine, create_session_factory
from app.main import create_app


def _make_settings(db_url: str = "sqlite+pysqlite:///:memory:") -> Settings:
    return Settings(
        _env_file=None,
        environment="testing",
        database_url=db_url,
    )


def test_shutdown_without_db_initialization_is_safe() -> None:
    app = create_app(settings=_make_settings())

    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        assert app.state.session_factory is None
        assert getattr(app.state, "engine", None) is None

    assert app.state.session_factory is None
    assert getattr(app.state, "engine", None) is None


def test_lazy_engine_disposed_on_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[object] = []
    disposed: list[int] = []

    def _tracked_create_engine(database_url=None, *, echo: bool = False):
        engine = create_db_engine(database_url, echo=echo)
        original_dispose = engine.dispose

        def _tracked_dispose(close: bool = True) -> None:
            disposed.append(id(engine))
            original_dispose(close=close)

        monkeypatch.setattr(engine, "dispose", _tracked_dispose)
        created.append(engine)
        return engine

    monkeypatch.setattr("app.api.deps.create_db_engine", _tracked_create_engine)

    app = create_app(settings=_make_settings())

    @app.get("/_test/ping-db")
    def _ping_db(db: Annotated[Session, Depends(get_db)]) -> dict[str, int]:
        return {"ok": db.execute(text("SELECT 1")).scalar_one()}

    with TestClient(app) as client:
        resp = client.get("/_test/ping-db")
        assert resp.status_code == 200
        assert resp.json() == {"ok": 1}
        assert len(created) == 1
        assert disposed == []
        assert app.state.owns_engine is True

    assert disposed == [id(created[0])]
    assert app.state.engine is None
    assert app.state.session_factory is None
    assert app.state.owns_engine is False


def test_injected_session_factory_and_engine_not_disposed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    external_engine = create_db_engine("sqlite+pysqlite:///:memory:")
    external_factory = create_session_factory(external_engine)
    dispose_calls = 0
    original_dispose = external_engine.dispose

    def _tracked_dispose(close: bool = True) -> None:
        nonlocal dispose_calls
        dispose_calls += 1
        original_dispose(close=close)

    monkeypatch.setattr(external_engine, "dispose", _tracked_dispose)

    try:
        app = create_app(settings=_make_settings(), session_factory=external_factory)
        # Even if a caller attaches the external engine to state, it must not be disposed.
        app.state.engine = external_engine

        @app.get("/_test/ping-db")
        def _ping_db(db: Annotated[Session, Depends(get_db)]) -> dict[str, int]:
            return {"ok": db.execute(text("SELECT 1")).scalar_one()}

        with TestClient(app) as client:
            resp = client.get("/_test/ping-db")
            assert resp.status_code == 200
            assert resp.json() == {"ok": 1}

        assert dispose_calls == 0
        assert app.state.session_factory is external_factory
    finally:
        original_dispose()


def test_concurrent_lazy_initialization_creates_single_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[object] = []
    disposed: list[int] = []
    count_lock = threading.Lock()

    def _slow_create_engine(database_url=None, *, echo: bool = False):
        time.sleep(0.05)
        engine = create_db_engine(database_url, echo=echo)
        original_dispose = engine.dispose

        def _tracked_dispose(close: bool = True) -> None:
            disposed.append(id(engine))
            original_dispose(close=close)

        engine.dispose = _tracked_dispose  # type: ignore[method-assign]
        with count_lock:
            created.append(engine)
        return engine

    monkeypatch.setattr("app.api.deps.create_db_engine", _slow_create_engine)

    app = create_app(settings=_make_settings())
    num_threads = 8
    barrier = threading.Barrier(num_threads)

    def _worker() -> object:
        fake_request = SimpleNamespace(app=app)
        barrier.wait(timeout=5)
        return _get_session_factory(fake_request)  # type: ignore[arg-type]

    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        results = list(executor.map(lambda _: _worker(), range(num_threads)))

    assert len(results) == num_threads
    assert len(created) == 1
    assert all(factory is results[0] for factory in results)
    assert app.state.owns_engine is True

    # Verify shutdown disposes the single created engine exactly once.
    with TestClient(app):
        pass

    assert disposed == [id(created[0])]
    assert app.state.engine is None
    assert app.state.session_factory is None
