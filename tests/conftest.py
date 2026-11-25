"""
conftest.py — pytest fixtures for the full test suite.

Uses an in-memory SQLite database (aiosqlite) with StaticPool so all
async connections share the same memory space during test execution.
"""
from __future__ import annotations

from collections.abc import AsyncGenerator

import pytest
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool
from sqlalchemy import event
from starlette.testclient import TestClient

from app.database import Base, get_db
from app.main import app

# In-memory SQLite async engine with StaticPool
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)


@event.listens_for(test_engine.sync_engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

TestingSessionLocal = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


@pytest.fixture(autouse=True)
def setup_test_database():
    """Create all tables before each test and drop them after."""
    import asyncio

    async def _init_models():
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def _drop_models():
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)

    asyncio.run(_init_models())
    yield
    asyncio.run(_drop_models())


@pytest.fixture
def db_session() -> AsyncSession:
    """Provide a direct DB session for tests inserting fixture data."""
    return TestingSessionLocal()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """TestClient wired to FastAPI with get_db overridden to use SQLite."""
    from app import config, database

    monkeypatch.setattr(database, "engine", test_engine)
    monkeypatch.setattr(database, "async_session_factory", TestingSessionLocal)
    monkeypatch.setenv("DATABASE_URL", TEST_DATABASE_URL)
    config.get_settings.cache_clear()

    async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with TestingSessionLocal() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as tc:
            yield tc
    finally:
        app.dependency_overrides.clear()
        monkeypatch.undo()
        config.get_settings.cache_clear()
