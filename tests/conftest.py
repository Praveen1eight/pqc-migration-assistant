"""
conftest.py — pytest fixtures for the full test suite.

Phase 1: provides a synchronous Starlette TestClient for simple endpoint tests.
Phase 3+: will add an async SQLite engine + async HTTPX client fixture.
"""
from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from app.main import app


@pytest.fixture
def client() -> TestClient:
    """
    Synchronous Starlette TestClient backed by the FastAPI app.

    Uses httpx under the hood; no event loop required from the test side.
    Fast for Phase 1 endpoint smoke-tests.
    """
    with TestClient(app) as tc:
        yield tc
