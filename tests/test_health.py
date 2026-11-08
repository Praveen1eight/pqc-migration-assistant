"""
test_health.py — Step 1 smoke test.

Verifies that GET /api/v1/health returns HTTP 200 with the expected shape.
No database interaction.
"""
from __future__ import annotations

from starlette.testclient import TestClient


def test_health_returns_200(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200


def test_health_response_shape(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    body = response.json()
    assert body["status"] == "ok"
    assert "app" in body
    assert "version" in body


def test_health_app_name(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    body = response.json()
    assert body["app"] == "PQC Migration Assistant"
