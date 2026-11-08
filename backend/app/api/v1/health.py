from __future__ import annotations

from fastapi import APIRouter

from app.config import get_settings

router = APIRouter()


@router.get("/health")
async def health_check() -> dict[str, str]:
    """
    Liveness probe.

    Returns the app name and version so callers can confirm which instance
    they are talking to. No database query is performed here — connection
    health is checked separately in a readiness probe (Phase 3).
    """
    settings = get_settings()
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
    }
