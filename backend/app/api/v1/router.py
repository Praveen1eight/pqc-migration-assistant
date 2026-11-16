from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import findings, health, projects, scans, stats

router = APIRouter()

router.include_router(health.router, tags=["health"])
router.include_router(projects.router, prefix="/projects", tags=["projects"])
router.include_router(scans.router, tags=["scans"])
router.include_router(findings.router, tags=["findings"])
router.include_router(stats.router, prefix="/stats", tags=["stats"])
