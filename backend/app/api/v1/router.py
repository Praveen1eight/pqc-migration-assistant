from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import health

router = APIRouter()

router.include_router(health.router, tags=["health"])

# Future routers added here as phases progress:
# router.include_router(projects.router, prefix="/projects", tags=["projects"])
# router.include_router(scans.router,    prefix="/scans",    tags=["scans"])
