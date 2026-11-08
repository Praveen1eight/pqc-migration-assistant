from __future__ import annotations

from pydantic import BaseModel, Field


class StatsResponse(BaseModel):
    projects: int = Field(default=0, ge=0, description="Total number of registered projects")
    scans: int = Field(default=0, ge=0, description="Total number of scans executed")
    findings: int = Field(default=0, ge=0, description="Total number of crypto findings recorded")
    quantum_vulnerable: int = Field(
        default=0,
        ge=0,
        description="Total findings classified as quantum-vulnerable (Shor-broken)"
    )
