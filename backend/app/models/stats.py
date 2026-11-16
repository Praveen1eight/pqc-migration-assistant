from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field


class RiskClassCount(BaseModel):
    """Aggregate count of findings for a single risk classification."""

    risk_class: str
    count: int = Field(ge=0)


class LanguageCount(BaseModel):
    """Aggregate count of findings for a single source language."""

    language: str
    count: int = Field(ge=0)


class AlgorithmCount(BaseModel):
    """Aggregate count of findings for a single cryptographic algorithm."""

    algorithm: str
    count: int = Field(ge=0)


class ScanFindingCount(BaseModel):
    """Aggregate finding count and metadata for a single scan execution."""

    scan_id: UUID
    project_id: UUID
    project_name: str | None = None
    status: str
    created_at: datetime
    count: int = Field(ge=0)


class FindingsOverTimePoint(BaseModel):
    """Daily aggregate count of recorded findings in UTC YYYY-MM-DD format."""

    date: str = Field(description="UTC date bucket in YYYY-MM-DD format")
    count: int = Field(ge=0)


class StatsResponse(BaseModel):
    projects: int = Field(default=0, ge=0, description="Total number of registered projects")
    scans: int = Field(default=0, ge=0, description="Total number of scans executed")
    findings: int = Field(default=0, ge=0, description="Total number of crypto findings recorded")
    quantum_vulnerable: int = Field(
        default=0,
        ge=0,
        description="Total findings classified as quantum-vulnerable (Shor-broken)",
    )
    findings_by_risk_class: list[RiskClassCount] = Field(
        default_factory=list,
        description="Finding counts grouped by risk classification",
    )
    findings_by_language: list[LanguageCount] = Field(
        default_factory=list,
        description="Finding counts grouped by detected language",
    )
    findings_by_algorithm: list[AlgorithmCount] = Field(
        default_factory=list,
        description="Top 10 cryptographic algorithms ordered by finding count",
    )
    findings_per_scan: list[ScanFindingCount] = Field(
        default_factory=list,
        description="Finding counts per scan ordered chronologically",
    )
    findings_over_time: list[FindingsOverTimePoint] = Field(
        default_factory=list,
        description="Finding counts grouped by UTC date in YYYY-MM-DD chronological order",
    )
