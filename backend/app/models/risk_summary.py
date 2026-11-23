"""
Risk Summary Schema for aggregated cryptographic scan risk metrics.
"""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RiskSummary(BaseModel):
    """Aggregated risk assessment summary for a repository scan."""
    model_config = ConfigDict(from_attributes=True)

    scan_id: UUID
    project_id: UUID
    total_findings: int = 0
    by_risk_class: dict[str, int] = Field(default_factory=dict)
    by_priority: dict[str, int] = Field(default_factory=dict)
    by_operation: dict[str, int] = Field(default_factory=dict)
    by_path_kind: dict[str, int] = Field(default_factory=dict)
    hybrid_required: int = 0
    scanned_at: datetime | None = None
