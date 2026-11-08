from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.db.tables import FindingTable, ProjectTable, ScanTable
from app.models.finding import RiskClass
from app.models.stats import StatsResponse

router = APIRouter()


@router.get("", response_model=StatsResponse)
async def get_stats(
    db: AsyncSession = Depends(get_db),
) -> StatsResponse:
    """
    Return real database counts for projects, scans, findings, and quantum-vulnerable findings.
    Returns 0 when the database has no data (no mock or placeholder stats).
    """
    projects_count = await db.scalar(select(func.count(ProjectTable.id))) or 0
    scans_count = await db.scalar(select(func.count(ScanTable.id))) or 0
    findings_count = await db.scalar(select(func.count(FindingTable.id))) or 0
    qv_count = await db.scalar(
        select(func.count(FindingTable.id)).where(
            FindingTable.risk_class == RiskClass.QUANTUM_VULNERABLE.value
        )
    ) or 0

    return StatsResponse(
        projects=int(projects_count),
        scans=int(scans_count),
        findings=int(findings_count),
        quantum_vulnerable=int(qv_count),
    )
