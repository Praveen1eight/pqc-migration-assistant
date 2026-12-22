from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.db.tables import FindingTable, ProjectTable, ScanTable
from app.models.finding import Operation, RiskClass
from app.models.stats import (
    AlgorithmCount,
    FindingsOverTimePoint,
    LanguageCount,
    RiskClassCount,
    ScanFindingCount,
    StatsResponse,
)

router = APIRouter()

TOP_ALGORITHMS_LIMIT = 10


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes returned by SQLite to UTC-aware datetimes."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _utc_date_bucket_expr(db: AsyncSession, column: ColumnElement[Any]) -> ColumnElement[str]:
    """Build a portable YYYY-MM-DD date bucket expression for SQLite and PostgreSQL."""
    dialect_name = db.get_bind().dialect.name
    if dialect_name == "postgresql":
        return func.to_char(func.timezone("UTC", column), "YYYY-MM-DD")
    return func.strftime("%Y-%m-%d", column)


async def _group_finding_counts(
    db: AsyncSession,
    column: ColumnElement[str],
    limit: int | None = None,
) -> list[tuple[str, int]]:
    """Count code findings grouped by a string column ordered by frequency then name (excludes dependencies)."""
    count_col = func.count(FindingTable.id).label("count")
    stmt = (
        select(column.label("group_key"), count_col)
        .where(FindingTable.operation != Operation.DEPENDENCY.value)
        .group_by(column)
        .order_by(count_col.desc(), column.asc())
    )
    if limit is not None:
        stmt = stmt.limit(limit)
    rows = (await db.execute(stmt)).all()
    return [(str(row.group_key), int(row.count)) for row in rows]


async def _get_findings_per_scan(db: AsyncSession) -> list[ScanFindingCount]:
    """Return code finding counts for every recorded scan in chronological order (excludes dependencies)."""
    stmt = (
        select(
            ScanTable.id.label("scan_id"),
            ScanTable.project_id.label("project_id"),
            ProjectTable.name.label("project_name"),
            ScanTable.status.label("status"),
            ScanTable.created_at.label("created_at"),
            func.count(FindingTable.id).label("count"),
        )
        .select_from(ScanTable)
        .outerjoin(ProjectTable, ProjectTable.id == ScanTable.project_id)
        .outerjoin(
            FindingTable,
            and_(
                FindingTable.scan_id == ScanTable.id,
                FindingTable.operation != Operation.DEPENDENCY.value,
            ),
        )
        .group_by(
            ScanTable.id,
            ScanTable.project_id,
            ProjectTable.name,
            ScanTable.status,
            ScanTable.created_at,
        )
        .order_by(ScanTable.created_at.asc(), ScanTable.id.asc())
    )
    rows = (await db.execute(stmt)).all()
    return [
        ScanFindingCount(
            scan_id=row.scan_id,
            project_id=row.project_id,
            project_name=row.project_name,
            status=str(row.status),
            created_at=_ensure_utc(row.created_at),
            count=int(row.count),
        )
        for row in rows
    ]


async def _get_findings_over_time(db: AsyncSession) -> list[FindingsOverTimePoint]:
    """Return daily code finding totals ordered chronologically by UTC date (excludes dependencies)."""
    date_expr = _utc_date_bucket_expr(db, FindingTable.created_at)
    stmt = (
        select(
            date_expr.label("date_bucket"),
            func.count(FindingTable.id).label("count"),
        )
        .where(FindingTable.operation != Operation.DEPENDENCY.value)
        .group_by(date_expr)
        .order_by(date_expr.asc())
    )
    rows = (await db.execute(stmt)).all()
    return [
        FindingsOverTimePoint(date=str(row.date_bucket), count=int(row.count))
        for row in rows
    ]


@router.get("", response_model=StatsResponse)
async def get_stats(
    db: AsyncSession = Depends(get_db),
) -> StatsResponse:
    """
    Return real database counts and aggregate distributions for projects, scans, and findings.
    Returns zeros and empty lists when the database has no data (no mock or placeholder stats).
    """
    projects_count = int(await db.scalar(select(func.count(ProjectTable.id))) or 0)
    scans_count = int(await db.scalar(select(func.count(ScanTable.id))) or 0)

    risk_groups = await _group_finding_counts(db, FindingTable.risk_class)
    findings_by_risk_class = [
        RiskClassCount(risk_class=key, count=count) for key, count in risk_groups
    ]
    findings_count = sum(item.count for item in findings_by_risk_class)
    qv_count = sum(
        item.count
        for item in findings_by_risk_class
        if item.risk_class == RiskClass.QUANTUM_VULNERABLE.value
    )

    language_groups = await _group_finding_counts(db, FindingTable.language)
    findings_by_language = [
        LanguageCount(language=key, count=count) for key, count in language_groups
    ]

    algorithm_groups = await _group_finding_counts(
        db,
        FindingTable.algorithm,
        limit=TOP_ALGORITHMS_LIMIT,
    )
    findings_by_algorithm = [
        AlgorithmCount(algorithm=key, count=count) for key, count in algorithm_groups
    ]

    findings_per_scan = await _get_findings_per_scan(db)
    findings_over_time = await _get_findings_over_time(db)

    return StatsResponse(
        projects=projects_count,
        scans=scans_count,
        findings=findings_count,
        quantum_vulnerable=qv_count,
        findings_by_risk_class=findings_by_risk_class,
        findings_by_language=findings_by_language,
        findings_by_algorithm=findings_by_algorithm,
        findings_per_scan=findings_per_scan,
        findings_over_time=findings_over_time,
    )
