"""
Findings API endpoints for cryptographic inventory and quantum risk querying.

Supports filtering by:
- project: Project UUID
- scan: Scan UUID
- risk_class: quantum_vulnerable, classical_weak, quantum_reduced_margin, no_known_quantum_risk, unknown
- confidence: confirmed, potential, unknown
- algorithm: cryptographic algorithm name substring match (case-insensitive)
- file: file path substring match (case-insensitive)
- pagination: limit and offset
"""
from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.db.tables import FindingTable, ScanTable
from app.models.finding import Finding

router = APIRouter()


@router.get(
    "/findings",
    response_model=list[Finding],
)
async def list_findings(
    project: UUID | None = Query(default=None, description="Filter by project UUID"),
    project_id: UUID | None = Query(default=None, description="Alias for project UUID"),
    scan: UUID | None = Query(default=None, description="Filter by scan UUID"),
    scan_id: UUID | None = Query(default=None, description="Alias for scan UUID"),
    risk_class: str | None = Query(default=None, description="Filter by risk class"),
    confidence: str | None = Query(default=None, description="Filter by confidence"),
    algorithm: str | None = Query(default=None, description="Filter by algorithm (substring)"),
    file: str | None = Query(default=None, description="Filter by file path (substring)"),
    limit: int = Query(default=50, ge=1, le=200, description="Pagination limit"),
    offset: int = Query(default=0, ge=0, description="Pagination offset"),
    db: AsyncSession = Depends(get_db),
) -> list[Finding]:
    """
    List cryptographic findings matching optional filters with pagination.
    """
    query = select(FindingTable)

    # 1. Filter by project (via join with ScanTable)
    effective_project_id = project or project_id
    if effective_project_id is not None:
        query = query.join(ScanTable, FindingTable.scan_id == ScanTable.id).where(
            ScanTable.project_id == effective_project_id
        )

    # 2. Filter by scan
    effective_scan_id = scan or scan_id
    if effective_scan_id is not None:
        query = query.where(FindingTable.scan_id == effective_scan_id)

    # 3. Filter by risk class
    if risk_class is not None and risk_class.strip():
        query = query.where(FindingTable.risk_class == risk_class.strip().lower())

    # 4. Filter by confidence
    if confidence is not None and confidence.strip():
        query = query.where(FindingTable.confidence == confidence.strip().lower())

    # 5. Filter by algorithm substring
    if algorithm is not None and algorithm.strip():
        query = query.where(FindingTable.algorithm.ilike(f"%{algorithm.strip()}%"))

    # 6. Filter by file path substring
    if file is not None and file.strip():
        query = query.where(FindingTable.file_path.ilike(f"%{file.strip()}%"))

    # 7. Apply deterministic ordering and pagination
    query = (
        query.order_by(
            FindingTable.file_path.asc(),
            FindingTable.line_number.asc(),
            FindingTable.created_at.desc(),
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)
    records = result.scalars().all()
    return [Finding.model_validate(r) for r in records]
