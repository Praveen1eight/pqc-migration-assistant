"""
Scans API endpoints for project repository archive upload and status tracking.

Endpoints:
- POST /api/v1/projects/{project_id}/scans: Multipart zip upload with validation.
- GET  /api/v1/projects/{project_id}/scans: List all scans for a project.
- GET  /api/v1/scans/{scan_id}: Get scan details including findings.
- GET  /api/v1/scans/{scan_id}/cbom: Generate CycloneDX 1.6 CBOM JSON.
- GET  /api/v1/scans/{scan_id}/recommendations: Generate deterministic migration recommendations.
- GET  /api/v1/scans/{scan_id}/risk-summary: Aggregated risk metrics and priority distributions.
"""
from __future__ import annotations

from datetime import datetime, timezone
import email
from email.policy import default
import io
from pathlib import Path
from typing import Any, Final
from uuid import UUID
import zipfile

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.db.tables import ProjectTable, ScanTable
from app.models.recommendation import Recommendation
from app.models.risk_summary import RiskSummary
from app.models.scan import Scan
from app.recommend import generate_recommendations, generate_risk_summary
from app.reports import build_scan_report, render_report_csv, render_report_html
from app.scanner.cbom import generate_cbom
from app.scanner.service import SCANNER_VERSION, scan_project_archive

router = APIRouter()

# 50 MB maximum archive upload size limit
MAX_UPLOAD_SIZE_BYTES: Final[int] = 50 * 1024 * 1024


def extract_file_from_multipart(
    content_type: str, body: bytes
) -> tuple[str, bytes]:
    """
    Extract uploaded file name and binary content from multipart/form-data
    using standard library email.message_from_bytes without external dependencies.
    """
    if not content_type or not content_type.strip().lower().startswith("multipart/form-data"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Content-Type must be multipart/form-data",
        )

    headers_bytes = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
    try:
        msg = email.message_from_bytes(headers_bytes + body, policy=default)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse multipart request: {e}",
        ) from e

    # Find the uploaded file part
    for part in msg.iter_parts():
        filename = part.get_filename()
        content_disposition = part.get("Content-Disposition", "")
        if filename or 'name="file"' in content_disposition or 'name="archive"' in content_disposition:
            payload = part.get_payload(decode=True)
            if payload is not None:
                return filename or "upload.zip", payload

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="No file found in multipart upload",
    )


@router.post(
    "/projects/{project_id}/scans",
    response_model=Scan,
    status_code=status.HTTP_201_CREATED,
)
async def create_scan_for_project(
    project_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Scan:
    """
    Upload a repository ZIP archive and trigger static security analysis.

    Validates:
    - Project existence (404 if missing)
    - Multipart content type (400 if invalid)
    - .zip extension (400 if invalid)
    - File size limit (413 if too large, 400 if empty)
    - Archive content integrity (400 if not a valid ZIP)
    """
    # 1. Verify project exists
    project = await db.get(ProjectTable, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project {project_id} not found",
        )

    # 2. Extract uploaded file from multipart body
    content_type = request.headers.get("content-type", "")
    body = await request.body()
    filename, file_bytes = extract_file_from_multipart(content_type, body)

    # 3. Validate file extension
    if not filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file extension. Only .zip archives are supported.",
        )

    # 4. Validate size limit and non-empty content
    if len(file_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded archive is empty.",
        )
    if len(file_bytes) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Archive exceeds maximum allowed size of {MAX_UPLOAD_SIZE_BYTES} bytes.",
        )

    # 5. Validate archive content integrity
    if not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is not a valid ZIP archive.",
        )

    # 6. Execute scan pipeline
    scan_record = await scan_project_archive(
        db=db,
        project_id=project_id,
        archive=file_bytes,
        source_name=filename,
        scanner_version=SCANNER_VERSION,
    )

    # Eagerly load findings to satisfy response_model without async lazy-load issues
    stmt = (
        select(ScanTable)
        .options(selectinload(ScanTable.findings))
        .where(ScanTable.id == scan_record.id)
    )
    res = await db.execute(stmt)
    loaded_scan = res.scalar_one()

    return Scan.model_validate(loaded_scan)


@router.get(
    "/projects/{project_id}/scans",
    response_model=list[Scan],
)
async def list_scans_for_project(
    project_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> list[Scan]:
    """List all scans for a given project, ordered by creation date descending."""
    project = await db.get(ProjectTable, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project {project_id} not found",
        )

    stmt = (
        select(ScanTable)
        .options(selectinload(ScanTable.findings))
        .where(ScanTable.project_id == project_id)
        .order_by(ScanTable.created_at.desc())
    )
    res = await db.execute(stmt)
    records = res.scalars().all()
    return [Scan.model_validate(r) for r in records]


@router.get(
    "/scans/{scan_id}",
    response_model=Scan,
)
async def get_scan(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> Scan:
    """Get scan details and associated findings by scan UUID."""
    stmt = (
        select(ScanTable)
        .options(selectinload(ScanTable.findings))
        .where(ScanTable.id == scan_id)
    )
    res = await db.execute(stmt)
    scan = res.scalar_one_or_none()

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    return Scan.model_validate(scan)


async def _load_scan_for_report(
    scan_id: UUID,
    db: AsyncSession,
    *,
    include_project: bool = True,
) -> ScanTable:
    options = [selectinload(ScanTable.findings)]
    if include_project:
        options.append(selectinload(ScanTable.project))
    stmt = select(ScanTable).options(*options).where(ScanTable.id == scan_id)
    res = await db.execute(stmt)
    scan = res.scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )
    return scan


@router.get(
    "/scans/{scan_id}/cbom",
    response_model=dict[str, Any],
)
async def get_scan_cbom(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Generate and return a CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
    for a completed scan, containing cryptographic-asset components with
    code evidence occurrences.
    """
    scan = await _load_scan_for_report(scan_id, db, include_project=True)
    project_name = scan.project.name if scan.project else "unknown-project"
    return generate_cbom(
        project_id=str(scan.project_id),
        project_name=project_name,
        scan_id=str(scan.id),
        scanner_version=scan.scanner_version or SCANNER_VERSION,
        findings=scan.findings,
    )


@router.get("/scans/{scan_id}/reports/json")
async def get_scan_report_json(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Export a scan report as structured JSON."""
    scan = await _load_scan_for_report(scan_id, db, include_project=True)
    report = build_scan_report(scan, SCANNER_VERSION)
    short_id = str(scan.id)[:8]
    return JSONResponse(
        content=report,
        headers={
            "Content-Disposition": f'attachment; filename="report-{short_id}.json"',
        },
    )


@router.get("/scans/{scan_id}/reports/csv")
async def get_scan_report_csv(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export a scan report as formula-injection-guarded CSV."""
    scan = await _load_scan_for_report(scan_id, db, include_project=True)
    report = build_scan_report(scan, SCANNER_VERSION)
    csv_body = render_report_csv(report)
    short_id = str(scan.id)[:8]
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="report-{short_id}.csv"',
        },
    )


@router.get("/scans/{scan_id}/reports/html", response_class=HTMLResponse)
async def get_scan_report_html(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """Export a scan report as printable HTML (browser print-to-PDF compatible)."""
    scan = await _load_scan_for_report(scan_id, db, include_project=True)
    report = build_scan_report(scan, SCANNER_VERSION)
    html_body = render_report_html(report)
    return HTMLResponse(content=html_body)


@router.get(
    "/scans/{scan_id}/recommendations",
    response_model=list[Recommendation],
)
async def get_scan_recommendations(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> list[Recommendation]:
    """
    Generate deterministic migration recommendations for all findings in a scan.
    """
    stmt = (
        select(ScanTable)
        .options(selectinload(ScanTable.findings))
        .where(ScanTable.id == scan_id)
    )
    res = await db.execute(stmt)
    scan = res.scalar_one_or_none()

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    return generate_recommendations(scan.findings)


@router.get(
    "/scans/{scan_id}/risk-summary",
    response_model=RiskSummary,
)
async def get_scan_risk_summary(
    scan_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> RiskSummary:
    """
    Generate aggregated cryptographic risk metrics and priority distributions for a scan.
    """
    stmt = (
        select(ScanTable)
        .options(selectinload(ScanTable.findings))
        .where(ScanTable.id == scan_id)
    )
    res = await db.execute(stmt)
    scan = res.scalar_one_or_none()

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    return generate_risk_summary(scan)


