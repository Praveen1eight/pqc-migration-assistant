"""
Scanner execution service orchestrating repository scanning workflow.

Workflow:
1. Validates project existence.
2. Creates or transitions Scan record: pending -> running -> completed/failed.
3. Safely extracts archive into an isolated temporary directory (safe_extract_zip).
4. Walks files with resource and symlink boundaries (walk_directory).
5. Detects programming languages per file (detect_language).
6. Dispatches to registered LanguageAdapters (Python AST analysis).
7. Runs static dependency analysis (analyze_python_dependencies).
8. Persists Scan metadata and all extracted Findings into database.
9. Guaranteed cleanup: removes the temporary extraction directory even on errors.
"""
from __future__ import annotations

from datetime import datetime, timezone
import io
from pathlib import Path
import shutil
import tempfile
from typing import BinaryIO
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.tables import FindingTable, ProjectTable, ScanTable
from app.models.finding import FindingBase, SupportedLanguage
from app.models.scan import ScanStatus
# Ensure language adapters are registered in default_registry
import app.scanner.adapters.python_adapter  # noqa: F401
from app.scanner.base import default_registry
from app.scanner.dependencies import analyze_python_dependencies
from app.scanner.language import detect_language
from app.scanner.safe_extract import safe_extract_zip
from app.scanner.version import SCANNER_VERSION
from app.scanner.walker import walk_directory


class ScannerService:
    """Service orchestrating archive extraction, AST analysis, and finding persistence."""

    def __init__(
        self,
        scanner_version: str = SCANNER_VERSION,
    ) -> None:
        self.scanner_version = scanner_version

    async def execute_scan(
        self,
        db: AsyncSession,
        project_id: UUID,
        archive: Path | str | bytes | BinaryIO,
        source_name: str = "repository.zip",
        scan_id: UUID | None = None,
    ) -> ScanTable:
        """
        Execute full static analysis pipeline for an uploaded archive.

        Transitions:
        - Creates / fetches scan record in 'pending' status.
        - Updates to 'running' status with started_at timestamp.
        - On success: saves findings, sets status to 'completed' with completed_at.
        - On failure: sets status to 'failed' with error message and completed_at.
        - Finally: deletes temporary extraction directory from disk.
        """
        # 1. Verify project exists
        project = await db.get(ProjectTable, project_id)
        if project is None:
            raise ValueError(f"Project {project_id} not found")

        # 2. Initialize or retrieve scan in pending status
        if scan_id is not None:
            scan = await db.get(ScanTable, scan_id)
            if scan is None:
                raise ValueError(f"Scan {scan_id} not found")
            scan.status = ScanStatus.PENDING.value
        else:
            scan = ScanTable(
                id=uuid4(),
                project_id=project_id,
                status=ScanStatus.PENDING.value,
                source_path=source_name,
                scanner_version=self.scanner_version,
                languages=[],
                warnings=[],
                started_at=None,
                completed_at=None,
                error=None,
            )
            db.add(scan)

        await db.commit()
        await db.refresh(scan)

        # 3. Transition to running
        scan.status = ScanStatus.RUNNING.value
        scan.started_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(scan)

        temp_dir: Path | None = None

        try:
            # 4. Safe extraction to isolated temp directory
            # Creates a dedicated temp directory per scan
            temp_dest = Path(tempfile.mkdtemp(prefix="pqc_repo_scan_")).resolve()
            temp_dir = safe_extract_zip(archive, destination_dir=temp_dest)

            detected_languages: set[str] = set()
            extracted_findings: list[FindingBase] = []

            # 5. Walk extracted directory safely (skipping symlinks, hidden dirs, caches)
            for file_path in walk_directory(temp_dir):
                lang = detect_language(file_path)
                if lang is not None:
                    detected_languages.add(lang.value)

                # Look up adapter for this file
                adapter = default_registry.get_for_file(file_path)
                if adapter is not None:
                    file_findings = adapter.extract_crypto_operations(
                        file_path, relative_to=temp_dir
                    )
                    extracted_findings.extend(file_findings)

            # 6. Static dependency analysis across manifests in repository
            dep_findings, dep_warnings = analyze_python_dependencies(temp_dir, relative_to=temp_dir)
            extracted_findings.extend(dep_findings)
            formatted_warnings: list[str] = [
                f"{w.file_path}: {w.message}" if w.line_number is None else f"{w.file_path}:{w.line_number}: {w.message}"
                for w in dep_warnings
            ]

            # 7. Persist findings to database
            finding_records: list[FindingTable] = []
            for f in extracted_findings:
                rec = FindingTable(
                    id=uuid4(),
                    scan_id=scan.id,
                    file_path=f.file_path,
                    line_number=f.line_number,
                    language=f.language.value if hasattr(f.language, "value") else str(f.language),
                    algorithm=f.algorithm,
                    api_or_library=f.api_or_library,
                    operation=f.operation.value if hasattr(f.operation, "value") else str(f.operation),
                    risk_class=f.risk_class.value if hasattr(f.risk_class, "value") else str(f.risk_class),
                    explanation=f.explanation,
                    evidence=f.evidence,
                    remediation=f.remediation,
                    confidence=f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence),
                    parameters=f.parameters or {},
                )
                finding_records.append(rec)

            if finding_records:
                db.add_all(finding_records)

            # 8. Mark scan as completed
            scan.status = ScanStatus.COMPLETED.value
            scan.languages = sorted(detected_languages)
            scan.warnings = formatted_warnings
            scan.completed_at = datetime.now(timezone.utc)
            scan.error = None

            await db.commit()
            await db.refresh(scan)
            return scan

        except Exception as exc:
            # Mark scan as failed with error details
            await db.rollback()
            scan.status = ScanStatus.FAILED.value
            scan.error = str(exc)
            scan.completed_at = datetime.now(timezone.utc)
            await db.commit()
            await db.refresh(scan)
            return scan

        finally:
            # 9. Guaranteed cleanup: always delete temp directory
            if temp_dir is not None and temp_dir.exists():
                shutil.rmtree(temp_dir, ignore_errors=True)


# Module-level default service instance
default_scanner_service = ScannerService()


async def scan_project_archive(
    db: AsyncSession,
    project_id: UUID,
    archive: Path | str | bytes | BinaryIO,
    source_name: str = "repository.zip",
    scanner_version: str = SCANNER_VERSION,
) -> ScanTable:
    """Convenience helper to execute a scan on an uploaded archive."""
    service = ScannerService(scanner_version=scanner_version)
    return await service.execute_scan(
        db=db,
        project_id=project_id,
        archive=archive,
        source_name=source_name,
    )
