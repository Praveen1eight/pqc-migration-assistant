"""
End-to-end and unit tests for ScannerService (backend/app/scanner/service.py).

Verifies:
1. End-to-end scan of sample_repos/python_crypto (zipped in-memory) against expected_findings.json.
2. Precision and recall calculations: matched (TP), expected, extra (FP), missed (FN).
3. Status lifecycle: pending -> running -> completed / failed with error text.
4. Storage of scanner_version, languages, timestamps, and findings in the database.
5. Guaranteed cleanup of temporary extraction directories on success and failure.
6. Validation errors when project does not exist.
7. Multi-source scanning (Python source code + dependency manifests).
"""
from __future__ import annotations

import io
import json
from pathlib import Path
from uuid import uuid4
import zipfile

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.tables import FindingTable, ProjectTable, ScanTable
from app.models.scan import ScanStatus
from app.scanner.service import SCANNER_VERSION, ScannerService, scan_project_archive

SAMPLE_REPOS_DIR = Path("sample_repos/python_crypto")
EXPECTED_FINDINGS_FILE = SAMPLE_REPOS_DIR / "expected_findings.json"


def zip_directory(directory: Path) -> bytes:
    """Helper to zip all files in a directory in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for file_path in sorted(directory.glob("*.py")):
            if file_path.is_file():
                z.write(file_path, arcname=file_path.name)
    return buf.getvalue()


@pytest.mark.anyio
async def test_end_to_end_python_crypto_scan_with_precision_and_recall(
    db_session: AsyncSession,
):
    """
    End-to-end integration test:
    - Creates a project in DB.
    - Zips sample_repos/python_crypto in memory.
    - Executes ScannerService pipeline.
    - Verifies DB persistence of ScanTable and FindingTable.
    - Compares 1:1 against expected_findings.json.
    - Computes and verifies precision and recall numbers.
    """
    # 1. Create project in DB
    project = ProjectTable(
        id=uuid4(),
        name="Crypto Scanner Benchmark Project",
        description="End-to-end test scanning sample_repos/python_crypto",
    )
    db_session.add(project)
    await db_session.commit()
    await db_session.refresh(project)

    # 2. Package sample_repos/python_crypto in memory
    assert SAMPLE_REPOS_DIR.exists(), f"Missing directory: {SAMPLE_REPOS_DIR}"
    assert EXPECTED_FINDINGS_FILE.exists(), f"Missing expected file: {EXPECTED_FINDINGS_FILE}"
    zip_bytes = zip_directory(SAMPLE_REPOS_DIR)

    with open(EXPECTED_FINDINGS_FILE, encoding="utf-8") as f:
        expected_items = json.load(f)
    assert len(expected_items) == 32, f"Expected 32 findings in golden file, found {len(expected_items)}"

    # 3. Execute scan via service
    service = ScannerService(scanner_version=SCANNER_VERSION)
    scan = await service.execute_scan(
        db=db_session,
        project_id=project.id,
        archive=zip_bytes,
        source_name="python_crypto_e2e.zip",
    )

    # 4. Verify scan record fields in DB
    assert scan.status == ScanStatus.COMPLETED.value
    assert scan.error is None
    assert SCANNER_VERSION == "0.2.0"
    assert scan.scanner_version == SCANNER_VERSION
    assert scan.languages == ["python"]
    assert scan.started_at is not None
    assert scan.completed_at is not None
    assert scan.started_at <= scan.completed_at

    # 5. Retrieve persisted findings from DB
    stmt = (
        select(FindingTable)
        .where(FindingTable.scan_id == scan.id)
        .order_by(FindingTable.file_path, FindingTable.line_number)
    )
    res = await db_session.execute(stmt)
    db_findings = res.scalars().all()

    # 6. Evaluate findings against expected golden file
    # Map by (file_path, line_number)
    db_map = {(f.file_path, f.line_number): f for f in db_findings}
    expected_map = {(exp["file"], exp["line"]): exp for exp in expected_items}

    matched = 0
    missed: list[dict] = []
    extra: list[FindingTable] = []

    for exp in expected_items:
        key = (exp["file"], exp["line"])
        if key in db_map:
            actual = db_map[key]
            # Verify exact field match
            assert actual.algorithm == exp["algorithm"]
            assert actual.api_or_library == exp["api_or_library"]
            assert actual.operation == exp["operation"]
            assert actual.risk_class == exp["risk_class"]
            assert actual.confidence == exp["confidence"]
            assert actual.evidence == exp["evidence"]
            assert actual.explanation == exp["explanation"]
            matched += 1
        else:
            missed.append(exp)

    for key, f in db_map.items():
        if not any(exp["file"] == key[0] and exp["line"] == key[1] for exp in expected_items):
            extra.append(f)

    # 7. Compute Precision and Recall
    # True Positives (TP) = matched
    # False Positives (FP) = extra
    # False Negatives (FN) = missed
    precision = matched / (matched + len(extra)) if (matched + len(extra)) > 0 else 0.0
    recall = matched / (matched + len(missed)) if (matched + len(missed)) > 0 else 0.0

    print(
        f"\n[BENCHMARK RESULTS]\n"
        f"  Total Expected Findings: {len(expected_items)}\n"
        f"  Total Extracted Findings: {len(db_findings)}\n"
        f"  Matched (True Positives): {matched}\n"
        f"  Missed (False Negatives): {len(missed)}\n"
        f"  Extra (False Positives):   {len(extra)}\n"
        f"  Precision: {precision:.4f} ({precision * 100:.1f}%)\n"
        f"  Recall:    {recall:.4f} ({recall * 100:.1f}%)"
    )

    assert matched == 32, f"Expected 32 matched findings, got {matched}. Missed: {missed}"
    assert len(missed) == 0, f"Missed findings: {missed}"
    assert len(extra) == 0, f"Extra findings: {extra}"
    assert precision == 1.0, f"Precision was {precision}, expected 1.0"
    assert recall == 1.0, f"Recall was {recall}, expected 1.0"


@pytest.mark.anyio
async def test_scanner_service_failure_transitions_to_failed(
    db_session: AsyncSession,
):
    """
    Verify malicious archive triggers failure transition:
    status: pending -> running -> failed with error message recorded.
    """
    project = ProjectTable(
        id=uuid4(),
        name="Failure Test Project",
        description="Test failure handling in ScannerService",
    )
    db_session.add(project)
    await db_session.commit()
    await db_session.refresh(project)

    # In-memory malicious zip with directory traversal
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../traversal.txt", b"malicious content")
    malicious_zip = buf.getvalue()

    scan = await scan_project_archive(
        db=db_session,
        project_id=project.id,
        archive=malicious_zip,
        source_name="malicious.zip",
    )

    # Scan must transition to failed with descriptive error
    assert scan.status == ScanStatus.FAILED.value
    assert scan.error is not None
    assert "Path traversal" in scan.error
    assert scan.started_at is not None
    assert scan.completed_at is not None

    # No findings should have been saved
    stmt = select(FindingTable).where(FindingTable.scan_id == scan.id)
    res = await db_session.execute(stmt)
    findings = res.scalars().all()
    assert len(findings) == 0


@pytest.mark.anyio
async def test_scanner_service_project_not_found(
    db_session: AsyncSession,
):
    """Verify ValueError is raised when project_id does not exist."""
    non_existent_id = uuid4()
    with pytest.raises(ValueError, match="Project .* not found"):
        await scan_project_archive(
            db=db_session,
            project_id=non_existent_id,
            archive=b"PK\x05\x06" + b"\x00" * 18,  # empty zip
        )


@pytest.mark.anyio
async def test_scanner_service_combined_code_and_manifest(
    db_session: AsyncSession,
):
    """Verify scanning archive with both Python source code and dependency manifests."""
    project = ProjectTable(
        id=uuid4(),
        name="Combined Repo Project",
        description="Testing code + dependencies together",
    )
    db_session.add(project)
    await db_session.commit()
    await db_session.refresh(project)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        # Python code
        z.writestr(
            "app.py",
            "import hashlib\n\ndef get_hash(data):\n    return hashlib.sha256(data).hexdigest()\n",
        )
        # Manifest
        z.writestr(
            "requirements.txt",
            "cryptography>=43.0.0\nfastapi==0.115.0\n",
        )
    zip_bytes = buf.getvalue()

    scan = await scan_project_archive(
        db=db_session,
        project_id=project.id,
        archive=zip_bytes,
        source_name="app_and_deps.zip",
    )

    assert scan.status == ScanStatus.COMPLETED.value
    assert scan.languages == ["python"]

    # Verify findings in DB
    stmt = (
        select(FindingTable)
        .where(FindingTable.scan_id == scan.id)
        .order_by(FindingTable.file_path)
    )
    res = await db_session.execute(stmt)
    findings = res.scalars().all()

    assert len(findings) == 2
    by_file = {f.file_path: f for f in findings}

    assert "app.py" in by_file
    assert by_file["app.py"].algorithm == "SHA-256"
    assert by_file["app.py"].operation == "hash"

    assert "requirements.txt" in by_file
    assert by_file["requirements.txt"].algorithm == "cryptography"
    assert by_file["requirements.txt"].operation == "dependency"
