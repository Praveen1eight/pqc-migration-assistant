from __future__ import annotations

import io
import zipfile
from datetime import datetime, timezone

import pytest
from starlette.testclient import TestClient

from app.db.tables import FindingTable, ProjectTable, ScanTable
from app.models.finding import Confidence, Operation, RiskClass, SupportedLanguage


def _make_finding(
    scan_id,
    *,
    algorithm: str,
    language: str = SupportedLanguage.PYTHON.value,
    risk_class: str = RiskClass.QUANTUM_VULNERABLE.value,
    operation: str = Operation.KEYGEN.value,
    created_at: datetime | None = None,
    line_number: int = 1,
) -> FindingTable:
    kwargs: dict = {
        "scan_id": scan_id,
        "file_path": f"src/{algorithm.lower()}.{ 'py' if language == 'python' else 'txt' }",
        "line_number": line_number,
        "language": language,
        "algorithm": algorithm,
        "api_or_library": "synthetic_lib",
        "operation": operation,
        "risk_class": risk_class,
        "explanation": f"Synthetic finding for {algorithm}",
        "evidence": f"use_{algorithm}()",
        "remediation": "Migrate to NIST PQC standard where applicable",
        "confidence": Confidence.CONFIRMED.value,
    }
    if created_at is not None:
        kwargs["created_at"] = created_at
    return FindingTable(**kwargs)


def test_stats_empty_db_returns_zeros_and_empty_lists(client: TestClient):
    """When no records exist, all numeric totals are 0 and all aggregate lists are empty."""
    response = client.get("/api/v1/stats")
    assert response.status_code == 200
    assert response.json() == {
        "projects": 0,
        "scans": 0,
        "findings": 0,
        "quantum_vulnerable": 0,
        "findings_by_risk_class": [],
        "findings_by_language": [],
        "findings_by_algorithm": [],
        "findings_per_scan": [],
        "findings_over_time": [],
    }


@pytest.mark.asyncio
async def test_stats_scan_with_zero_findings(client: TestClient, db_session):
    """A scan with no findings appears in findings_per_scan with count 0; finding lists stay empty."""
    scan_time = datetime(2026, 11, 10, 12, 30, 0, tzinfo=timezone.utc)
    async with db_session as session:
        project = ProjectTable(name="Clean Repo", description="No findings")
        session.add(project)
        await session.flush()

        scan = ScanTable(
            project_id=project.id,
            status="completed",
            source_path="/sandbox/clean",
            scanner_version="0.1.0",
            languages=["python"],
            created_at=scan_time,
        )
        session.add(scan)
        await session.commit()
        project_id = str(project.id)
        scan_id = str(scan.id)

    response = client.get("/api/v1/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["projects"] == 1
    assert data["scans"] == 1
    assert data["findings"] == 0
    assert data["quantum_vulnerable"] == 0
    assert data["findings_by_risk_class"] == []
    assert data["findings_by_language"] == []
    assert data["findings_by_algorithm"] == []
    assert data["findings_over_time"] == []
    assert data["findings_per_scan"] == [
        {
            "scan_id": scan_id,
            "project_id": project_id,
            "project_name": "Clean Repo",
            "status": "completed",
            "created_at": "2026-11-10T12:30:00Z",
            "count": 0,
        }
    ]


@pytest.mark.asyncio
async def test_stats_aggregates_risk_class_language_per_scan_and_over_time(
    client: TestClient, db_session
):
    """All aggregates reflect real inserted findings across risk classes, languages, scans, and days."""
    day1 = datetime(2026, 11, 1, 9, 0, 0, tzinfo=timezone.utc)
    day2 = datetime(2026, 11, 2, 14, 15, 0, tzinfo=timezone.utc)
    day5 = datetime(2026, 11, 5, 18, 45, 0, tzinfo=timezone.utc)

    async with db_session as session:
        p1 = ProjectTable(name="Auth Service", description="Python + Java")
        p2 = ProjectTable(name="Web Gateway", description="JS + TS")
        session.add_all([p1, p2])
        await session.flush()

        scan1 = ScanTable(
            project_id=p1.id,
            status="completed",
            source_path="/sandbox/auth-1",
            scanner_version="0.1.0",
            languages=["python", "java"],
            created_at=day1,
        )
        scan2 = ScanTable(
            project_id=p1.id,
            status="completed",
            source_path="/sandbox/auth-2",
            scanner_version="0.1.0",
            languages=["python"],
            created_at=day2,
        )
        scan3 = ScanTable(
            project_id=p2.id,
            status="completed",
            source_path="/sandbox/web-1",
            scanner_version="0.1.0",
            languages=["javascript", "typescript"],
            created_at=day5,
        )
        session.add_all([scan1, scan2, scan3])
        await session.flush()

        # Scan 1 (day1): 4 findings (python x3, java x1)
        # Scan 2 (day2): 0 findings
        # Scan 3 (day5): 3 findings (javascript x2, typescript x1), plus 1 finding logged on day2
        findings = [
            _make_finding(
                scan1.id,
                algorithm="RSA",
                language=SupportedLanguage.PYTHON.value,
                risk_class=RiskClass.QUANTUM_VULNERABLE.value,
                created_at=day1,
            ),
            _make_finding(
                scan1.id,
                algorithm="ECDSA",
                language=SupportedLanguage.PYTHON.value,
                risk_class=RiskClass.QUANTUM_VULNERABLE.value,
                created_at=day1,
            ),
            _make_finding(
                scan1.id,
                algorithm="MD5",
                language=SupportedLanguage.PYTHON.value,
                risk_class=RiskClass.CLASSICAL_WEAK.value,
                operation=Operation.HASH.value,
                created_at=day1,
            ),
            _make_finding(
                scan1.id,
                algorithm="AES-128",
                language=SupportedLanguage.JAVA.value,
                risk_class=RiskClass.QUANTUM_REDUCED_MARGIN.value,
                operation=Operation.ENCRYPT.value,
                created_at=day1,
            ),
            _make_finding(
                scan3.id,
                algorithm="SHA-256",
                language=SupportedLanguage.JAVASCRIPT.value,
                risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK.value,
                operation=Operation.HASH.value,
                created_at=day2,
            ),
            _make_finding(
                scan3.id,
                algorithm="RSA",
                language=SupportedLanguage.JAVASCRIPT.value,
                risk_class=RiskClass.QUANTUM_VULNERABLE.value,
                created_at=day5,
            ),
            _make_finding(
                scan3.id,
                algorithm="pyjwt",
                language=SupportedLanguage.TYPESCRIPT.value,
                risk_class=RiskClass.UNKNOWN.value,
                operation=Operation.DEPENDENCY.value,
                created_at=day5,
            ),
        ]
        session.add_all(findings)
        await session.commit()

        s1_id, s2_id, s3_id = str(scan1.id), str(scan2.id), str(scan3.id)
        p1_id, p2_id = str(p1.id), str(p2.id)

    response = client.get("/api/v1/stats")
    assert response.status_code == 200
    data = response.json()

    assert data["projects"] == 2
    assert data["scans"] == 3
    # Dependency findings (scan3 pyjwt) must be excluded from stats/chart aggregates
    assert data["findings"] == 6
    assert data["quantum_vulnerable"] == 3

    assert data["findings_by_risk_class"] == [
        {"risk_class": "quantum_vulnerable", "count": 3},
        {"risk_class": "classical_weak", "count": 1},
        {"risk_class": "no_known_quantum_risk", "count": 1},
        {"risk_class": "quantum_reduced_margin", "count": 1},
    ]

    assert data["findings_by_language"] == [
        {"language": "python", "count": 3},
        {"language": "javascript", "count": 2},
        {"language": "java", "count": 1},
    ]

    assert data["findings_per_scan"] == [
        {
            "scan_id": s1_id,
            "project_id": p1_id,
            "project_name": "Auth Service",
            "status": "completed",
            "created_at": "2026-11-01T09:00:00Z",
            "count": 4,
        },
        {
            "scan_id": s2_id,
            "project_id": p1_id,
            "project_name": "Auth Service",
            "status": "completed",
            "created_at": "2026-11-02T14:15:00Z",
            "count": 0,
        },
        {
            "scan_id": s3_id,
            "project_id": p2_id,
            "project_name": "Web Gateway",
            "status": "completed",
            "created_at": "2026-11-05T18:45:00Z",
            "count": 2,
        },
    ]

    assert data["findings_over_time"] == [
        {"date": "2026-11-01", "count": 4},
        {"date": "2026-11-02", "count": 1},
        {"date": "2026-11-05", "count": 1},
    ]


@pytest.mark.asyncio
async def test_stats_excludes_dependency_only_scan_from_charts_but_keeps_zero_count(
    client: TestClient, db_session
):
    """Scans with only dependency findings appear in findings_per_scan with count 0 and empty chart series."""
    async with db_session as session:
        project = ProjectTable(name="DepsOnly", description="Dependency manifest scan")
        session.add(project)
        await session.flush()

        scan = ScanTable(
            project_id=project.id,
            status="completed",
            source_path="/sandbox/deps",
            scanner_version="0.3.0",
            languages=["python"],
        )
        session.add(scan)
        await session.flush()

        session.add(
            _make_finding(
                scan.id,
                algorithm="cryptography",
                language=SupportedLanguage.PYTHON.value,
                risk_class=RiskClass.UNKNOWN.value,
                operation=Operation.DEPENDENCY.value,
            )
        )
        await session.commit()
        scan_id = str(scan.id)

    resp = client.get("/api/v1/stats")
    assert resp.status_code == 200
    data = resp.json()

    assert data["projects"] == 1
    assert data["scans"] == 1
    assert data["findings"] == 0
    assert data["quantum_vulnerable"] == 0
    assert data["findings_by_risk_class"] == []
    assert data["findings_by_language"] == []
    assert data["findings_by_algorithm"] == []
    assert data["findings_over_time"] == []
    assert len(data["findings_per_scan"]) == 1
    assert data["findings_per_scan"][0]["scan_id"] == scan_id
    assert data["findings_per_scan"][0]["count"] == 0


@pytest.mark.asyncio
async def test_stats_top_10_algorithms_limit_and_ordering(client: TestClient, db_session):
    """findings_by_algorithm returns at most 10 algorithms ordered by count desc, then name asc."""
    async with db_session as session:
        project = ProjectTable(name="MultiAlgo", description="12 distinct algorithms")
        session.add(project)
        await session.flush()

        scan = ScanTable(
            project_id=project.id,
            status="completed",
            source_path="/sandbox/multi",
            scanner_version="0.1.0",
            languages=["python"],
        )
        session.add(scan)
        await session.flush()

        # 12 distinct algorithms; ALGO_A..ALGO_I have counts 12..4,
        # ALGO_J_TIE and ALGO_K_TIE tie at count 3 (alphabetical tiebreak picks ALGO_J_TIE for rank 10),
        # ALGO_Z_LOW has count 1.
        algo_counts = [
            ("ALGO_01", 12),
            ("ALGO_02", 11),
            ("ALGO_03", 10),
            ("ALGO_04", 9),
            ("ALGO_05", 8),
            ("ALGO_06", 7),
            ("ALGO_07", 6),
            ("ALGO_08", 5),
            ("ALGO_09", 4),
            ("ALGO_J_TIE", 3),
            ("ALGO_K_TIE", 3),
            ("ALGO_LOW", 1),
        ]
        findings: list[FindingTable] = []
        for algo_name, count in algo_counts:
            for idx in range(count):
                findings.append(
                    _make_finding(scan.id, algorithm=algo_name, line_number=idx + 1)
                )

        session.add_all(findings)
        await session.commit()

    response = client.get("/api/v1/stats")
    assert response.status_code == 200
    data = response.json()

    assert data["findings"] == sum(c for _, c in algo_counts)
    top_algos = data["findings_by_algorithm"]
    assert len(top_algos) == 10
    assert top_algos == [
        {"algorithm": "ALGO_01", "count": 12},
        {"algorithm": "ALGO_02", "count": 11},
        {"algorithm": "ALGO_03", "count": 10},
        {"algorithm": "ALGO_04", "count": 9},
        {"algorithm": "ALGO_05", "count": 8},
        {"algorithm": "ALGO_06", "count": 7},
        {"algorithm": "ALGO_07", "count": 6},
        {"algorithm": "ALGO_08", "count": 5},
        {"algorithm": "ALGO_09", "count": 4},
        {"algorithm": "ALGO_J_TIE", "count": 3},
    ]


@pytest.mark.asyncio
async def test_stats_reset_when_project_deleted(client: TestClient, db_session):
    """Deleting a project cascades and returns stats to zeros and empty lists."""
    async with db_session as session:
        project = ProjectTable(name="Ephemeral", description="Delete test")
        session.add(project)
        await session.flush()

        scan = ScanTable(
            project_id=project.id,
            status="completed",
            source_path="/sandbox/ephemeral",
            scanner_version="0.1.0",
            languages=["python"],
        )
        session.add(scan)
        await session.flush()

        session.add(_make_finding(scan.id, algorithm="RSA"))
        await session.commit()
        project_id = str(project.id)

    before = client.get("/api/v1/stats").json()
    assert before["findings"] == 1
    assert len(before["findings_per_scan"]) == 1

    del_resp = client.delete(f"/api/v1/projects/{project_id}")
    assert del_resp.status_code == 204

    after = client.get("/api/v1/stats").json()
    assert after == {
        "projects": 0,
        "scans": 0,
        "findings": 0,
        "quantum_vulnerable": 0,
        "findings_by_risk_class": [],
        "findings_by_language": [],
        "findings_by_algorithm": [],
        "findings_per_scan": [],
        "findings_over_time": [],
    }


def test_stats_after_real_zip_scan_upload(client: TestClient):
    """Uploading an archive via POST /projects/{id}/scans populates all stats aggregates."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Uploaded App"})
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "crypto_app.py",
            (
                "import hashlib\n"
                "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
                "private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                "digest = hashlib.md5(b'data').hexdigest()\n"
            ),
        )

    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("repo.zip", buf.getvalue(), "application/zip")},
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["id"]

    stats = client.get("/api/v1/stats").json()
    assert stats["projects"] == 1
    assert stats["scans"] == 1
    assert stats["findings"] == 2
    assert stats["quantum_vulnerable"] == 1
    assert stats["findings_by_risk_class"] == [
        {"risk_class": "classical_weak", "count": 1},
        {"risk_class": "quantum_vulnerable", "count": 1},
    ]
    assert stats["findings_by_language"] == [{"language": "python", "count": 2}]
    assert stats["findings_by_algorithm"] == [
        {"algorithm": "MD5", "count": 1},
        {"algorithm": "RSA", "count": 1},
    ]
    assert len(stats["findings_per_scan"]) == 1
    assert stats["findings_per_scan"][0]["scan_id"] == scan_id
    assert stats["findings_per_scan"][0]["count"] == 2
    assert len(stats["findings_over_time"]) == 1
    assert stats["findings_over_time"][0]["count"] == 2


def test_startup_creates_tables_for_empty_sqlite_file(tmp_path, monkeypatch):
    """
    Starting the FastAPI app against an empty temporary SQLite file must create tables
    at startup (dev convenience) so GET /api/v1/stats and GET /api/v1/projects succeed.
    """
    import asyncio
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
    from starlette.testclient import TestClient

    from app import config, database
    from app.main import create_app

    db_file = tmp_path / "fresh_empty.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    config.get_settings.cache_clear()

    temp_engine = database.get_engine(db_url)
    temp_session_factory = async_sessionmaker(
        bind=temp_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    monkeypatch.setattr(database, "engine", temp_engine)
    monkeypatch.setattr(database, "async_session_factory", temp_session_factory)

    try:
        fresh_app = create_app()
        with TestClient(fresh_app) as tc:
            stats_resp = tc.get("/api/v1/stats")
            assert stats_resp.status_code == 200
            assert stats_resp.json()["projects"] == 0

            projects_resp = tc.get("/api/v1/projects")
            assert projects_resp.status_code == 200
            assert projects_resp.json() == []
    finally:
        asyncio.run(temp_engine.dispose())
        config.get_settings.cache_clear()


def test_startup_skips_create_all_in_production_mode(monkeypatch):
    """Production mode (non-SQLite URL and debug=False) must not run Base.metadata.create_all."""
    from starlette.testclient import TestClient

    from app import config, database
    from app.main import create_app

    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://pqc:pqc@localhost:5432/pqcdb")
    monkeypatch.setenv("DEBUG", "false")
    config.get_settings.cache_clear()

    called = False

    def fail_if_called(*args, **kwargs):
        nonlocal called
        called = True

    monkeypatch.setattr(database.Base.metadata, "create_all", fail_if_called)

    try:
        prod_app = create_app()
        with TestClient(prod_app):
            pass
        assert called is False
    finally:
        config.get_settings.cache_clear()
