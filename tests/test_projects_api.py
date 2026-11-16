from __future__ import annotations

from uuid import uuid4

import pytest
from starlette.testclient import TestClient

from app.db.tables import FindingTable, ProjectTable, ScanTable
from app.models.finding import Operation, RiskClass, SupportedLanguage


def test_list_projects_empty(client: TestClient):
    response = client.get("/api/v1/projects")
    assert response.status_code == 200
    assert response.json() == []


def test_create_project_happy_path(client: TestClient):
    payload = {
        "name": "Auth Gateway",
        "description": "OAuth and PKI authentication service",
    }
    response = client.post("/api/v1/projects", json=payload)
    assert response.status_code == 201

    data = response.json()
    assert data["name"] == "Auth Gateway"
    assert data["description"] == "OAuth and PKI authentication service"
    assert "id" in data
    assert "created_at" in data
    assert "updated_at" in data


def test_create_project_validation_error_422(client: TestClient):
    # Empty name violates min_length=1
    payload = {"name": "", "description": "Invalid empty name"}
    response = client.post("/api/v1/projects", json=payload)
    assert response.status_code == 422

    # Missing name field entirely
    response_missing = client.post("/api/v1/projects", json={})
    assert response_missing.status_code == 422


def test_get_project_happy_path(client: TestClient):
    create_resp = client.post("/api/v1/projects", json={"name": "Payment API"})
    project_id = create_resp.json()["id"]

    get_resp = client.get(f"/api/v1/projects/{project_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == project_id
    assert get_resp.json()["name"] == "Payment API"


def test_get_project_not_found_404(client: TestClient):
    random_id = str(uuid4())
    response = client.get(f"/api/v1/projects/{random_id}")
    assert response.status_code == 404
    assert f"Project {random_id} not found" in response.json()["detail"]


def test_delete_project_happy_path(client: TestClient):
    create_resp = client.post("/api/v1/projects", json={"name": "Temporary Repo"})
    project_id = create_resp.json()["id"]

    # Delete project
    del_resp = client.delete(f"/api/v1/projects/{project_id}")
    assert del_resp.status_code == 204

    # Subsequent GET returns 404
    get_resp = client.get(f"/api/v1/projects/{project_id}")
    assert get_resp.status_code == 404


def test_delete_project_not_found_404(client: TestClient):
    random_id = str(uuid4())
    response = client.delete(f"/api/v1/projects/{random_id}")
    assert response.status_code == 404


def test_stats_empty_database_returns_zeros(client: TestClient):
    """Real empty state: no mock numbers or fake stats."""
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
async def test_stats_with_data_counts(client: TestClient, db_session):
    """Stats endpoint reflects real counts after records are added."""
    async with db_session as session:
        # 1. Add 2 projects
        p1 = ProjectTable(name="Project Alpha", description="Alpha service")
        p2 = ProjectTable(name="Project Beta", description="Beta service")
        session.add_all([p1, p2])
        await session.commit()
        await session.refresh(p1)

        # 2. Add 1 scan under Project Alpha
        scan = ScanTable(
            project_id=p1.id,
            source_path="/sandbox/repo1",
            scanner_version="0.1.0",
            languages=["python"],
        )
        session.add(scan)
        await session.commit()
        await session.refresh(scan)

        # 3. Add 3 findings under the scan:
        #    - 2 quantum-vulnerable (RSA keygen, ECDH exchange)
        #    - 1 classical-weak (MD5 hash)
        f1 = FindingTable(
            scan_id=scan.id,
            file_path="src/rsa.py",
            line_number=10,
            language=SupportedLanguage.PYTHON.value,
            algorithm="RSA",
            api_or_library="hazmat",
            operation=Operation.KEYGEN.value,
            risk_class=RiskClass.QUANTUM_VULNERABLE.value,
            explanation="RSA key generation",
            evidence="rsa.generate_private_key()",
            remediation="Use ML-DSA or ML-KEM",
            confidence="confirmed",
        )
        f2 = FindingTable(
            scan_id=scan.id,
            file_path="src/ecdh.py",
            line_number=25,
            language=SupportedLanguage.PYTHON.value,
            algorithm="ECDH",
            api_or_library="hazmat",
            operation=Operation.KEY_EXCHANGE.value,
            risk_class=RiskClass.QUANTUM_VULNERABLE.value,
            explanation="ECDH key exchange",
            evidence="ec.generate_private_key()",
            remediation="Use ML-KEM-768",
            confidence="confirmed",
        )
        f3 = FindingTable(
            scan_id=scan.id,
            file_path="src/hash.py",
            line_number=4,
            language=SupportedLanguage.PYTHON.value,
            algorithm="MD5",
            api_or_library="hashlib",
            operation=Operation.HASH.value,
            risk_class=RiskClass.CLASSICAL_WEAK.value,
            explanation="MD5 conventional collision weakness",
            evidence="hashlib.md5()",
            remediation="Use SHA-256",
            confidence="confirmed",
        )
        session.add_all([f1, f2, f3])
        await session.commit()

    # Query stats API
    response = client.get("/api/v1/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["projects"] == 2
    assert data["scans"] == 1
    assert data["findings"] == 3
    assert data["quantum_vulnerable"] == 2
    assert data["findings_by_risk_class"] == [
        {"risk_class": "quantum_vulnerable", "count": 2},
        {"risk_class": "classical_weak", "count": 1},
    ]
    assert data["findings_by_language"] == [{"language": "python", "count": 3}]
    assert data["findings_by_algorithm"] == [
        {"algorithm": "ECDH", "count": 1},
        {"algorithm": "MD5", "count": 1},
        {"algorithm": "RSA", "count": 1},
    ]
    assert len(data["findings_per_scan"]) == 1
    assert data["findings_per_scan"][0]["count"] == 3
    assert data["findings_per_scan"][0]["project_name"] == "Project Alpha"
    assert len(data["findings_over_time"]) == 1
    assert data["findings_over_time"][0]["count"] == 3


@pytest.mark.asyncio
async def test_delete_project_cascade_deletes_scans_and_findings(client: TestClient, db_session):
    """Deleting a project must cascade and delete all associated scans and findings."""
    async with db_session as session:
        proj = ProjectTable(name="Project with Scan", description="Cascade test")
        session.add(proj)
        await session.commit()
        await session.refresh(proj)
        proj_id = proj.id

        scan = ScanTable(
            project_id=proj_id,
            source_path="/sandbox/repo",
            scanner_version="0.1.0",
            languages=["python"],
        )
        session.add(scan)
        await session.commit()
        await session.refresh(scan)
        scan_id = scan.id

        finding = FindingTable(
            scan_id=scan_id,
            file_path="crypto.py",
            line_number=1,
            language=SupportedLanguage.PYTHON.value,
            algorithm="RSA",
            api_or_library="hazmat",
            operation=Operation.KEYGEN.value,
            risk_class=RiskClass.QUANTUM_VULNERABLE.value,
            explanation="Quantum vulnerable",
            evidence="generate()",
            remediation="ML-DSA",
            confidence="confirmed",
        )
        session.add(finding)
        await session.commit()
        await session.refresh(finding)
        finding_id = finding.id

    # Delete project via API
    response = client.delete(f"/api/v1/projects/{proj_id}")
    assert response.status_code == 204

    # Confirm project, scan, and finding are all gone from the database
    async with db_session as session:
        assert (await session.get(ProjectTable, proj_id)) is None
        assert (await session.get(ScanTable, scan_id)) is None
        assert (await session.get(FindingTable, finding_id)) is None
