"""
Integration tests for Scans and Findings API endpoints:
- POST /api/v1/projects/{id}/scans (multipart upload validation & scan execution)
- GET  /api/v1/scans/{id}
- GET  /api/v1/projects/{id}/scans
- GET  /api/v1/findings (filtering & pagination)
"""
from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
import zipfile

import pytest
from starlette.testclient import TestClient

from app.models.finding import Confidence, Operation, RiskClass
from app.scanner.version import SCANNER_VERSION


def create_in_memory_zip(entries: dict[str, str | bytes]) -> bytes:
    """Helper to build an in-memory zip archive with text or byte contents."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for filename, content in entries.items():
            if isinstance(content, str):
                z.writestr(filename, content.encode("utf-8"))
            else:
                z.writestr(filename, content)
    return buf.getvalue()


def test_post_project_scans_happy_path(client: TestClient):
    """Verify happy path: upload valid zip to project, verify completed scan and findings."""
    # 1. Create project
    proj_resp = client.post("/api/v1/projects", json={"name": "Auth Service"})
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    # 2. Build zip with Python crypto code
    zip_bytes = create_in_memory_zip({
        "auth.py": "import hashlib\n\ndef hash_pw(pw):\n    return hashlib.sha256(pw).hexdigest()\n",
        "README.md": "# Auth Service\n",
    })

    # 3. Post multipart archive
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("repo.zip", zip_bytes, "application/zip")},
    )
    assert scan_resp.status_code == 201
    data = scan_resp.json()

    assert data["project_id"] == project_id
    assert data["status"] == "completed"
    assert SCANNER_VERSION == "0.3.0"
    assert data["scanner_version"] == SCANNER_VERSION
    assert data["languages"] == ["python"]
    assert data["error"] is None
    assert data["started_at"] is not None
    assert data["completed_at"] is not None

    # Verify findings returned inside scan
    assert len(data["findings"]) == 1
    finding = data["findings"][0]
    assert finding["file_path"] == "auth.py"
    assert finding["algorithm"] == "SHA-256"
    assert finding["operation"] == "hash"
    assert finding["risk_class"] == "no_known_quantum_risk"


def test_get_scan_by_id(client: TestClient):
    """Verify GET /api/v1/scans/{scan_id} returns scan details and findings."""
    # Create project and scan
    proj_resp = client.post("/api/v1/projects", json={"name": "API Gateway"})
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({
        "service.py": "import hashlib\ndef h(d): return hashlib.md5(d).hexdigest()\n",
    })
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("service.zip", zip_bytes, "application/zip")},
    )
    scan_id = scan_resp.json()["id"]

    # Fetch scan by ID
    get_resp = client.get(f"/api/v1/scans/{scan_id}")
    assert get_resp.status_code == 200
    data = get_resp.json()

    assert data["id"] == scan_id
    assert data["project_id"] == project_id
    assert data["status"] == "completed"
    assert len(data["findings"]) == 1
    assert data["findings"][0]["algorithm"] == "MD5"


def test_get_scan_not_found_404(client: TestClient):
    """Verify GET /api/v1/scans/{unknown_id} returns 404."""
    random_id = str(uuid4())
    resp = client.get(f"/api/v1/scans/{random_id}")
    assert resp.status_code == 404
    assert f"Scan {random_id} not found" in resp.json()["detail"]


def test_list_scans_for_project(client: TestClient):
    """Verify GET /api/v1/projects/{project_id}/scans lists all scans for a project."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Multi-Scan Project"})
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({
        "test.py": "import hashlib\ndef a(d): return hashlib.sha256(d).hexdigest()\n",
    })

    # Run two scans
    client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("scan1.zip", zip_bytes, "application/zip")},
    )
    client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("scan2.zip", zip_bytes, "application/zip")},
    )

    # List scans
    list_resp = client.get(f"/api/v1/projects/{project_id}/scans")
    assert list_resp.status_code == 200
    scans = list_resp.json()
    assert len(scans) == 2
    assert all(s["project_id"] == project_id for s in scans)


def test_list_scans_unknown_project_404(client: TestClient):
    """Verify GET /api/v1/projects/{unknown_id}/scans returns 404."""
    random_id = str(uuid4())
    resp = client.get(f"/api/v1/projects/{random_id}/scans")
    assert resp.status_code == 404


def test_post_project_scans_unknown_project_404(client: TestClient):
    """Verify POST /api/v1/projects/{unknown_id}/scans returns 404."""
    random_id = str(uuid4())
    zip_bytes = create_in_memory_zip({"test.py": "x = 1\n"})
    resp = client.post(
        f"/api/v1/projects/{random_id}/scans",
        files={"file": ("repo.zip", zip_bytes, "application/zip")},
    )
    assert resp.status_code == 404
    assert f"Project {random_id} not found" in resp.json()["detail"]


def test_post_project_scans_bad_file_extension(client: TestClient):
    """Verify uploading non-.zip file extension is rejected with 400."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Bad Ext Project"})
    project_id = proj_resp.json()["id"]

    resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("archive.tar.gz", b"fake tar content", "application/gzip")},
    )
    assert resp.status_code == 400
    assert "Only .zip archives are supported" in resp.json()["detail"]


def test_post_project_scans_bad_file_corrupted_content(client: TestClient):
    """Verify uploading a file named .zip with invalid content is rejected with 400."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Corrupted Zip Project"})
    project_id = proj_resp.json()["id"]

    resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("corrupted.zip", b"this is not a zip archive header", "application/zip")},
    )
    assert resp.status_code == 400
    assert "not a valid ZIP archive" in resp.json()["detail"]


def test_post_project_scans_empty_file(client: TestClient):
    """Verify uploading an empty 0-byte file is rejected with 400."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Empty File Project"})
    project_id = proj_resp.json()["id"]

    resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("empty.zip", b"", "application/zip")},
    )
    assert resp.status_code == 400
    assert "empty" in resp.json()["detail"].lower()


def test_post_project_scans_too_large(client: TestClient):
    """Verify uploading an archive that exceeds the size limit is rejected with 413."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Oversized Project"})
    project_id = proj_resp.json()["id"]

    # Lower MAX_UPLOAD_SIZE_BYTES to 100 bytes for test
    with patch("app.api.v1.scans.MAX_UPLOAD_SIZE_BYTES", 100):
        large_content = create_in_memory_zip({"big.txt": "A" * 500})
        resp = client.post(
            f"/api/v1/projects/{project_id}/scans",
            files={"file": ("large.zip", large_content, "application/zip")},
        )
        assert resp.status_code == 413
        assert "exceeds maximum allowed size" in resp.json()["detail"]


def test_post_project_scans_non_multipart_rejected(client: TestClient):
    """Verify requests with non-multipart Content-Type are rejected with 400."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Non-Multipart Project"})
    project_id = proj_resp.json()["id"]

    resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        data="raw string body",
        headers={"Content-Type": "text/plain"},
    )
    assert resp.status_code == 400
    assert "Content-Type must be multipart/form-data" in resp.json()["detail"]


def test_findings_filters_and_pagination(client: TestClient):
    """
    Verify GET /api/v1/findings filters:
    - project
    - scan
    - risk_class
    - confidence
    - algorithm
    - file
    - pagination (limit, offset)
    """
    # 1. Project A with multiple crypto algorithms
    proj_a_resp = client.post("/api/v1/projects", json={"name": "Project Alpha"})
    proj_a_id = proj_a_resp.json()["id"]

    zip_a = create_in_memory_zip({
        "crypto_rsa.py": (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        ),
        "crypto_hash.py": (
            "import hashlib\n"
            "def h1(d): return hashlib.sha256(d).hexdigest()\n"
            "def h2(d): return hashlib.md5(d).hexdigest()\n"
        ),
    })

    scan_a_resp = client.post(
        f"/api/v1/projects/{proj_a_id}/scans",
        files={"file": ("project_a.zip", zip_a, "application/zip")},
    )
    assert scan_a_resp.status_code == 201
    scan_a_id = scan_a_resp.json()["id"]

    # 2. Project B with AES cipher
    proj_b_resp = client.post("/api/v1/projects", json={"name": "Project Beta"})
    proj_b_id = proj_b_resp.json()["id"]

    zip_b = create_in_memory_zip({
        "cipher.py": (
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "c = Cipher(algorithms.AES(b'1234567890123456'), modes.ECB())\n"
        ),
    })
    scan_b_resp = client.post(
        f"/api/v1/projects/{proj_b_id}/scans",
        files={"file": ("project_b.zip", zip_b, "application/zip")},
    )
    assert scan_b_resp.status_code == 201
    scan_b_id = scan_b_resp.json()["id"]

    # --- FILTER BY PROJECT ---
    resp_proj_a = client.get(f"/api/v1/findings?project={proj_a_id}")
    assert resp_proj_a.status_code == 200
    findings_proj_a = resp_proj_a.json()
    assert len(findings_proj_a) == 3
    assert all(f["scan_id"] == scan_a_id for f in findings_proj_a)

    resp_proj_b = client.get(f"/api/v1/findings?project={proj_b_id}")
    assert resp_proj_b.status_code == 200
    findings_proj_b = resp_proj_b.json()
    assert len(findings_proj_b) == 1
    assert findings_proj_b[0]["algorithm"] == "AES"

    # --- FILTER BY SCAN ---
    resp_scan_a = client.get(f"/api/v1/findings?scan={scan_a_id}")
    assert resp_scan_a.status_code == 200
    assert len(resp_scan_a.json()) == 3

    # --- FILTER BY RISK CLASS ---
    resp_risk = client.get("/api/v1/findings?risk_class=quantum_vulnerable")
    assert resp_risk.status_code == 200
    qv_findings = resp_risk.json()
    assert len(qv_findings) >= 1
    assert all(f["risk_class"] == "quantum_vulnerable" for f in qv_findings)
    assert any(f["algorithm"] == "RSA" for f in qv_findings)

    resp_weak = client.get("/api/v1/findings?risk_class=classical_weak")
    assert resp_weak.status_code == 200
    weak_findings = resp_weak.json()
    assert all(f["risk_class"] == "classical_weak" for f in weak_findings)
    assert any(f["algorithm"] == "MD5" for f in weak_findings)

    # --- FILTER BY CONFIDENCE ---
    resp_conf = client.get("/api/v1/findings?confidence=confirmed")
    assert resp_conf.status_code == 200
    assert all(f["confidence"] == "confirmed" for f in resp_conf.json())

    # --- FILTER BY ALGORITHM (substring) ---
    resp_algo = client.get("/api/v1/findings?algorithm=sha")
    assert resp_algo.status_code == 200
    sha_findings = resp_algo.json()
    assert len(sha_findings) >= 1
    assert any("SHA" in f["algorithm"].upper() for f in sha_findings)

    # --- FILTER BY FILE PATH (substring) ---
    resp_file = client.get("/api/v1/findings?file=crypto_rsa")
    assert resp_file.status_code == 200
    rsa_file_findings = resp_file.json()
    assert len(rsa_file_findings) == 1
    assert rsa_file_findings[0]["file_path"] == "crypto_rsa.py"

    # --- PAGINATION (LIMIT & OFFSET) ---
    resp_all = client.get(f"/api/v1/findings?project={proj_a_id}")
    all_a = resp_all.json()
    assert len(all_a) == 3

    resp_page_1 = client.get(f"/api/v1/findings?project={proj_a_id}&limit=2&offset=0")
    assert resp_page_1.status_code == 200
    page_1 = resp_page_1.json()
    assert len(page_1) == 2

    resp_page_2 = client.get(f"/api/v1/findings?project={proj_a_id}&limit=2&offset=2")
    assert resp_page_2.status_code == 200
    page_2 = resp_page_2.json()
    assert len(page_2) == 1

    # Verify elements are disjoint
    page_1_ids = {f["id"] for f in page_1}
    page_2_ids = {f["id"] for f in page_2}
    assert page_1_ids.isdisjoint(page_2_ids)
    assert page_1_ids.union(page_2_ids) == {f["id"] for f in all_a}
