"""
Tests for deterministic priority scoring engine and REST API endpoints:
- calculate_priority unit tests across operation, risk_class, confidence, and path_kind
- GET /api/v1/scans/{scan_id}/recommendations (404, empty, populated)
- GET /api/v1/scans/{scan_id}/risk-summary (404, empty, aggregated metrics)
"""
from __future__ import annotations

import io
from uuid import uuid4
import zipfile

import pytest
from starlette.testclient import TestClient

from app.models.recommendation import FIPSStandard, PriorityTier
from app.recommend.priority import calculate_priority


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


# -----------------------------------------------------------------------------
# 1. Deterministic Priority Matrix Unit Tests
# -----------------------------------------------------------------------------
def test_priority_matrix_high_tier():
    """Verify high priority conditions: confirmed quantum-vulnerable in production and critical classical ciphers."""
    # H1: Confirmed key-exchange / encryption in production
    h1 = calculate_priority(
        operation="key-exchange",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="src/gateway/auth.py",
        algorithm="ECDH",
    )
    assert h1.tier == PriorityTier.HIGH
    assert h1.path_kind == "production"
    assert "harvest now, decrypt later" in h1.reason.lower() or "retrospective decryption" in h1.reason.lower()

    # H2: Confirmed signature in production
    h2 = calculate_priority(
        operation="sign",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="app/tokens.py",
        algorithm="RSA",
    )
    assert h2.tier == PriorityTier.HIGH
    assert h2.path_kind == "production"
    assert "authenticity" in h2.reason.lower() or "signature" in h2.reason.lower()

    # H3: Confirmed broken cipher in production (3DES)
    h3_3des = calculate_priority(
        operation="encrypt",
        risk_class="classical_weak",
        confidence="confirmed",
        file_path="src/legacy.py",
        algorithm="3DES",
    )
    assert h3_3des.tier == PriorityTier.HIGH
    assert h3_3des.path_kind == "production"
    assert "immediate classical exploits" in h3_3des.reason.lower()

    # H3: Confirmed deprecated TLS in production
    h3_tls = calculate_priority(
        operation="tls-config",
        risk_class="classical_weak",
        confidence="confirmed",
        file_path="src/server.py",
        algorithm="TLSv1",
    )
    assert h3_tls.tier == PriorityTier.HIGH
    assert h3_tls.path_kind == "production"


def test_priority_matrix_medium_tier():
    """Verify medium priority conditions: non-production quantum code, potential confidence, weak hashes, AES-128."""
    # M1: Quantum-vulnerable in test code
    m1 = calculate_priority(
        operation="key-exchange",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="tests/test_crypto.py",
        algorithm="ECDH",
    )
    assert m1.tier == PriorityTier.MEDIUM
    assert m1.path_kind == "test"
    assert "non-production code" in m1.reason.lower()

    # M2: Potential confidence in production
    m2 = calculate_priority(
        operation="sign",
        risk_class="quantum_vulnerable",
        confidence="potential",
        file_path="src/jwt_wrapper.py",
        algorithm="RS256",
    )
    assert m2.tier == PriorityTier.MEDIUM
    assert m2.path_kind == "production"
    assert "potential" in m2.reason.lower()

    # M3: Weak hash (MD5) in production
    m3 = calculate_priority(
        operation="hash",
        risk_class="classical_weak",
        confidence="confirmed",
        file_path="src/hasher.py",
        algorithm="MD5",
    )
    assert m3.tier == PriorityTier.MEDIUM
    assert m3.path_kind == "production"
    assert "conventionally weak" in m3.reason.lower()

    # M4: AES-128 in production
    m4 = calculate_priority(
        operation="encrypt",
        risk_class="quantum_reduced_margin",
        confidence="confirmed",
        file_path="src/cipher.py",
        algorithm="AES-128",
    )
    assert m4.tier == PriorityTier.MEDIUM
    assert m4.path_kind == "production"
    assert "grover" in m4.reason.lower()


def test_priority_matrix_low_tier():
    """Verify low priority conditions: adequate quantum margin, non-production classical weak, unknown."""
    # L1: No known quantum risk (AES-256)
    l1 = calculate_priority(
        operation="encrypt",
        risk_class="no_known_quantum_risk",
        confidence="confirmed",
        file_path="src/store.py",
        algorithm="AES-256",
    )
    assert l1.tier == PriorityTier.LOW
    assert "adequate quantum security margin" in l1.reason.lower()

    # L2: Classical weak in test code
    l2 = calculate_priority(
        operation="hash",
        risk_class="classical_weak",
        confidence="confirmed",
        file_path="tests/fixtures/test_hasher.py",
        algorithm="MD5",
    )
    assert l2.tier == PriorityTier.LOW
    assert l2.path_kind == "test"

    # L3: Quantum reduced margin in example code
    l3 = calculate_priority(
        operation="encrypt",
        risk_class="quantum_reduced_margin",
        confidence="confirmed",
        file_path="examples/demo_aes.py",
        algorithm="AES-128",
    )
    assert l3.tier == PriorityTier.LOW
    assert l3.path_kind == "example"

    # L4: Unknown risk class
    l4 = calculate_priority(
        operation="custom-op",
        risk_class="unknown",
        confidence="confirmed",
        file_path="src/custom.py",
        algorithm="CustomCipher",
    )
    assert l4.tier == PriorityTier.LOW


# -----------------------------------------------------------------------------
# 2. GET /api/v1/scans/{id}/recommendations Endpoint Tests
# -----------------------------------------------------------------------------
def test_get_scan_recommendations_404(client: TestClient):
    """GET /api/v1/scans/{id}/recommendations returns 404 on missing scan ID."""
    missing_id = uuid4()
    resp = client.get(f"/api/v1/scans/{missing_id}/recommendations")
    assert resp.status_code == 404
    assert f"Scan {missing_id} not found" in resp.json()["detail"]


def test_get_scan_recommendations_empty(client: TestClient):
    """GET /api/v1/scans/{id}/recommendations returns empty list for scan with 0 findings."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Clean Project"})
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({"main.py": "print('Clean code')\n"})
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("clean.zip", zip_bytes, "application/zip")},
    )
    scan_id = scan_resp.json()["id"]

    recs_resp = client.get(f"/api/v1/scans/{scan_id}/recommendations")
    assert recs_resp.status_code == 200
    assert recs_resp.json() == []


def test_get_scan_recommendations_with_findings(client: TestClient):
    """GET /api/v1/scans/{id}/recommendations returns recommendations with priority tiers."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Rec Service"})
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({
        "src/kex.py": (
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "priv = ec.generate_private_key(ec.SECP256R1())\n"
            "shared = priv.exchange(ec.ECDH(), peer_public_key)\n"
        ),
        "src/hasher.py": "import hashlib\ndef h(x): return hashlib.md5(x).hexdigest()\n",
    })
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("service.zip", zip_bytes, "application/zip")},
    )
    scan_id = scan_resp.json()["id"]

    recs_resp = client.get(f"/api/v1/scans/{scan_id}/recommendations")
    assert recs_resp.status_code == 200
    recs = recs_resp.json()
    assert len(recs) >= 2

    # Check ECDH recommendation
    ecdh_recs = [r for r in recs if r["pqc_algorithm"] == "ML-KEM-768"]
    assert len(ecdh_recs) >= 1
    ecdh_rec = ecdh_recs[0]
    assert ecdh_rec["fips_standard"] == "FIPS-203"
    assert ecdh_rec["priority"] == "high"
    assert ecdh_rec["path_kind"] == "production"
    assert ecdh_rec["hybrid"] is True
    assert ecdh_rec["library_verified"] is False

    # Check MD5 recommendation
    md5_recs = [r for r in recs if r["classical_replacement"] == "SHA-256"]
    assert len(md5_recs) >= 1
    md5_rec = md5_recs[0]
    assert md5_rec["pqc_algorithm"] is None
    assert md5_rec["fips_standard"] is None
    assert md5_rec["priority"] == "medium"
    assert md5_rec["path_kind"] == "production"
    assert md5_rec["library_verified"] is False


# -----------------------------------------------------------------------------
# 3. GET /api/v1/scans/{id}/risk-summary Endpoint Tests
# -----------------------------------------------------------------------------
def test_get_scan_risk_summary_404(client: TestClient):
    """GET /api/v1/scans/{id}/risk-summary returns 404 on missing scan ID."""
    missing_id = uuid4()
    resp = client.get(f"/api/v1/scans/{missing_id}/risk-summary")
    assert resp.status_code == 404
    assert f"Scan {missing_id} not found" in resp.json()["detail"]


def test_get_scan_risk_summary_empty(client: TestClient):
    """GET /api/v1/scans/{id}/risk-summary returns zero-count summary for scan with 0 findings."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Zero Findings Project"})
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({"main.py": "print('No crypto')\n"})
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("zero.zip", zip_bytes, "application/zip")},
    )
    scan_id = scan_resp.json()["id"]

    summary_resp = client.get(f"/api/v1/scans/{scan_id}/risk-summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()

    assert summary["scan_id"] == scan_id
    assert summary["project_id"] == project_id
    assert summary["total_findings"] == 0
    assert summary["hybrid_required"] == 0
    assert summary["by_priority"] == {"high": 0, "medium": 0, "low": 0}
    assert summary["by_risk_class"]["quantum_vulnerable"] == 0


def test_get_scan_risk_summary_with_findings(client: TestClient):
    """GET /api/v1/scans/{id}/risk-summary aggregates risk metrics and priority distributions."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Risk Summary Project"})
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({
        "src/app.py": (
            "import hashlib\n"
            "from cryptography.hazmat.primitives.asymmetric import ec, rsa\n"
            "def run():\n"
            "    k = rsa.generate_private_key(65537, 2048)\n"
            "    k2 = ec.generate_private_key(ec.SECP256R1())\n"
            "    md = hashlib.md5(b'pw').hexdigest()\n"
        ),
        "tests/test_app.py": (
            "import hashlib\n"
            "def test_hash():\n"
            "    assert hashlib.sha256(b'ok').hexdigest()\n"
        ),
    })
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("app.zip", zip_bytes, "application/zip")},
    )
    scan_id = scan_resp.json()["id"]

    summary_resp = client.get(f"/api/v1/scans/{scan_id}/risk-summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()

    assert summary["scan_id"] == scan_id
    assert summary["project_id"] == project_id
    assert summary["total_findings"] >= 3

    # Check risk class distribution
    assert summary["by_risk_class"]["quantum_vulnerable"] >= 2  # RSA keygen + RSA sign
    assert summary["by_risk_class"]["classical_weak"] >= 1       # MD5

    # Check priority distribution
    assert summary["by_priority"]["high"] >= 2    # Production RSA keygen and sign
    assert summary["by_priority"]["medium"] >= 1  # Production MD5

    # Check path_kind distribution
    assert summary["by_path_kind"]["production"] >= 3
    assert summary["by_path_kind"]["test"] >= 1

    # Check hybrid required
    assert summary["hybrid_required"] >= 2
