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
    """Verify high priority conditions: confirmed quantum key-exchange / encryption in production and critical classical ciphers."""
    # H1: Confirmed key-exchange in production
    h1_kex = calculate_priority(
        operation="key-exchange",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="src/gateway/auth.py",
        algorithm="ECDH",
    )
    assert h1_kex.tier == PriorityTier.HIGH
    assert h1_kex.path_kind == "production"
    assert "harvest now, decrypt later" in h1_kex.reason.lower()
    assert "the scanner cannot know how long the data must stay confidential" in h1_kex.reason.lower()

    # H1: Confirmed encryption in production
    h1_enc = calculate_priority(
        operation="encrypt",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="src/gateway/envelope.py",
        algorithm="RSA",
    )
    assert h1_enc.tier == PriorityTier.HIGH
    assert h1_enc.path_kind == "production"

    # H2: Confirmed broken cipher in production (3DES)
    h2_3des = calculate_priority(
        operation="encrypt",
        risk_class="classical_weak",
        confidence="confirmed",
        file_path="src/legacy.py",
        algorithm="3DES",
    )
    assert h2_3des.tier == PriorityTier.HIGH
    assert h2_3des.path_kind == "production"
    assert "immediate classical exploits" in h2_3des.reason.lower()

    # H2: Confirmed deprecated TLS in production
    h2_tls = calculate_priority(
        operation="tls-config",
        risk_class="classical_weak",
        confidence="confirmed",
        file_path="src/server.py",
        algorithm="TLSv1",
    )
    assert h2_tls.tier == PriorityTier.HIGH
    assert h2_tls.path_kind == "production"


def test_priority_matrix_medium_tier():
    """Verify medium priority conditions: confirmed production signatures, keygen, non-production quantum code, potential confidence, weak hashes, AES-128."""
    # M1: Confirmed signature in production defaults to medium
    m_sig = calculate_priority(
        operation="sign",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="app/tokens.py",
        algorithm="RSA",
    )
    assert m_sig.tier == PriorityTier.MEDIUM
    assert m_sig.path_kind == "production"
    assert "defaults to medium priority" in m_sig.reason.lower()
    assert "certificates, code signing, or firmware" in m_sig.reason.lower()

    # M2: Confirmed keygen in production is never high
    m_keygen = calculate_priority(
        operation="keygen",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="app/keys.py",
        algorithm="RSA",
    )
    assert m_keygen.tier == PriorityTier.MEDIUM
    assert m_keygen.path_kind == "production"
    assert "defaults to medium priority" in m_keygen.reason.lower()

    # M3: Quantum-vulnerable in test code
    m3 = calculate_priority(
        operation="key-exchange",
        risk_class="quantum_vulnerable",
        confidence="confirmed",
        file_path="tests/test_crypto.py",
        algorithm="ECDH",
    )
    assert m3.tier == PriorityTier.MEDIUM
    assert m3.path_kind == "test"
    assert "non-production code" in m3.reason.lower()

    # M4: Potential confidence in production
    m4 = calculate_priority(
        operation="sign",
        risk_class="quantum_vulnerable",
        confidence="potential",
        file_path="src/jwt_wrapper.py",
        algorithm="RS256",
    )
    assert m4.tier == PriorityTier.MEDIUM
    assert m4.path_kind == "production"
    assert "potential" in m4.reason.lower()

    # M5: Weak hash (MD5) in production
    m5 = calculate_priority(
        operation="hash",
        risk_class="classical_weak",
        confidence="confirmed",
        file_path="src/hasher.py",
        algorithm="MD5",
    )
    assert m5.tier == PriorityTier.MEDIUM
    assert m5.path_kind == "production"
    assert "conventionally weak" in m5.reason.lower()

    # M6: AES-128 in production
    m6 = calculate_priority(
        operation="encrypt",
        risk_class="quantum_reduced_margin",
        confidence="confirmed",
        file_path="src/cipher.py",
        algorithm="AES-128",
    )
    assert m6.tier == PriorityTier.MEDIUM
    assert m6.path_kind == "production"
    assert "grover" in m6.reason.lower()


def test_priority_matrix_low_tier():
    """Verify low priority conditions: adequate quantum margin, non-production classical weak, reduced margin."""
    # L1: No known quantum risk (AES-256)
    l1 = calculate_priority(
        operation="encrypt",
        risk_class="no_known_quantum_risk",
        confidence="confirmed",
        file_path="src/store.py",
        algorithm="AES-256",
    )
    assert l1.tier == PriorityTier.LOW
    assert "no known quantum risk" in l1.reason.lower()
    assert "no migration action required" in l1.reason.lower()
    for bad in ("adequate", "sufficient", "safe", "secure"):
        assert bad not in l1.reason.lower()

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


def test_priority_matrix_review_tier():
    """Verify unknown or unclassified findings evaluate to review tier with reason 'needs review'."""
    # Unknown risk class
    r1 = calculate_priority(
        operation="custom-op",
        risk_class="unknown",
        confidence="confirmed",
        file_path="src/custom.py",
        algorithm="CustomCipher",
    )
    assert r1.tier == PriorityTier.REVIEW
    assert r1.reason == "needs review"

    # Unknown confidence
    r2 = calculate_priority(
        operation="encrypt",
        risk_class="quantum_vulnerable",
        confidence="unknown",
        file_path="src/custom.py",
        algorithm="RSA",
    )
    assert r2.tier == PriorityTier.REVIEW
    assert r2.reason == "needs review"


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
    """GET /api/v1/scans/{id}/recommendations returns recommendations with priority tiers and candidate libraries."""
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
    assert ecdh_rec["candidate_libraries"] == ["liboqs-python"]
    assert ecdh_rec["candidate_libraries_notice"] == "candidate, unverified; check maturity and licensing before use"
    assert ecdh_rec["library_verified"] is False

    # Check MD5 recommendation
    md5_recs = [r for r in recs if r["classical_replacement"] == "SHA-256"]
    assert len(md5_recs) >= 1
    md5_rec = md5_recs[0]
    assert md5_rec["pqc_algorithm"] is None
    assert md5_rec["fips_standard"] is None
    assert md5_rec["priority"] == "medium"
    assert md5_rec["path_kind"] == "production"
    assert md5_rec["candidate_libraries"] == ["hashlib"]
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
    assert summary["by_priority"] == {"high": 0, "medium": 0, "low": 0, "review": 0}
    assert summary["by_risk_class"]["quantum_vulnerable"] == 0


def test_get_scan_risk_summary_with_findings(client: TestClient):
    """GET /api/v1/scans/{id}/risk-summary aggregates risk metrics and priority distributions."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Risk Summary Project"})
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({
        "src/app.py": (
            "import hashlib\n"
            "from cryptography.hazmat.primitives.asymmetric import ec, rsa\n"
            "def run(peer_key):\n"
            "    k = rsa.generate_private_key(65537, 2048)\n"
            "    k2 = ec.generate_private_key(ec.SECP256R1())\n"
            "    shared = k2.exchange(ec.ECDH(), peer_key)\n"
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
    assert summary["total_findings"] >= 4

    # Check risk class distribution
    assert summary["by_risk_class"]["quantum_vulnerable"] >= 3  # RSA keygen + EC keygen + ECDH exchange
    assert summary["by_risk_class"]["classical_weak"] >= 1       # MD5

    # Check priority distribution
    assert summary["by_priority"]["high"] >= 1    # Production ECDH key exchange
    assert summary["by_priority"]["medium"] >= 3  # Production RSA keygen, EC keygen, MD5

    # Check path_kind distribution
    assert summary["by_path_kind"]["production"] >= 4
    assert summary["by_path_kind"]["test"] >= 1

    # Check hybrid required
    assert summary["hybrid_required"] >= 3


def test_key_and_cert_loading_end_to_end_api(client: TestClient):
    """
    Upload a zip with serialization.load_pem_private_key and x509.load_pem_x509_certificate.
    Verify GET findings, recommendations, risk-summary, and CBOM export.
    """
    proj_resp = client.post("/api/v1/projects", json={"name": "Loader Review Project"})
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    zip_bytes = create_in_memory_zip({
        "src/loader.py": (
            "from cryptography.hazmat.primitives import serialization\n"
            "from cryptography import x509\n"
            "\n"
            "def load_materials(key_pem: bytes, cert_pem: bytes):\n"
            "    priv = serialization.load_pem_private_key(key_pem, password=None)\n"
            "    cert = x509.load_pem_x509_certificate(cert_pem)\n"
            "    return priv, cert\n"
        ),
    })

    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("loader.zip", zip_bytes, "application/zip")},
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["id"]

    # 1. GET /api/v1/findings
    findings_resp = client.get(f"/api/v1/findings?scan_id={scan_id}")
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    assert len(findings) == 2

    algos = {f["algorithm"] for f in findings}
    assert algos == {"unknown (loaded key)", "unknown (certificate)"}
    for f in findings:
        assert f["operation"] == "key-load"
        assert f["risk_class"] == "unknown"
        assert f["confidence"] == "potential"

    # 2. GET /api/v1/scans/{id}/recommendations
    recs_resp = client.get(f"/api/v1/scans/{scan_id}/recommendations")
    assert recs_resp.status_code == 200
    recs = recs_resp.json()
    assert len(recs) == 2
    for rec in recs:
        assert rec["pqc_algorithm"] is None
        assert rec["fips_standard"] is None
        assert rec["priority"] == "review"
        assert rec["candidate_libraries"] == []
        assert rec["library_verified"] is False
        assert rec["rationale"] == "Determine the key type first; no post-quantum replacement can be chosen until then."

    # 3. GET /api/v1/scans/{id}/risk-summary
    summary_resp = client.get(f"/api/v1/scans/{scan_id}/risk-summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["total_findings"] == 2
    assert summary["by_risk_class"]["unknown"] == 2
    assert summary["by_priority"]["review"] == 2
    assert summary["by_operation"]["key-load"] == 2

    # 4. GET /api/v1/scans/{id}/cbom
    cbom_resp = client.get(f"/api/v1/scans/{scan_id}/cbom")
    assert cbom_resp.status_code == 200
    cbom = cbom_resp.json()
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    components = cbom["components"]
    assert len(components) == 2
    comp_names = {c["name"] for c in components}
    assert comp_names == {"unknown (loaded key)", "unknown (certificate)"}
    for comp in components:
        assert comp["type"] == "cryptographic-asset"
        algo_props = comp["cryptoProperties"]["algorithmProperties"]
        assert algo_props.get("primitive") == "unknown"
        assert "cryptoFunctions" not in algo_props
        assert "curve" not in algo_props
        assert "parameterSetIdentifier" not in algo_props


def test_risk_summary_excludes_dependency_findings(client: TestClient):
    """Verify GET /api/v1/scans/{id}/risk-summary never counts dependency findings."""
    proj_resp = client.post("/api/v1/projects", json={"name": "Risk Summary Dep Exclusion"})
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "app/auth.py",
            "import hashlib\nd = hashlib.md5(b'pw')\n",
        )
        zf.writestr("requirements.txt", "cryptography==42.0.0\npyjwt==2.8.0\n")

    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("repo.zip", buf.getvalue(), "application/zip")},
    )
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    scan_id = scan_data["id"]

    # Scan itself includes 1 code finding + 2 dependency findings
    assert any(f["operation"] == "dependency" for f in scan_data["findings"])

    summary_resp = client.get(f"/api/v1/scans/{scan_id}/risk-summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["total_findings"] == 1
    assert summary["by_risk_class"]["classical_weak"] == 1
    assert summary["by_risk_class"]["unknown"] == 0
    assert "dependency" not in summary["by_operation"]
