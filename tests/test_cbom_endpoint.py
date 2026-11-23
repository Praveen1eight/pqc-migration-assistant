"""
Tests for CycloneDX 1.6 Cryptography Bill of Materials (CBOM) generator and endpoint:
- Unit tests for generate_cbom with various cryptographic operations and primitives
- GET /api/v1/scans/{scan_id}/cbom (404 on missing scan)
- GET /api/v1/scans/{scan_id}/cbom (empty scan with 0 findings)
- GET /api/v1/scans/{scan_id}/cbom (scan with crypto findings matching CycloneDX 1.6 spec)
"""
from __future__ import annotations

import io
from uuid import uuid4
import zipfile

import pytest
from starlette.testclient import TestClient

from app.scanner.cbom import generate_cbom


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


def test_generate_cbom_unit_structure():
    """Verify that generate_cbom produces a strictly conformant CycloneDX 1.6 document."""
    scan_id = str(uuid4())
    project_id = str(uuid4())

    mock_findings = [
        {
            "id": uuid4(),
            "algorithm": "RSA",
            "operation": "keygen",
            "file_path": "crypto_ops.py",
            "line_number": 12,
            "api_or_library": "cryptography.hazmat.primitives.asymmetric.rsa",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "RSA keygen broken by Shor's algorithm.",
            "remediation": "Migrate to FIPS 203 ML-KEM or FIPS 204 ML-DSA.",
            "parameters": {"key_size_bits": 2048},
        },
        {
            "id": uuid4(),
            "algorithm": "ECDH",
            "operation": "key-exchange",
            "file_path": "kex.py",
            "line_number": 45,
            "api_or_library": "cryptography",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "ECDH is quantum-vulnerable.",
            "remediation": "Replace with FIPS 203 ML-KEM.",
            "parameters": {"curve": "secp256r1"},
        },
        {
            "id": uuid4(),
            "algorithm": "SHA-256",
            "operation": "hash",
            "file_path": "hasher.py",
            "line_number": 8,
            "api_or_library": "hashlib.sha256",
            "risk_class": "no_known_quantum_risk",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "Preimage resistance remains quantum resistant.",
            "remediation": "",
        },
        {
            "id": uuid4(),
            "algorithm": "PROTOCOL_TLSv1",
            "operation": "tls-config",
            "file_path": "server.py",
            "line_number": 20,
            "api_or_library": "ssl.PROTOCOL_TLSv1",
            "risk_class": "classical_weak",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "TLS 1.0 is deprecated and insecure.",
            "remediation": "Configure TLS 1.2 or TLS 1.3.",
        },
    ]

    cbom = generate_cbom(
        project_id=project_id,
        project_name="Payment Gateway",
        scan_id=scan_id,
        scanner_version="0.1.0",
        findings=mock_findings,
    )

    # 1. Root envelope validation per CycloneDX 1.6 specification
    assert cbom["$schema"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["version"] == 1
    assert cbom["serialNumber"].startswith("urn:uuid:")

    # 2. Metadata validation
    meta = cbom["metadata"]
    assert "timestamp" in meta
    assert meta["component"]["type"] == "application"
    assert meta["component"]["name"] == "Payment Gateway"
    assert meta["component"]["bom-ref"] == f"project-{project_id}"
    assert meta["tools"]["components"][0]["name"] == "pqc-migration-assistant"
    assert meta["tools"]["components"][0]["version"] == "0.1.0"

    # 3. Components validation
    components = cbom["components"]
    assert len(components) == 4

    # Finding 0: RSA keygen
    c0 = components[0]
    assert c0["type"] == "cryptographic-asset"
    assert c0["name"] == "RSA"
    assert c0["cryptoProperties"]["assetType"] == "algorithm"
    assert c0["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["keygen"]
    assert c0["cryptoProperties"]["algorithmProperties"]["primitive"] == "pke"
    assert c0["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "2048"
    assert len(c0["evidence"]["occurrences"]) == 1
    occ0 = c0["evidence"]["occurrences"][0]
    assert occ0["location"] == "crypto_ops.py"
    assert occ0["line"] == 12
    assert occ0["symbol"] == "cryptography.hazmat.primitives.asymmetric.rsa"

    # Finding 1: ECDH key-exchange
    c1 = components[1]
    assert c1["name"] == "ECDH"
    assert c1["cryptoProperties"]["assetType"] == "algorithm"
    assert c1["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["keyderive"]
    assert c1["cryptoProperties"]["algorithmProperties"]["primitive"] == "key-agree"
    assert c1["cryptoProperties"]["algorithmProperties"]["curve"] == "secp256r1"

    # Finding 2: SHA-256 hash
    c2 = components[2]
    assert c2["name"] == "SHA-256"
    assert c2["cryptoProperties"]["assetType"] == "algorithm"
    assert c2["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["digest"]
    assert c2["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"

    # Finding 3: PROTOCOL_TLSv1 tls-config
    c3 = components[3]
    assert c3["name"] == "PROTOCOL_TLSv1"
    assert c3["cryptoProperties"]["assetType"] == "protocol"
    assert c3["cryptoProperties"]["protocolProperties"]["type"] == "tls"
    assert c3["cryptoProperties"]["protocolProperties"]["version"] == "PROTOCOL_TLSv1"

    # 4. Dependencies validation
    deps = cbom["dependencies"]
    assert len(deps) == 1
    assert deps[0]["ref"] == f"project-{project_id}"
    assert len(deps[0]["dependsOn"]) == 4
    for comp in components:
        assert comp["bom-ref"] in deps[0]["dependsOn"]


def test_generate_cbom_primitives_and_modes():
    """Verify primitive classification and cipher modes for symmetric and signature algorithms."""
    findings = [
        {
            "id": uuid4(),
            "algorithm": "AES-256",
            "operation": "encrypt",
            "file_path": "enc.py",
            "line_number": 5,
            "api_or_library": "cryptography.ciphers",
            "risk_class": "no_known_quantum_risk",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "AES-256 provides sufficient quantum margin.",
            "remediation": "",
            "parameters": {"key_size": 256, "mode": "gcm"},
        },
        {
            "id": uuid4(),
            "algorithm": "ChaCha20",
            "operation": "decrypt",
            "file_path": "stream.py",
            "line_number": 19,
            "api_or_library": "cryptography.ciphers",
            "risk_class": "no_known_quantum_risk",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "ChaCha20 stream cipher.",
            "remediation": "",
        },
        {
            "id": uuid4(),
            "algorithm": "ECDSA",
            "operation": "sign",
            "file_path": "sign.py",
            "line_number": 33,
            "api_or_library": "cryptography.hazmat.primitives.asymmetric.ec",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "ECDSA signing is quantum-vulnerable.",
            "remediation": "Replace with FIPS 204 ML-DSA.",
        },
        {
            "id": uuid4(),
            "algorithm": "DSA",
            "operation": "verify",
            "file_path": "verify.py",
            "line_number": 50,
            "api_or_library": "cryptography.hazmat.primitives.asymmetric.dsa",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "language": "python",
            "explanation": "DSA verify is quantum-vulnerable.",
            "remediation": "Replace with FIPS 204 ML-DSA.",
        },
    ]

    cbom = generate_cbom(
        project_id=str(uuid4()),
        project_name="Cipher App",
        scan_id=str(uuid4()),
        scanner_version="0.1.0",
        findings=findings,
    )

    c_aes = cbom["components"][0]
    assert c_aes["cryptoProperties"]["algorithmProperties"]["primitive"] == "block-cipher"
    assert c_aes["cryptoProperties"]["algorithmProperties"]["mode"] == "gcm"
    assert c_aes["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "256"
    assert c_aes["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["encrypt"]

    c_chacha = cbom["components"][1]
    assert c_chacha["cryptoProperties"]["algorithmProperties"]["primitive"] == "stream-cipher"
    assert c_chacha["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["decrypt"]

    c_ecdsa = cbom["components"][2]
    assert c_ecdsa["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    assert c_ecdsa["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["sign"]

    c_dsa = cbom["components"][3]
    assert c_dsa["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    assert c_dsa["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["verify"]



def test_get_scan_cbom_404_when_scan_missing(client: TestClient):
    """GET /api/v1/scans/{id}/cbom returns 404 for non-existent scan ID."""
    missing_id = uuid4()
    resp = client.get(f"/api/v1/scans/{missing_id}/cbom")
    assert resp.status_code == 404
    assert f"Scan {missing_id} not found" in resp.json()["detail"]


def test_get_scan_cbom_empty_findings(client: TestClient):
    """GET /api/v1/scans/{id}/cbom returns valid CBOM with empty components when scan found 0 crypto."""
    # Create project
    proj_resp = client.post("/api/v1/projects", json={"name": "Empty Crypto Project"})
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    # Upload zip without any cryptography
    zip_bytes = create_in_memory_zip({
        "hello.py": "def main():\n    print('Hello World')\n",
    })
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("repo.zip", zip_bytes, "application/zip")},
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["id"]

    # Request CBOM
    cbom_resp = client.get(f"/api/v1/scans/{scan_id}/cbom")
    assert cbom_resp.status_code == 200
    cbom = cbom_resp.json()

    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["components"] == []
    assert len(cbom["dependencies"]) == 1
    assert cbom["dependencies"][0]["ref"] == f"project-{project_id}"
    assert cbom["dependencies"][0]["dependsOn"] == []
    assert cbom["metadata"]["component"]["name"] == "Empty Crypto Project"


def test_get_scan_cbom_with_findings_integration(client: TestClient):
    """Integration test verifying CBOM generated from a real scan with Python cryptography findings."""
    # 1. Create project
    proj_resp = client.post("/api/v1/projects", json={"name": "Security Vault"})
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    # 2. Upload zip with multiple crypto operations
    zip_bytes = create_in_memory_zip({
        "crypto_app.py": (
            "import hashlib\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "\n"
            "def do_crypto():\n"
            "    h = hashlib.sha256(b'test').hexdigest()\n"
            "    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "    c = Cipher(algorithms.AES(b'0'*32), modes.GCM(b'0'*12))\n"
            "    return h, k, c\n"
        ),
    })

    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("vault.zip", zip_bytes, "application/zip")},
    )
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    scan_id = scan_data["id"]
    findings_count = len(scan_data["findings"])
    assert findings_count >= 2

    # 3. Retrieve CBOM
    cbom_resp = client.get(f"/api/v1/scans/{scan_id}/cbom")
    assert cbom_resp.status_code == 200
    cbom = cbom_resp.json()

    # 4. Verify CycloneDX 1.6 specification compliance
    assert cbom["$schema"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["version"] == 1
    assert cbom["serialNumber"].startswith("urn:uuid:")

    # 5. Verify metadata
    assert cbom["metadata"]["component"]["name"] == "Security Vault"
    assert cbom["metadata"]["component"]["bom-ref"] == f"project-{project_id}"
    assert cbom["metadata"]["tools"]["components"][0]["name"] == "pqc-migration-assistant"

    # 6. Verify components match findings count and structure
    components = cbom["components"]
    assert len(components) == findings_count

    for comp in components:
        assert comp["type"] == "cryptographic-asset"
        assert comp["bom-ref"].startswith("crypto-asset-")
        assert len(comp["name"]) > 0

        # cryptoProperties check
        assert "cryptoProperties" in comp
        asset_type = comp["cryptoProperties"]["assetType"]
        assert asset_type in ("algorithm", "protocol")

        if asset_type == "algorithm":
            assert "algorithmProperties" in comp["cryptoProperties"]

        # evidence occurrences check
        assert "evidence" in comp
        occurrences = comp["evidence"]["occurrences"]
        assert len(occurrences) >= 1
        for occ in occurrences:
            assert occ["location"] == "crypto_app.py"
            assert occ["line"] > 0
            assert len(occ["symbol"]) > 0
            assert occ["bom-ref"].startswith("occurrence-")

        # properties check (risk_class, confidence, operation, language)
        prop_names = {p["name"] for p in comp["properties"]}
        assert "pqc:risk_class" in prop_names
        assert "pqc:confidence" in prop_names
        assert "pqc:operation" in prop_names
        assert "pqc:language" in prop_names

    # 7. Verify dependencies link
    deps = cbom["dependencies"]
    assert len(deps) == 1
    assert deps[0]["ref"] == f"project-{project_id}"
    assert len(deps[0]["dependsOn"]) == findings_count
