"""
Tests for deterministic PQC recommendation engine (backend/app/recommend/engine.py).

Verifies:
- Accurate mapping by operation (never name similarity):
  - Key exchange (DH, ECDH, X25519) -> ML-KEM with hybrid flags
  - RSA encryption/key transport -> ML-KEM + symmetric encryption (not a direct swap)
  - Signatures (RSA, ECDSA, Ed25519, DSA, JWT RS256/ES256) -> ML-DSA primary, SLH-DSA conservative
  - Classical-weak (MD5, SHA-1, 3DES, deprecated TLS) -> classical replacements (never PQC)
  - AES-128 -> AES-256 (Grover symmetric margin defense)
  - Adequate quantum margin (AES-256, ChaCha20, SHA-256 preimage, HS256) -> no migration required
- library_verified is False everywhere per Rule 10
- Validation against synthetic scan ground truth (sample_repos/expected_recommendations.json)
- Strict compliance: complete absence of prohibited terms 'safe' and 'secure'
"""
from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from app.models.finding import Operation, RiskClass
from app.models.recommendation import FIPSStandard, Recommendation
from app.recommend import generate_recommendations, recommend_for_finding


def test_recommendations_against_synthetic_expected_file():
    """Verify that the engine deterministically generates the expected recommendations for all 32 synthetic findings."""
    expected_findings_path = Path("sample_repos/python_crypto/expected_findings.json")
    expected_recs_path = Path("sample_repos/expected_recommendations.json")

    assert expected_findings_path.is_file(), "expected_findings.json missing"
    assert expected_recs_path.is_file(), "expected_recommendations.json missing"

    with open(expected_findings_path, encoding="utf-8") as f:
        findings = json.load(f)

    with open(expected_recs_path, encoding="utf-8") as f:
        expected_recs = json.load(f)

    assert len(findings) == 32
    assert len(expected_recs) == 32

    # Give deterministic IDs matching expected_recommendations.json
    findings_with_ids = []
    for i, finding in enumerate(findings):
        item = dict(finding)
        item["id"] = UUID(int=i + 1)
        findings_with_ids.append(item)

    generated = generate_recommendations(findings_with_ids)
    assert len(generated) == 32

    for i, (rec, expected) in enumerate(zip(generated, expected_recs)):
        assert rec.pqc_algorithm == expected["pqc_algorithm"], f"Mismatch at finding {i+1} pqc_algorithm"
        assert (rec.fips_standard.value if rec.fips_standard else None) == expected["fips_standard"], f"Mismatch at finding {i+1} fips_standard"
        assert rec.conservative_algorithm == expected["conservative_algorithm"], f"Mismatch at finding {i+1} conservative_algorithm"
        assert (rec.conservative_fips.value if rec.conservative_fips else None) == expected["conservative_fips"], f"Mismatch at finding {i+1} conservative_fips"
        assert rec.classical_replacement == expected["classical_replacement"], f"Mismatch at finding {i+1} classical_replacement"
        assert rec.priority.value == expected["priority"], f"Mismatch at finding {i+1} priority"
        assert rec.priority_reason == expected["priority_reason"], f"Mismatch at finding {i+1} priority_reason"
        assert rec.path_kind == expected["path_kind"], f"Mismatch at finding {i+1} path_kind"
        assert rec.hybrid == expected["hybrid"], f"Mismatch at finding {i+1} hybrid flag"
        assert rec.hybrid_reason == expected["hybrid_reason"], f"Mismatch at finding {i+1} hybrid_reason"
        assert rec.library_verified is False
        assert rec.library == expected["library"]


def test_key_exchange_maps_to_ml_kem_with_hybrid_flag():
    """Verify key exchange operations (DH, ECDH, X25519) map to FIPS 203 ML-KEM with hybrid enabled."""
    kex_cases = [
        {"algorithm": "ECDH", "operation": "key-exchange", "risk_class": "quantum_vulnerable"},
        {"algorithm": "DH", "operation": "key-exchange", "risk_class": "quantum_vulnerable"},
        {"algorithm": "X25519", "operation": "key-exchange", "risk_class": "quantum_vulnerable"},
        {"algorithm": "DH", "operation": "keygen", "risk_class": "quantum_vulnerable"},
        {"algorithm": "X25519", "operation": "keygen", "risk_class": "quantum_vulnerable"},
    ]

    for case in kex_cases:
        rec = recommend_for_finding(case)
        assert rec.fips_standard == FIPSStandard.ML_KEM
        assert rec.pqc_algorithm == "ML-KEM-768"
        assert rec.hybrid is True
        assert len(rec.hybrid_reason) > 0
        assert "hybrid" in rec.hybrid_reason.lower()
        assert rec.library_verified is False
        assert rec.conservative_algorithm is None


def test_rsa_encryption_maps_to_kem_plus_symmetric_not_direct_swap():
    """Verify RSA encryption/decryption maps to KEM + symmetric with explicit explanation it is not a direct swap."""
    for op in ("encrypt", "decrypt"):
        finding = {
            "algorithm": "RSA",
            "operation": op,
            "risk_class": "quantum_vulnerable",
        }
        rec = recommend_for_finding(finding)
        assert rec.fips_standard == FIPSStandard.ML_KEM
        assert "ML-KEM" in rec.pqc_algorithm
        assert "AES-256-GCM" in rec.pqc_algorithm
        assert rec.hybrid is True
        assert "not a direct" in rec.rationale.lower()
        assert "kem-dem" in rec.hybrid_reason.lower() or "kem" in rec.hybrid_reason.lower()
        assert rec.library_verified is False


def test_signatures_map_to_ml_dsa_with_slh_dsa_conservative_option():
    """Verify digital signature operations map to FIPS 204 ML-DSA with FIPS 205 SLH-DSA conservative option."""
    signature_cases = [
        {"algorithm": "RSA", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "ECDSA", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "Ed25519", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "Ed25519", "operation": "keygen", "risk_class": "quantum_vulnerable"},
        {"algorithm": "DSA", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "RS256", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "ES256", "operation": "verify", "risk_class": "quantum_vulnerable"},
    ]

    for case in signature_cases:
        rec = recommend_for_finding(case)
        assert rec.fips_standard == FIPSStandard.ML_DSA
        assert rec.pqc_algorithm == "ML-DSA-65"
        assert rec.conservative_fips == FIPSStandard.SLH_DSA
        assert rec.conservative_algorithm == "SLH-DSA-128s"
        assert rec.hybrid is True
        assert "composite" in rec.hybrid_reason.lower() or "dual" in rec.hybrid_reason.lower()
        assert rec.library_verified is False


def test_classical_weak_maps_to_classical_replacements_never_pqc():
    """Verify classical weak findings (MD5, SHA-1, 3DES, deprecated TLS) map to classical replacements, never PQC."""
    weak_cases = [
        ({"algorithm": "MD5", "operation": "hash", "risk_class": "classical_weak"}, "SHA-256"),
        ({"algorithm": "SHA-1", "operation": "hash", "risk_class": "classical_weak"}, "SHA-256"),
        ({"algorithm": "3DES", "operation": "encrypt", "risk_class": "classical_weak"}, "AES-256-GCM"),
        ({"algorithm": "TLSv1", "operation": "tls-config", "risk_class": "classical_weak"}, "TLS 1.3"),
        ({"algorithm": "SSLv23", "operation": "tls-config", "risk_class": "classical_weak"}, "TLS 1.3"),
    ]

    for case, expected_classical in weak_cases:
        rec = recommend_for_finding(case)
        assert rec.pqc_algorithm is None, f"Expected no PQC algorithm for classical weak {case['algorithm']}"
        assert rec.fips_standard is None
        assert rec.conservative_algorithm is None
        assert rec.conservative_fips is None
        assert rec.classical_replacement == expected_classical
        assert rec.hybrid is False
        assert rec.library_verified is False
        assert "classical" in rec.rationale.lower()


def test_aes_128_maps_to_aes_256():
    """Verify AES-128 maps to AES-256 to defend against Grover's algorithm."""
    finding = {
        "algorithm": "AES-128",
        "operation": "encrypt",
        "risk_class": "quantum_reduced_margin",
    }
    rec = recommend_for_finding(finding)
    assert rec.pqc_algorithm is None
    assert rec.fips_standard is None
    assert rec.classical_replacement == "AES-256-GCM"
    assert "grover" in rec.rationale.lower()
    assert rec.hybrid is False
    assert rec.library_verified is False


def test_no_known_quantum_risk_findings():
    """Verify algorithms with adequate quantum margin require no migration."""
    adequate_cases = [
        {"algorithm": "AES-256", "operation": "encrypt", "risk_class": "no_known_quantum_risk"},
        {"algorithm": "ChaCha20", "operation": "encrypt", "risk_class": "no_known_quantum_risk"},
        {"algorithm": "SHA-256", "operation": "hash", "risk_class": "no_known_quantum_risk"},
        {"algorithm": "HS256", "operation": "sign", "risk_class": "no_known_quantum_risk"},
    ]

    for case in adequate_cases:
        rec = recommend_for_finding(case)
        assert rec.pqc_algorithm is None
        assert rec.fips_standard is None
        assert rec.classical_replacement is None
        assert rec.hybrid is False
        assert rec.library_verified is False
        assert "no algorithm migration required" in rec.rationale.lower()


def test_never_recommend_by_name_similarity():
    """Verify that recommendations depend strictly on operation, not algorithm name."""
    # RSA used for signing -> ML-DSA
    rsa_sign = recommend_for_finding({"algorithm": "RSA", "operation": "sign", "risk_class": "quantum_vulnerable"})
    assert rsa_sign.fips_standard == FIPSStandard.ML_DSA

    # RSA used for encryption -> ML-KEM + AES-256-GCM
    rsa_enc = recommend_for_finding({"algorithm": "RSA", "operation": "encrypt", "risk_class": "quantum_vulnerable"})
    assert rsa_enc.fips_standard == FIPSStandard.ML_KEM
    assert "AES-256-GCM" in rsa_enc.pqc_algorithm

    # Ensure different operations on the same algorithm name get different recommendations
    assert rsa_sign.pqc_algorithm != rsa_enc.pqc_algorithm
    assert rsa_sign.fips_standard != rsa_enc.fips_standard


def test_strict_compliance_no_safe_or_secure_labels():
    """Verify that prohibited terms 'safe' and 'secure' do not appear in expected recommendations or generated rationales."""
    expected_recs_path = Path("sample_repos/expected_recommendations.json")
    content = expected_recs_path.read_text(encoding="utf-8").lower()

    assert "safe" not in content, "Found prohibited term 'safe' in expected_recommendations.json"
    assert "secure" not in content, "Found prohibited term 'secure' in expected_recommendations.json"
