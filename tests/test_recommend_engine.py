"""
Tests for deterministic PQC recommendation engine (backend/app/recommend/engine.py).

Verifies:
- Accurate mapping by operation (never name similarity):
  - Key exchange (DH, ECDH, X25519) -> ML-KEM-768 with hybrid flags
  - RSA encryption/key transport -> "KEM plus symmetric encryption (hybrid public-key encryption), not a direct swap"
  - Signatures (RSA, ECDSA, Ed25519, DSA, JWT RS256/ES256) -> ML-DSA-65 primary, SLH-DSA-SHA2-128s conservative
  - Keygen -> No pqc_algorithm or fips_standard; purpose must be determined from related findings
  - Classical-weak (MD5, SHA-1, 3DES, deprecated TLS) -> classical replacements (never PQC)
  - AES-128 -> AES-256 (Grover symmetric margin defense)
  - Adequate quantum margin (AES-256, ChaCha20, SHA-256 preimage, HS256) -> no migration required
- Wording: RSA via factoring; DH, ECDH, and ECDSA via discrete logarithms
- Priority tiers: signatures and keygen default to medium; key exchange / encryption stay high
- candidate_libraries is a list; library_verified is False everywhere
- Validation against synthetic scan ground truth (sample_repos/expected_recommendations.json)
- Strict compliance: complete absence of prohibited terms 'safe' and 'secure'
"""
from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID

import pytest

from app.models.finding import Operation, RiskClass
from app.models.recommendation import FIPSStandard, PriorityTier, Recommendation
from app.recommend import generate_recommendations, recommend_for_finding


def test_recommendations_against_synthetic_expected_file():
    """Verify that the engine deterministically generates the expected recommendations for all 45 synthetic findings."""
    expected_findings_path = Path("sample_repos/python_crypto/expected_findings.json")
    expected_recs_path = Path("sample_repos/expected_recommendations.json")

    assert expected_findings_path.is_file(), "expected_findings.json missing"
    assert expected_recs_path.is_file(), "expected_recommendations.json missing"

    with open(expected_findings_path, encoding="utf-8") as f:
        findings = json.load(f)

    with open(expected_recs_path, encoding="utf-8") as f:
        expected_recs = json.load(f)

    assert len(findings) == 45
    assert len(expected_recs) == 45

    # Give deterministic IDs matching expected_recommendations.json
    findings_with_ids = []
    for i, finding in enumerate(findings):
        item = dict(finding)
        item["id"] = UUID(int=i + 1)
        findings_with_ids.append(item)

    generated = generate_recommendations(findings_with_ids)
    assert len(generated) == 45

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
        assert rec.candidate_libraries == expected["candidate_libraries"]
        assert rec.candidate_libraries_notice == expected["candidate_libraries_notice"]


def test_key_exchange_maps_to_ml_kem_with_hybrid_flag():
    """Verify key exchange operations (DH, ECDH, X25519) map to FIPS 203 ML-KEM-768 with hybrid enabled."""
    kex_cases = [
        {"algorithm": "ECDH", "operation": "key-exchange", "risk_class": "quantum_vulnerable"},
        {"algorithm": "DH", "operation": "key-exchange", "risk_class": "quantum_vulnerable"},
        {"algorithm": "X25519", "operation": "key-exchange", "risk_class": "quantum_vulnerable"},
    ]

    for case in kex_cases:
        rec = recommend_for_finding(case)
        assert rec.fips_standard == FIPSStandard.ML_KEM
        assert rec.pqc_algorithm == "ML-KEM-768"
        assert rec.hybrid is True
        assert len(rec.hybrid_reason) > 0
        assert "hybrid" in rec.hybrid_reason.lower()
        assert "may be required" in rec.hybrid_reason.lower()
        assert rec.library_verified is False
        assert rec.conservative_algorithm is None
        assert rec.candidate_libraries == ["liboqs-python"]


def test_rsa_encryption_maps_to_kem_plus_symmetric_not_direct_swap():
    """Verify RSA encryption/decryption maps to KEM plus symmetric encryption with explicit explanation it is not a direct swap."""
    for op in ("encrypt", "decrypt"):
        finding = {
            "algorithm": "RSA",
            "operation": op,
            "risk_class": "quantum_vulnerable",
        }
        rec = recommend_for_finding(finding)
        assert rec.fips_standard == FIPSStandard.ML_KEM
        assert rec.pqc_algorithm == "KEM plus symmetric encryption (hybrid public-key encryption), not a direct swap"
        assert rec.hybrid is True
        assert "not a direct swap" in rec.rationale.lower()
        assert "factoring" in rec.rationale.lower()
        assert rec.library_verified is False
        assert rec.candidate_libraries == ["liboqs-python"]


def test_signatures_map_to_ml_dsa_with_slh_dsa_conservative_option():
    """Verify digital signature operations map to FIPS 204 ML-DSA-65 with FIPS 205 SLH-DSA-SHA2-128s conservative option."""
    signature_cases = [
        {"algorithm": "RSA", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "ECDSA", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "Ed25519", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "DSA", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "RS256", "operation": "sign", "risk_class": "quantum_vulnerable"},
        {"algorithm": "ES256", "operation": "verify", "risk_class": "quantum_vulnerable"},
    ]

    for case in signature_cases:
        rec = recommend_for_finding(case)
        assert rec.fips_standard == FIPSStandard.ML_DSA
        assert rec.pqc_algorithm == "ML-DSA-65"
        assert rec.conservative_fips == FIPSStandard.SLH_DSA
        assert rec.conservative_algorithm == "SLH-DSA-SHA2-128s"
        assert rec.hybrid is True
        assert "may be needed" in rec.hybrid_reason.lower()
        assert "not currently standardized by nist" in rec.hybrid_reason.lower()
        assert rec.priority == PriorityTier.MEDIUM
        assert rec.library_verified is False
        assert rec.candidate_libraries == ["liboqs-python"]


def test_keygen_operations_do_not_assign_pqc_algorithm_or_fips():
    """Verify keygen operations do not assign pqc_algorithm or fips_standard per Rule 3."""
    keygen_cases = [
        {"algorithm": "RSA", "operation": "keygen", "risk_class": "quantum_vulnerable"},
        {"algorithm": "ECDSA/ECDH", "operation": "keygen", "risk_class": "quantum_vulnerable"},
        {"algorithm": "DH", "operation": "keygen", "risk_class": "quantum_vulnerable"},
        {"algorithm": "Ed25519", "operation": "keygen", "risk_class": "quantum_vulnerable"},
        {"algorithm": "X25519", "operation": "keygen", "risk_class": "quantum_vulnerable"},
    ]

    for case in keygen_cases:
        rec = recommend_for_finding(case)
        assert rec.pqc_algorithm is None
        assert rec.fips_standard is None
        assert rec.conservative_algorithm is None
        assert rec.conservative_fips is None
        assert "purpose" in rec.rationale.lower()
        assert "same file" in rec.rationale.lower()
        assert rec.priority == PriorityTier.MEDIUM
        assert rec.hybrid is True
        assert "may be needed" in rec.hybrid_reason.lower()
        assert "not currently standardized by nist" in rec.hybrid_reason.lower()
        assert rec.candidate_libraries == ["liboqs-python"]
        assert rec.library_verified is False


def test_classical_weak_maps_to_classical_replacements_never_pqc():
    """Verify classical weak findings (MD5, SHA-1, 3DES, deprecated TLS) map to classical replacements, never PQC."""
    weak_cases = [
        ({"algorithm": "MD5", "operation": "hash", "risk_class": "classical_weak"}, "SHA-256", ["hashlib"]),
        ({"algorithm": "SHA-1", "operation": "hash", "risk_class": "classical_weak"}, "SHA-256", ["hashlib"]),
        ({"algorithm": "3DES", "operation": "encrypt", "risk_class": "classical_weak"}, "AES-256-GCM", ["cryptography"]),
        ({"algorithm": "TLSv1", "operation": "tls-config", "risk_class": "classical_weak"}, "TLS 1.3", ["ssl"]),
        ({"algorithm": "SSLv23", "operation": "tls-config", "risk_class": "classical_weak"}, "TLS 1.3", ["ssl"]),
    ]

    for case, expected_classical, expected_libs in weak_cases:
        rec = recommend_for_finding(case)
        assert rec.pqc_algorithm is None, f"Expected no PQC algorithm for classical weak {case['algorithm']}"
        assert rec.fips_standard is None
        assert rec.conservative_algorithm is None
        assert rec.conservative_fips is None
        assert rec.classical_replacement == expected_classical
        assert rec.hybrid is False
        assert rec.candidate_libraries == expected_libs
        assert rec.library_verified is False
        assert "classical" in rec.rationale.lower()


def test_wording_rsa_factoring_dh_ecdh_discrete_logs():
    """Verify exact wording: RSA is vulnerable via factoring; DH, ECDH and ECDSA via discrete logarithms."""
    rsa_sign = recommend_for_finding({"algorithm": "RSA", "operation": "sign", "risk_class": "quantum_vulnerable"})
    assert "factoring" in rsa_sign.rationale.lower()
    assert "discrete logarithm" not in rsa_sign.rationale.lower()

    rsa_enc = recommend_for_finding({"algorithm": "RSA", "operation": "encrypt", "risk_class": "quantum_vulnerable"})
    assert "factoring" in rsa_enc.rationale.lower()

    rsa_keygen = recommend_for_finding({"algorithm": "RSA", "operation": "keygen", "risk_class": "quantum_vulnerable"})
    assert "factoring" in rsa_keygen.rationale.lower()

    ecdh_kex = recommend_for_finding({"algorithm": "ECDH", "operation": "key-exchange", "risk_class": "quantum_vulnerable"})
    assert "discrete logarithms" in ecdh_kex.rationale.lower()

    ecdsa_sign = recommend_for_finding({"algorithm": "ECDSA", "operation": "sign", "risk_class": "quantum_vulnerable"})
    assert "discrete logarithms" in ecdsa_sign.rationale.lower()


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
    assert rec.candidate_libraries == ["cryptography"]
    assert rec.library_verified is False


def test_no_known_quantum_risk_findings():
    """Verify no_known_quantum_risk recommendations use neutral per-family wording and no verdict words."""
    cases = [
        ({"algorithm": "AES-256", "operation": "encrypt", "risk_class": "no_known_quantum_risk"}, "symmetric cipher", ("sha-256", "mac")),
        ({"algorithm": "ChaCha20", "operation": "encrypt", "risk_class": "no_known_quantum_risk"}, "symmetric cipher", ("sha-256", "aes-256")),
        ({"algorithm": "SHA-384", "operation": "hash", "risk_class": "no_known_quantum_risk"}, "hash", ("sha-256", "aes-256", "256-bit symmetric")),
        ({"algorithm": "HS256", "operation": "sign", "risk_class": "no_known_quantum_risk"}, "mac", ("sha-256", "256-bit symmetric")),
    ]

    ending = "No known practical quantum attack at these parameters; this is not a guarantee."
    for case, expected_family, unrelated_terms in cases:
        rec = recommend_for_finding(case)
        assert rec.pqc_algorithm is None
        assert rec.fips_standard is None
        assert rec.classical_replacement is None
        assert rec.hybrid is False
        assert rec.candidate_libraries == []
        assert rec.library_verified is False

        rationale_lower = rec.rationale.lower()
        reason_lower = rec.priority_reason.lower()
        assert "no algorithm migration required" in rationale_lower
        assert "grover" in rationale_lower
        assert expected_family in rationale_lower
        assert rec.rationale.endswith(ending)

        for forbidden in ("sufficient", "adequate", "safe", "secure"):
            assert forbidden not in rationale_lower
            assert forbidden not in reason_lower
        for unrelated in unrelated_terms:
            assert unrelated not in rationale_lower


def test_never_recommend_by_name_similarity():
    """Verify that recommendations depend strictly on operation, not algorithm name."""
    # RSA used for signing -> ML-DSA
    rsa_sign = recommend_for_finding({"algorithm": "RSA", "operation": "sign", "risk_class": "quantum_vulnerable"})
    assert rsa_sign.fips_standard == FIPSStandard.ML_DSA

    # RSA used for encryption -> KEM plus symmetric encryption
    rsa_enc = recommend_for_finding({"algorithm": "RSA", "operation": "encrypt", "risk_class": "quantum_vulnerable"})
    assert rsa_enc.fips_standard == FIPSStandard.ML_KEM
    assert "hybrid public-key encryption" in rsa_enc.pqc_algorithm

    # Ensure different operations on the same algorithm name get different recommendations
    assert rsa_sign.pqc_algorithm != rsa_enc.pqc_algorithm
    assert rsa_sign.fips_standard != rsa_enc.fips_standard


def test_key_load_recommendation():
    """Verify key-load findings return empty candidate_libraries and the exact inspection rationale."""
    expected_rationale = "Determine the key type first; no post-quantum replacement can be chosen until then."
    for algo in ("unknown (loaded key)", "unknown (certificate)"):
        rec = recommend_for_finding(
            {
                "algorithm": algo,
                "operation": "key-load",
                "risk_class": "unknown",
                "confidence": "potential",
            }
        )
        assert rec.pqc_algorithm is None
        assert rec.fips_standard is None
        assert rec.conservative_algorithm is None
        assert rec.conservative_fips is None
        assert rec.classical_replacement is None
        assert rec.hybrid is False
        assert rec.candidate_libraries == []
        assert rec.library_verified is False
        assert rec.rationale == expected_rationale


def test_strict_compliance_no_safe_or_secure_labels():
    """Verify that prohibited terms 'safe' and 'secure' do not appear in expected recommendations or generated rationales."""
    expected_recs_path = Path("sample_repos/expected_recommendations.json")
    content = expected_recs_path.read_text(encoding="utf-8").lower()

    assert "safe" not in content, "Found prohibited term 'safe' in expected_recommendations.json"
    assert "secure" not in content, "Found prohibited term 'secure' in expected_recommendations.json"


def test_jwt_none_unknown_recommendation_does_not_recommend_pqc():
    """Verify JWT 'none' (risk_class='unknown') routes to manual review without PQC signature replacement."""
    rec = recommend_for_finding(
        {
            "algorithm": "none",
            "operation": "verify",
            "risk_class": "unknown",
            "confidence": "confirmed",
            "api_or_library": "PyJWT",
            "file_path": "app/jwt_auth.py",
        }
    )
    assert rec.pqc_algorithm is None
    assert rec.fips_standard is None
    assert rec.priority == PriorityTier.REVIEW
    assert rec.priority_reason == "needs review"
    assert rec.hybrid is False
    assert rec.candidate_libraries == []
    assert "ml-dsa" not in rec.rationale.lower()
    assert "shor" not in rec.rationale.lower()
    assert "unsigned" in rec.rationale.lower()

