"""Unit tests for the deterministic cryptographic algorithm catalog."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.models.finding import Operation, RiskClass
from app.scanner.catalog import (
    ALGORITHM_CATALOG,
    CURVE_CATALOG,
    classify_algorithm,
    get_catalog_entry,
    get_supported_operations,
    normalize_algorithm_name,
)


def test_catalog_entries_exist_and_are_complete():
    """Verify that catalog has entries and every entry has valid attributes."""
    assert len(ALGORITHM_CATALOG) >= 30

    for name, entry in ALGORITHM_CATALOG.items():
        assert entry.canonical_name == name
        assert isinstance(entry.risk_class, RiskClass)
        assert len(entry.operations) >= 1
        for op in entry.operations:
            assert isinstance(op, Operation)
        assert entry.rationale.strip()
        # Single-line rationale rule
        assert "\n" not in entry.rationale


def test_rule_7_and_style_no_safe_or_secure_wording_in_catalog():
    """Verify that the forbidden words 'safe' and 'secure' never appear in catalog rationales or replacements."""
    forbidden = ["safe", "secure"]

    for name, entry in ALGORITHM_CATALOG.items():
        rationale_lower = entry.rationale.lower()
        replacement_lower = (entry.pqc_replacement or "").lower()

        for word in forbidden:
            assert word not in rationale_lower, f"Forbidden word '{word}' found in rationale for {name}: {entry.rationale}"
            assert word not in replacement_lower, f"Forbidden word '{word}' found in replacement for {name}: {entry.pqc_replacement}"


@pytest.mark.parametrize(
    "algorithm",
    [
        "RSA",
        "DH",
        "ECDH",
        "ECDSA",
        "ECC",
        "DSA",
        "Ed25519",
        "X25519",
        "Ed448",
        "X448",
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
    ],
)
def test_quantum_vulnerable_algorithms(algorithm: str):
    """Verify all Shor-vulnerable asymmetric algorithms map to QUANTUM_VULNERABLE."""
    entry = get_catalog_entry(algorithm)
    assert entry is not None, f"Missing catalog entry for {algorithm}"
    assert entry.risk_class == RiskClass.QUANTUM_VULNERABLE
    assert classify_algorithm(algorithm) == RiskClass.QUANTUM_VULNERABLE


@pytest.mark.parametrize(
    "algorithm",
    [
        "AES-256",
        "ChaCha20",
        "SHA-256",
        "SHA-384",
        "SHA-512",
        "SHA3-256",
        "SHA3-384",
        "SHA3-512",
        "SHAKE128",
        "SHAKE256",
        "HS256",
        "HS384",
        "HS512",
    ],
)
def test_no_known_quantum_risk_algorithms(algorithm: str):
    """Verify algorithms with no known polynomial quantum vulnerabilities map to NO_KNOWN_QUANTUM_RISK."""
    entry = get_catalog_entry(algorithm)
    assert entry is not None, f"Missing catalog entry for {algorithm}"
    assert entry.risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK
    assert classify_algorithm(algorithm) == RiskClass.NO_KNOWN_QUANTUM_RISK


@pytest.mark.parametrize(
    "algorithm",
    [
        "MD5",
        "SHA-1",
        "DES",
        "3DES",
        "RC4",
        "TLSv1",
        "TLSv1_1",
        "SSLv23",
    ],
)
def test_classical_weak_algorithms(algorithm: str):
    """Verify conventionally weak algorithms map to CLASSICAL_WEAK."""
    entry = get_catalog_entry(algorithm)
    assert entry is not None, f"Missing catalog entry for {algorithm}"
    assert entry.risk_class == RiskClass.CLASSICAL_WEAK
    assert classify_algorithm(algorithm) == RiskClass.CLASSICAL_WEAK


def test_quantum_reduced_margin_algorithms():
    """Verify AES-128 and SHA-256 in collision contexts map to QUANTUM_REDUCED_MARGIN."""
    aes128_entry = get_catalog_entry("AES-128")
    assert aes128_entry is not None
    assert aes128_entry.risk_class == RiskClass.QUANTUM_REDUCED_MARGIN
    assert classify_algorithm("AES-128") == RiskClass.QUANTUM_REDUCED_MARGIN
    assert classify_algorithm("AES", key_size_bits=128) == RiskClass.QUANTUM_REDUCED_MARGIN

    # SHA-256 in collision context
    sha256_collision = get_catalog_entry("SHA-256", is_collision_context=True)
    assert sha256_collision is not None
    assert sha256_collision.risk_class == RiskClass.QUANTUM_REDUCED_MARGIN
    assert classify_algorithm("SHA-256", is_collision_context=True) == RiskClass.QUANTUM_REDUCED_MARGIN

    # Normal SHA-256 remains NO_KNOWN_QUANTUM_RISK
    assert classify_algorithm("SHA-256", is_collision_context=False) == RiskClass.NO_KNOWN_QUANTUM_RISK


def test_aes_key_size_classification():
    """Verify AES key size resolution."""
    assert classify_algorithm("AES", key_size_bits=256) == RiskClass.NO_KNOWN_QUANTUM_RISK
    assert classify_algorithm("AES", key_size_bits=192) == RiskClass.QUANTUM_REDUCED_MARGIN
    assert classify_algorithm("AES", key_size_bits=128) == RiskClass.QUANTUM_REDUCED_MARGIN
    # Unspecified key size defaults conservatively to QUANTUM_REDUCED_MARGIN
    assert classify_algorithm("AES") == RiskClass.QUANTUM_REDUCED_MARGIN


@pytest.mark.parametrize(
    "curve_name",
    [
        "SECP256R1",
        "P-256",
        "PRIME256V1",
        "SECP384R1",
        "P-384",
        "SECP521R1",
        "P-521",
        "SECP256K1",
        "Ed25519",
        "X25519",
        "brainpoolP256r1",
    ],
)
def test_curve_catalog_quantum_vulnerable(curve_name: str):
    """Verify recognized elliptic curves map to QUANTUM_VULNERABLE."""
    assert classify_algorithm("ECC", curve=curve_name) == RiskClass.QUANTUM_VULNERABLE


def test_supported_operations():
    """Verify supported operation types for each algorithm category."""
    # Asymmetric signatures
    assert Operation.SIGN in get_supported_operations("RSA")
    assert Operation.VERIFY in get_supported_operations("ECDSA")
    assert Operation.SIGN in get_supported_operations("Ed25519")

    # Key exchanges
    assert Operation.KEY_EXCHANGE in get_supported_operations("DH")
    assert Operation.KEY_EXCHANGE in get_supported_operations("ECDH")
    assert Operation.KEY_EXCHANGE in get_supported_operations("X25519")

    # Symmetric encryption
    assert Operation.ENCRYPT in get_supported_operations("AES-256")
    assert Operation.DECRYPT in get_supported_operations("3DES")
    assert Operation.ENCRYPT in get_supported_operations("ChaCha20")

    # Hash functions
    assert get_supported_operations("MD5") == (Operation.HASH,)
    assert get_supported_operations("SHA-256") == (Operation.HASH,)

    # TLS protocols
    assert get_supported_operations("TLSv1") == (Operation.TLS_CONFIG,)

    # Unknown
    assert get_supported_operations("UNKNOWN_NONEXISTENT") == ()


def test_normalization_and_aliases():
    """Verify alias mapping and case insensitivity."""
    assert normalize_algorithm_name("rsa") == "RSA"
    assert normalize_algorithm_name("sha256") == "SHA-256"
    assert normalize_algorithm_name("sha1") == "SHA-1"
    assert normalize_algorithm_name("sha3_256") == "SHA3-256"
    assert normalize_algorithm_name("des3") == "3DES"
    assert normalize_algorithm_name("chacha") == "ChaCha20"
    assert normalize_algorithm_name("protocol_tlsv1") == "TLSv1"


def test_expected_findings_ground_truth_alignment():
    """Verify that catalog correctly classifies all 45 expected findings in sample_repos/python_crypto."""
    expected_file = Path("sample_repos/python_crypto/expected_findings.json")
    assert expected_file.exists(), "Ground truth file expected_findings.json not found"

    with open(expected_file, "r", encoding="utf-8") as f:
        findings = json.load(f)

    assert len(findings) == 45

    for item in findings:
        algo = item["algorithm"]
        expected_risk = RiskClass(item["risk_class"])
        expected_op = Operation(item["operation"])

        entry = get_catalog_entry(algo)
        assert entry is not None, f"Catalog missing entry for expected algorithm '{algo}'"
        assert entry.risk_class == expected_risk, f"Mismatch for '{algo}': got {entry.risk_class}, expected {expected_risk}"
        assert expected_op in entry.operations, f"Operation '{expected_op}' missing from {entry.canonical_name} operations: {entry.operations}"


def test_sha256_catalog_rationale_reflects_grover_preimage_margin():
    """SHA-256 catalog rationale must not claim 256-bit quantum preimage resistance."""
    entry = get_catalog_entry("SHA-256")
    assert entry is not None
    rationale_lower = entry.rationale.lower()
    assert "256-bit preimage" not in rationale_lower
    assert "128" in rationale_lower
    assert "grover" in rationale_lower


def test_sha3_sha384_sha512_and_shake256_catalog_rationales():
    """
    Verify property invariants on hash and symmetric catalog rationales:
    - No hash or symmetric entry claims a quantum collision bit number (except SHA-256-COLLISION BHT model).
    - All NO_KNOWN_QUANTUM_RISK / QUANTUM_REDUCED_MARGIN hash and symmetric entries mention Grover.
    - SHAKE128 and SHAKE256 contain no fixed bit number and depend on output length and capacity.
    - No rationale or replacement uses verdict words 'safe', 'secure', 'sufficient', 'adequate', or 'guarantee'.
    """
    symmetric_and_hash_names = [
        "AES-128",
        "AES-192",
        "AES",
        "AES-256",
        "ChaCha20",
        "SHA-256",
        "SHA-384",
        "SHA-512",
        "SHA3-256",
        "SHA3-384",
        "SHA3-512",
        "SHAKE128",
        "SHAKE256",
    ]
    forbidden_verdict_words = ("safe", "secure", "sufficient", "adequate", "guarantee")

    for algo in symmetric_and_hash_names:
        entry = get_catalog_entry(algo)
        assert entry is not None, f"Missing catalog entry for {algo}"
        rationale_lower = entry.rationale.lower()
        assert "grover" in rationale_lower, f"{algo} rationale must mention Grover: {entry.rationale}"
        assert "collision" not in rationale_lower, (
            f"{algo} rationale must not claim a collision number: {entry.rationale}"
        )
        for word in forbidden_verdict_words:
            assert word not in rationale_lower, f"Forbidden word '{word}' in {algo}: {entry.rationale}"

    for shake_name in ("SHAKE128", "SHAKE256"):
        entry = get_catalog_entry(shake_name)
        assert entry is not None
        rationale_lower = entry.rationale.lower()
        assert "output length" in rationale_lower, f"{shake_name} must mention output length"
        assert "capacity" in rationale_lower, f"{shake_name} must mention capacity"
        assert "grover" in rationale_lower, f"{shake_name} must mention Grover"
        assert not any(ch.isdigit() for ch in entry.rationale), (
            f"{shake_name} must not state a fixed bit number: {entry.rationale}"
        )
