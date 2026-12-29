"""Unit tests for PythonLanguageAdapter (Part 1: AST, imports, aliases, hashlib)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.models.finding import Confidence, Operation, RiskClass, SupportedLanguage
from app.scanner.adapters.python_adapter import PythonLanguageAdapter, ScanWarning
from app.scanner.base import default_registry

SAMPLE_REPOS_DIR = Path("sample_repos/python_crypto")
EXPECTED_FINDINGS_FILE = SAMPLE_REPOS_DIR / "expected_findings.json"


def test_python_adapter_hashlib_usage_matches_expected_findings():
    """
    Test PythonLanguageAdapter against sample_repos/python_crypto/hashlib_usage.py.

    Compares extracted findings against expected_findings.json for hashlib rows only.
    Verifies: file, line, language, algorithm, api_or_library, operation, risk_class,
    confidence, evidence, explanation, and remediation.
    """
    assert EXPECTED_FINDINGS_FILE.exists(), f"Missing {EXPECTED_FINDINGS_FILE}"

    with open(EXPECTED_FINDINGS_FILE, encoding="utf-8") as f:
        all_expected = json.load(f)

    # Filter expected rows for hashlib_usage.py
    expected_rows = [row for row in all_expected if row.get("file") == "hashlib_usage.py"]
    assert len(expected_rows) == 6, f"Expected exactly 6 hashlib findings, found {len(expected_rows)}"

    target_file = SAMPLE_REPOS_DIR / "hashlib_usage.py"
    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(target_file)

    assert len(findings) == 6, f"Scanner found {len(findings)} findings, expected 6"
    assert len(adapter.warnings) == 0

    # Map findings by line number for 1:1 comparison
    findings_by_line = {f.line_number: f for f in findings}
    expected_by_line = {row["line"]: row for row in expected_rows}

    assert set(findings_by_line.keys()) == {8, 13, 18, 23, 28, 33}

    for line_no, expected in expected_by_line.items():
        finding = findings_by_line[line_no]

        # Core schema fields
        assert finding.file_path == expected["file"]
        assert finding.line_number == expected["line"]
        assert finding.language.value == expected["language"]
        assert finding.language == SupportedLanguage.PYTHON
        assert finding.algorithm == expected["algorithm"]
        assert finding.api_or_library == expected["api_or_library"]
        assert finding.api_or_library == "hashlib"
        assert finding.operation.value == expected["operation"]
        assert finding.operation == Operation.HASH
        assert finding.risk_class.value == expected["risk_class"]
        assert finding.confidence.value == expected["confidence"]
        assert finding.evidence == expected["evidence"]

        # Explanation and remediation must be non-empty strings
        assert isinstance(finding.explanation, str) and len(finding.explanation) > 0
        assert isinstance(finding.remediation, str) and len(finding.remediation) > 0

    # Verify line 33 is the usedforsecurity=False trap with POTENTIAL confidence
    trap_finding = findings_by_line[33]
    assert trap_finding.confidence == Confidence.POTENTIAL
    assert "usedforsecurity=False" in trap_finding.explanation
    assert trap_finding.risk_class == RiskClass.CLASSICAL_WEAK


def test_python_adapter_import_aliases_and_forms(tmp_path: Path):
    """Verify alias resolution: 'import x as y', 'from x import y as z', direct calls."""
    code = """
import hashlib as hl
from hashlib import md5 as custom_md5
from hashlib import sha256
from hashlib import new as hl_new

def test_calls(payload: bytes):
    a = hl.sha256(payload)
    b = custom_md5(payload)
    c = sha256(payload)
    d = hl_new("md5", payload)
    return a, b, c, d
"""
    test_file = tmp_path / "aliases.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 4
    by_line = {f.line_number: f for f in findings}

    # Line 8: hl.sha256
    assert by_line[8].algorithm == "SHA-256"
    assert by_line[8].risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK
    assert by_line[8].confidence == Confidence.CONFIRMED

    # Line 9: custom_md5 -> MD5
    assert by_line[9].algorithm == "MD5"
    assert by_line[9].risk_class == RiskClass.CLASSICAL_WEAK
    assert by_line[9].confidence == Confidence.CONFIRMED

    # Line 10: sha256
    assert by_line[10].algorithm == "SHA-256"
    assert by_line[10].risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK

    # Line 11: hl_new("md5") -> MD5
    assert by_line[11].algorithm == "MD5"
    assert by_line[11].risk_class == RiskClass.CLASSICAL_WEAK


def test_python_adapter_hashlib_new_variants(tmp_path: Path):
    """Verify hashlib.new with positional, keyword, and usedforsecurity arguments."""
    code = """
import hashlib

def hashing():
    h1 = hashlib.new("sha256")
    h2 = hashlib.new("sha3_512")
    h3 = hashlib.new(name="sha1")
    h4 = hashlib.new("md5", usedforsecurity=False)
    h5 = hashlib.new("shake_128")
    return h1, h2, h3, h4, h5
"""
    test_file = tmp_path / "new_variants.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 5
    by_line = {f.line_number: f for f in findings}

    # Line 5: sha256
    assert by_line[5].algorithm == "SHA-256"
    assert by_line[5].risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK
    assert by_line[5].confidence == Confidence.CONFIRMED

    # Line 6: sha3_512
    assert by_line[6].algorithm == "SHA3-512"
    assert by_line[6].risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK

    # Line 7: name="sha1"
    assert by_line[7].algorithm == "SHA-1"
    assert by_line[7].risk_class == RiskClass.CLASSICAL_WEAK

    # Line 8: usedforsecurity=False
    assert by_line[8].algorithm == "MD5"
    assert by_line[8].confidence == Confidence.POTENTIAL
    assert by_line[8].risk_class == RiskClass.CLASSICAL_WEAK

    # Line 9: shake_128
    assert by_line[9].algorithm == "SHAKE128"
    assert by_line[9].risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK


def test_python_adapter_wildcard_import(tmp_path: Path):
    """Verify 'from hashlib import *' resolution."""
    code = """
from hashlib import *

def run(data: bytes):
    return md5(data), sha256(data)
"""
    test_file = tmp_path / "wildcard.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 2
    algos = {f.algorithm for f in findings}
    assert algos == {"MD5", "SHA-256"}


def test_python_adapter_syntax_error_resilience(tmp_path: Path):
    """Verify syntax errors do not crash the scanner and are recorded as ScanWarning."""
    broken_code = """
def invalid_python_syntax(:
    print "missing parens and invalid token"
"""
    test_file = tmp_path / "broken_syntax.py"
    test_file.write_text(broken_code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    # Must return empty list, not crash
    assert findings == []
    # Must record warning
    assert len(adapter.warnings) == 1
    warning = adapter.warnings[0]
    assert isinstance(warning, ScanWarning)
    assert str(test_file) in warning.file_path
    assert warning.line_number == 2
    assert "Syntax error" in warning.message


def test_python_adapter_file_read_error(tmp_path: Path):
    """Verify missing file does not crash and records ScanWarning."""
    non_existent = tmp_path / "does_not_exist.py"
    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(non_existent)

    assert findings == []
    assert len(adapter.warnings) == 1
    assert "Failed to read file" in adapter.warnings[0].message


def test_python_adapter_traps_produce_zero_findings():
    """
    Verify NO-FINDING traps: comments, docstrings, variable names, and string literals
    must NOT produce any findings.
    """
    traps_file = SAMPLE_REPOS_DIR / "traps_no_findings.py"
    assert traps_file.exists(), f"Missing {traps_file}"

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(traps_file)

    assert findings == [], f"Expected 0 findings on traps file, but got {len(findings)}: {findings}"
    assert len(adapter.warnings) == 0


def test_python_adapter_dependency_analysis(tmp_path: Path):
    """Verify static analysis of requirements.txt and pyproject.toml."""
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        """
# Project requirements
fastapi==0.115.0
cryptography>=43.0.0
requests==2.31.0
pycryptodome~=3.20.0
""",
        encoding="utf-8",
    )

    pyproject_file = tmp_path / "pyproject.toml"
    pyproject_file.write_text(
        """
[project]
dependencies = [
    "pyjwt>=2.8.0",
    "pynacl>=1.5.0",
    "click>=8.0.0",
]
""",
        encoding="utf-8",
    )

    adapter = PythonLanguageAdapter()
    deps = adapter.analyze_dependencies(tmp_path)

    assert sorted([d.algorithm for d in deps]) == ["cryptography", "pycryptodome", "pyjwt", "pynacl"]
    for d in deps:
        assert d.operation == Operation.DEPENDENCY
        assert d.risk_class == RiskClass.UNKNOWN
        assert d.confidence == Confidence.POTENTIAL
        assert len(d.evidence) > 0
        assert "Declares " in d.explanation


def test_python_adapter_registry_integration():
    """Verify PythonLanguageAdapter is registered in default_registry."""
    adapter = default_registry.get(SupportedLanguage.PYTHON)
    assert isinstance(adapter, PythonLanguageAdapter)

    file_adapter = default_registry.get_for_file("my_module.py")
    assert isinstance(file_adapter, PythonLanguageAdapter)


def test_python_adapter_cryptography_asymmetric_matches_expected_findings():
    """
    Test PythonLanguageAdapter against sample_repos/python_crypto/cryptography_asymmetric.py.

    Compares all extracted findings against expected_findings.json for these 11 rows.
    Verifies: file, line, algorithm, operation, risk_class, confidence, evidence,
    explanation, remediation, and parameter extraction (key_size, curve).
    """
    with open(EXPECTED_FINDINGS_FILE, encoding="utf-8") as f:
        all_expected = json.load(f)

    expected_rows = [r for r in all_expected if r.get("file") == "cryptography_asymmetric.py"]
    assert len(expected_rows) == 11, f"Expected 11 asymmetric findings, found {len(expected_rows)}"

    target_file = SAMPLE_REPOS_DIR / "cryptography_asymmetric.py"
    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(target_file)

    assert len(findings) == 11, f"Scanner found {len(findings)} findings, expected 11"
    assert len(adapter.warnings) == 0

    findings_by_line = {f.line_number: f for f in findings}
    expected_by_line = {r["line"]: r for r in expected_rows}

    assert set(findings_by_line.keys()) == {15, 23, 35, 40, 45, 51, 56, 61, 63, 69, 71}

    for line_no, exp in expected_by_line.items():
        finding = findings_by_line[line_no]

        assert finding.file_path == exp["file"]
        assert finding.line_number == exp["line"]
        assert finding.language.value == exp["language"]
        assert finding.language == SupportedLanguage.PYTHON
        assert finding.algorithm == exp["algorithm"]
        assert finding.api_or_library == exp["api_or_library"]
        assert finding.api_or_library == "cryptography"
        assert finding.operation.value == exp["operation"]
        assert finding.risk_class.value == exp["risk_class"]
        assert finding.confidence.value == exp["confidence"]
        assert finding.confidence == Confidence.CONFIRMED
        assert finding.evidence == exp["evidence"]
        assert finding.explanation == exp["explanation"]
        assert finding.remediation == exp["remediation"]

    # Parameter extraction assertions
    assert findings_by_line[15].parameters == {"key_size": 2048}
    assert findings_by_line[35].parameters == {"curve": "SECP256R1"}
    assert findings_by_line[51].parameters == {"key_size": 2048}
    assert findings_by_line[61].parameters == {"curve": "Ed25519"}
    assert findings_by_line[63].parameters == {"curve": "Ed25519"}
    assert findings_by_line[69].parameters == {"curve": "X25519"}
    assert findings_by_line[71].parameters == {"curve": "X25519"}


def test_python_adapter_cryptography_symmetric_and_hashes_matches_expected_findings():
    """
    Test PythonLanguageAdapter against sample_repos/python_crypto/cryptography_symmetric_and_hashes.py.

    Compares all extracted findings against expected_findings.json for these 6 rows.
    Verifies: file, line, algorithm, operation, risk_class, confidence, evidence,
    explanation, remediation, and parameter extraction (key_size).
    """
    with open(EXPECTED_FINDINGS_FILE, encoding="utf-8") as f:
        all_expected = json.load(f)

    expected_rows = [r for r in all_expected if r.get("file") == "cryptography_symmetric_and_hashes.py"]
    assert len(expected_rows) == 6, f"Expected 6 symmetric findings, found {len(expected_rows)}"

    target_file = SAMPLE_REPOS_DIR / "cryptography_symmetric_and_hashes.py"
    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(target_file)

    assert len(findings) == 6, f"Scanner found {len(findings)} findings, expected 6"
    assert len(adapter.warnings) == 0

    findings_by_line = {f.line_number: f for f in findings}
    expected_by_line = {r["line"]: r for r in expected_rows}

    assert set(findings_by_line.keys()) == {9, 15, 21, 27, 34, 41}

    for line_no, exp in expected_by_line.items():
        finding = findings_by_line[line_no]

        assert finding.file_path == exp["file"]
        assert finding.line_number == exp["line"]
        assert finding.language.value == exp["language"]
        assert finding.language == SupportedLanguage.PYTHON
        assert finding.algorithm == exp["algorithm"]
        assert finding.api_or_library == exp["api_or_library"]
        assert finding.api_or_library == "cryptography"
        assert finding.operation.value == exp["operation"]
        assert finding.risk_class.value == exp["risk_class"]
        assert finding.confidence.value == exp["confidence"]
        assert finding.confidence == Confidence.CONFIRMED
        assert finding.evidence == exp["evidence"]
        assert finding.explanation == exp["explanation"]
        assert finding.remediation == exp["remediation"]

    # Parameter extraction assertions
    assert findings_by_line[9].parameters == {"key_size": 128}
    assert findings_by_line[15].parameters == {"key_size": 256}
    assert findings_by_line[21].parameters == {"key_size": 256}


def test_python_adapter_confidence_marking_when_unresolved_import(tmp_path: Path):
    """
    Verify: confidence is 'confirmed' only when the API call and its library import
    are both resolved; otherwise 'potential'.
    """
    unimported_code = """
def unimported_keygen():
    # Calling rsa.generate_private_key without importing from cryptography
    return rsa.generate_private_key(key_size=2048)

def unimported_ec():
    return ec.generate_private_key(curve=SECP256R1())
"""
    test_file = tmp_path / "unimported.py"
    test_file.write_text(unimported_code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 2
    by_algo = {f.algorithm: f for f in findings}

    # API call pattern recognized, but library import unresolved -> POTENTIAL
    assert by_algo["RSA"].confidence == Confidence.POTENTIAL
    assert by_algo["ECDSA/ECDH"].confidence == Confidence.POTENTIAL


def test_python_adapter_triple_des_cipher(tmp_path: Path):
    """Verify Cipher with TripleDES extraction and parameter mapping."""
    code = """
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers import algorithms as cipher_algos

def create_3des_cipher(key: bytes, iv: bytes):
    return Cipher(cipher_algos.TripleDES(key), modes.CBC(iv))
"""
    test_file = tmp_path / "triple_des.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 1
    f = findings[0]
    assert f.algorithm == "3DES"
    assert f.risk_class == RiskClass.CLASSICAL_WEAK
    assert f.operation == Operation.ENCRYPT
    assert f.confidence == Confidence.CONFIRMED
    assert f.parameters == {"key_size": 168}


def test_python_adapter_pycryptodome_matches_expected_findings():
    """
    Test PythonLanguageAdapter against sample_repos/python_crypto/pycryptodome_usage.py.

    Compares all extracted findings against expected_findings.json for these 4 rows.
    Verifies: file, line, algorithm, operation, risk_class, confidence, evidence,
    explanation, remediation, and parameter extraction (key_size).
    """
    with open(EXPECTED_FINDINGS_FILE, encoding="utf-8") as f:
        all_expected = json.load(f)

    expected_rows = [r for r in all_expected if r.get("file") == "pycryptodome_usage.py"]
    assert len(expected_rows) == 4, f"Expected 4 pycryptodome findings, found {len(expected_rows)}"

    target_file = SAMPLE_REPOS_DIR / "pycryptodome_usage.py"
    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(target_file)

    assert len(findings) == 4, f"Scanner found {len(findings)} findings, expected 4"
    assert len(adapter.warnings) == 0

    findings_by_line = {f.line_number: f for f in findings}
    expected_by_line = {r["line"]: r for r in expected_rows}

    assert set(findings_by_line.keys()) == {9, 14, 19, 24}

    for line_no, exp in expected_by_line.items():
        finding = findings_by_line[line_no]

        assert finding.file_path == exp["file"]
        assert finding.line_number == exp["line"]
        assert finding.language.value == exp["language"]
        assert finding.language == SupportedLanguage.PYTHON
        assert finding.algorithm == exp["algorithm"]
        assert finding.api_or_library == exp["api_or_library"]
        assert finding.api_or_library == "PyCryptodome"
        assert finding.operation.value == exp["operation"]
        assert finding.risk_class.value == exp["risk_class"]
        assert finding.confidence.value == exp["confidence"]
        assert finding.confidence == Confidence.CONFIRMED
        assert finding.evidence == exp["evidence"]
        assert finding.explanation == exp["explanation"]
        assert finding.remediation == exp["remediation"]

    # Parameter extraction assertions
    assert findings_by_line[9].parameters == {"key_size": 2048}
    assert findings_by_line[14].parameters == {"key_size": 3072}
    assert findings_by_line[24].parameters == {"key_size": 168}


def test_python_adapter_ssl_and_jwt_matches_expected_findings():
    """
    Test PythonLanguageAdapter against sample_repos/python_crypto/ssl_and_jwt.py.

    Compares all extracted findings against expected_findings.json for these 5 rows.
    Verifies: file, line, algorithm, operation, risk_class, confidence, evidence,
    explanation, and remediation.
    """
    with open(EXPECTED_FINDINGS_FILE, encoding="utf-8") as f:
        all_expected = json.load(f)

    expected_rows = [r for r in all_expected if r.get("file") == "ssl_and_jwt.py"]
    assert len(expected_rows) == 5, f"Expected 5 ssl/jwt findings, found {len(expected_rows)}"

    target_file = SAMPLE_REPOS_DIR / "ssl_and_jwt.py"
    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(target_file)

    assert len(findings) == 5, f"Scanner found {len(findings)} findings, expected 5"
    assert len(adapter.warnings) == 0

    findings_by_line = {f.line_number: f for f in findings}
    expected_by_line = {r["line"]: r for r in expected_rows}

    assert set(findings_by_line.keys()) == {8, 13, 18, 23, 28}

    for line_no, exp in expected_by_line.items():
        finding = findings_by_line[line_no]

        assert finding.file_path == exp["file"]
        assert finding.line_number == exp["line"]
        assert finding.language.value == exp["language"]
        assert finding.language == SupportedLanguage.PYTHON
        assert finding.algorithm == exp["algorithm"]
        assert finding.api_or_library == exp["api_or_library"]
        assert finding.operation.value == exp["operation"]
        assert finding.risk_class.value == exp["risk_class"]
        assert finding.confidence.value == exp["confidence"]
        assert finding.confidence == Confidence(exp["confidence"])
        assert finding.evidence == exp["evidence"]
        assert finding.explanation == exp["explanation"]
        assert finding.remediation == exp["remediation"]

    # Explicit check for ssl.PROTOCOL_SSLv23 lowered to potential confidence
    assert findings_by_line[13].confidence == Confidence.POTENTIAL
    assert (
        findings_by_line[13].explanation
        == "deprecated alias of PROTOCOL_TLS, negotiates the best available version"
    )


def test_python_adapter_all_synthetic_corpus_findings_match_golden_file():
    """
    End-to-end verification of all 45 golden expected findings across all files
    in sample_repos/python_crypto/.
    """
    with open(EXPECTED_FINDINGS_FILE, encoding="utf-8") as f:
        all_expected = json.load(f)

    assert len(all_expected) == 45

    adapter = PythonLanguageAdapter()
    all_extracted: list = []
    for file_path in sorted(SAMPLE_REPOS_DIR.glob("*.py")):
        findings = adapter.extract_crypto_operations(file_path)
        all_extracted.extend(findings)

    # Must find exactly 45 findings total (traps_no_findings.py produces 0)
    assert len(all_extracted) == 45

    # Map extracted findings by (file_name, line_number)
    extracted_map = {(f.file_path, f.line_number): f for f in all_extracted}
    assert len(extracted_map) == 45

    for exp in all_expected:
        key = (exp["file"], exp["line"])
        assert key in extracted_map, f"Missing finding for {key}"
        finding = extracted_map[key]

        assert finding.file_path == exp["file"]
        assert finding.line_number == exp["line"]
        assert finding.algorithm == exp["algorithm"]
        assert finding.api_or_library == exp["api_or_library"]
        assert finding.operation.value == exp["operation"]
        assert finding.risk_class.value == exp["risk_class"]
        assert finding.confidence.value == exp["confidence"]
        assert finding.evidence == exp["evidence"]
        assert finding.explanation == exp["explanation"]
        assert finding.remediation == exp["remediation"]


def test_python_adapter_ssl_extended_configs(tmp_path: Path):
    """Verify ssl minimum_version and verify_mode CERT_NONE detection."""
    code = """
import ssl

def setup_insecure_ssl():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
"""
    test_file = tmp_path / "ssl_cfg.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 2
    by_algo = {f.algorithm: f for f in findings}

    assert "TLSv1" in by_algo
    assert by_algo["TLSv1"].operation == Operation.TLS_CONFIG
    assert by_algo["TLSv1"].risk_class == RiskClass.CLASSICAL_WEAK
    assert by_algo["TLSv1"].confidence == Confidence.CONFIRMED

    assert "CERT_NONE" in by_algo
    assert by_algo["CERT_NONE"].operation == Operation.TLS_CONFIG
    assert by_algo["CERT_NONE"].risk_class == RiskClass.CLASSICAL_WEAK
    assert by_algo["CERT_NONE"].confidence == Confidence.CONFIRMED


def test_python_adapter_pyjwt_extended_algorithms(tmp_path: Path):
    """Verify PyJWT with PS256 and EdDSA algorithms."""
    code = """
import jwt

def token_ops(payload: dict, token: str, priv_key: str, pub_key: str):
    sig = jwt.encode(payload, priv_key, algorithm="PS256")
    claims = jwt.decode(token, pub_key, algorithms=["EdDSA"])
    return sig, claims
"""
    test_file = tmp_path / "jwt_extended.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 2
    by_algo = {f.algorithm: f for f in findings}

    assert "PS256" in by_algo
    assert by_algo["PS256"].operation == Operation.SIGN
    assert by_algo["PS256"].risk_class == RiskClass.QUANTUM_VULNERABLE
    assert by_algo["PS256"].confidence == Confidence.CONFIRMED

    assert "EdDSA" in by_algo
    assert by_algo["EdDSA"].operation == Operation.VERIFY
    assert by_algo["EdDSA"].risk_class == RiskClass.QUANTUM_VULNERABLE
    assert by_algo["EdDSA"].confidence == Confidence.CONFIRMED


def test_python_adapter_pycryptodome_ecc_dsa_and_hashes(tmp_path: Path):
    """Verify PyCryptodome ECC, DSA, and Hash modules."""
    code = """
from Crypto.PublicKey import ECC, DSA
from Crypto.Hash import MD5, SHA1

def gen_ecc():
    return ECC.generate(curve='P-256')

def gen_dsa():
    return DSA.generate(2048)

def hash_data(data: bytes):
    h1 = MD5.new(data)
    h2 = SHA1.new(data)
    return h1, h2
"""
    test_file = tmp_path / "pycryptodome_ext.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 4
    by_algo = {f.algorithm: f for f in findings}

    assert "ECC" in by_algo
    assert by_algo["ECC"].operation == Operation.KEYGEN
    assert by_algo["ECC"].risk_class == RiskClass.QUANTUM_VULNERABLE
    assert by_algo["ECC"].confidence == Confidence.CONFIRMED
    assert by_algo["ECC"].parameters == {"curve": "P-256"}

    assert "DSA" in by_algo
    assert by_algo["DSA"].operation == Operation.KEYGEN
    assert by_algo["DSA"].risk_class == RiskClass.QUANTUM_VULNERABLE
    assert by_algo["DSA"].confidence == Confidence.CONFIRMED

    assert "MD5" in by_algo
    assert by_algo["MD5"].operation == Operation.HASH
    assert by_algo["MD5"].risk_class == RiskClass.CLASSICAL_WEAK

    assert "SHA-1" in by_algo
    assert by_algo["SHA-1"].operation == Operation.HASH
    assert by_algo["SHA-1"].risk_class == RiskClass.CLASSICAL_WEAK


@pytest.mark.xfail(
    reason="Known false negative: key passed as a function parameter is not resolved without inter-procedural type tracing; produces 0 findings",
    strict=True,
)
def test_sign_with_key_parameter_known_false_negative(tmp_path: Path):
    """
    Test a function that receives a key as a parameter and calls key.sign(data, pad, hashes.SHA256()).

    Demonstrates known false negative: the adapter produces nothing because 'key' parameter type
    is not traced without inter-procedural dataflow analysis.
    """
    code = """
from cryptography.hazmat.primitives import hashes

def sign_data(key, data, pad):
    return key.sign(data, pad, hashes.SHA256())
"""
    test_file = tmp_path / "sign_param.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    # Currently reports nothing (0 findings). Test asserts expected detection and is marked xfail.
    assert len(findings) >= 1
    assert any(f.operation == Operation.SIGN for f in findings)


def test_sign_with_separate_padding_variable_and_local_key(tmp_path: Path):
    """
    Test RSA sign where key is created locally and padding is built in a separate variable.
    Must now be reported as RSA sign, confirmed (no longer a false negative).
    """
    code = """
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

def sign_payload(data):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pad = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    return key.sign(data, pad, hashes.SHA256())
"""
    test_file = tmp_path / "sign_pad_var.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    sign_findings = [f for f in findings if f.operation == Operation.SIGN]
    assert len(sign_findings) == 1
    sign_finding = sign_findings[0]
    assert sign_finding.algorithm == "RSA"
    assert sign_finding.api_or_library == "cryptography"
    assert sign_finding.confidence == Confidence.CONFIRMED
    assert sign_finding.risk_class == RiskClass.QUANTUM_VULNERABLE


def test_rsa_sign_ast_padding_traps(tmp_path: Path):
    """
    Trap tests for AST padding resolution:
    - Variable named 'padding_bytes' (not resolving to cryptography padding)
    - String 'PSS' in a literal
    - Docstring mentioning padding
    All must produce NO sign finding.
    """
    code = """
from cryptography.hazmat.primitives import hashes

def trap_func(key, data):
    '''This function uses padding.PSS with SHA256 in comments/docstring.'''
    padding_bytes = b"non_crypto_padding_material"
    msg = "PSS string literal"
    # Even if key.sign is called with padding_bytes or literal, no sign finding should occur
    return key.sign(data, padding_bytes)
"""
    test_file = tmp_path / "sign_traps.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    sign_findings = [f for f in findings if f.operation == Operation.SIGN]
    assert len(sign_findings) == 0


def test_key_and_certificate_loading(tmp_path: Path):
    """
    Verify detection of serialization key loaders and x509 certificate loaders:
    - serialization.load_pem_private_key
    - load_der_private_key
    - load_ssh_private_key
    - load_pem_public_key
    - load_der_public_key
    - x509.load_pem_x509_certificate
    - load_der_x509_certificate
    Including aliases and from-imports.
    Report each as one finding:
    algorithm "unknown (loaded key)" or "unknown (certificate)",
    operation key-load, risk_class unknown, confidence potential,
    explanation "The key type (RSA, EC, Ed25519...) depends on the key file; inspect it. The algorithm cannot be determined statically.",
    priority tier "review".
    """
    from app.recommend.priority import calculate_priority, PriorityTier

    code = """
import cryptography.hazmat.primitives.serialization as ser
from cryptography.hazmat.primitives.serialization import (
    load_der_private_key,
    load_ssh_private_key,
    load_pem_public_key as pem_pub_loader,
    load_der_public_key,
)
from cryptography import x509
from cryptography.x509 import load_der_x509_certificate as der_cert_loader

def load_keys_and_certs(pem_data, der_data, ssh_data, cert_pem, cert_der):
    k1 = ser.load_pem_private_key(pem_data, password=None)
    k2 = load_der_private_key(der_data, password=None)
    k3 = load_ssh_private_key(ssh_data, password=None)
    k4 = pem_pub_loader(pem_data)
    k5 = load_der_public_key(der_data)
    c1 = x509.load_pem_x509_certificate(cert_pem)
    c2 = der_cert_loader(cert_der)
    return k1, k2, k3, k4, k5, c1, c2
"""
    test_file = tmp_path / "load_keys.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 7

    golden_entries = [
        {"algorithm": "unknown (loaded key)", "evidence_contains": "ser.load_pem_private_key"},
        {"algorithm": "unknown (loaded key)", "evidence_contains": "load_der_private_key"},
        {"algorithm": "unknown (loaded key)", "evidence_contains": "load_ssh_private_key"},
        {"algorithm": "unknown (loaded key)", "evidence_contains": "pem_pub_loader"},
        {"algorithm": "unknown (loaded key)", "evidence_contains": "load_der_public_key"},
        {"algorithm": "unknown (certificate)", "evidence_contains": "x509.load_pem_x509_certificate"},
        {"algorithm": "unknown (certificate)", "evidence_contains": "der_cert_loader"},
    ]

    expected_explanation = (
        "The key type (RSA, EC, Ed25519...) depends on the key file; inspect it. "
        "The algorithm cannot be determined statically."
    )

    for finding, golden in zip(findings, golden_entries):
        assert finding.algorithm == golden["algorithm"]
        assert finding.operation == Operation.KEY_LOAD
        assert finding.risk_class == RiskClass.UNKNOWN
        assert finding.confidence == Confidence.POTENTIAL
        assert golden["evidence_contains"] in finding.evidence
        assert finding.explanation == expected_explanation

        # Priority tier must be "review"
        priority_res = calculate_priority(
            operation=finding.operation.value,
            risk_class=finding.risk_class.value,
            confidence=finding.confidence.value,
            file_path="src/loaders.py",
            algorithm=finding.algorithm,
        )
        assert priority_res.tier == PriorityTier.REVIEW
        assert priority_res.reason == "needs review"


def test_locally_defined_load_pem_private_key_trap(tmp_path: Path):
    """
    Trap test: A locally defined function named load_pem_private_key
    (without cryptography import) must NOT match.
    """
    code = """
def load_pem_private_key(file_path):
    # Locally defined helper function, does not use cryptography
    return file_path

def main():
    k = load_pem_private_key("my_key.pem")
    return k
"""
    test_file = tmp_path / "trap_local_loader.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 0


def test_rsa_verify_with_local_private_key_public_key(tmp_path: Path):
    """
    Verify RSA signature verification detection when public key is obtained from a locally
    created private key: private_key.public_key().verify(...).
    """
    code = """
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

def verify_payload(signature, data):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_key.public_key().verify(
        signature,
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
"""
    test_file = tmp_path / "rsa_verify.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    verify_findings = [f for f in findings if f.operation == Operation.VERIFY]
    assert len(verify_findings) == 1
    vf = verify_findings[0]
    assert vf.algorithm == "RSA"
    assert vf.api_or_library == "cryptography"
    assert vf.operation == Operation.VERIFY
    assert vf.risk_class == RiskClass.QUANTUM_VULNERABLE
    assert vf.confidence == Confidence.CONFIRMED


def test_hashlib_referenced_as_values_only_allowed_contexts(tmp_path: Path):
    """
    Verify hashlib algorithm references (hashlib.<algo> and imported names) are detected ONLY
    as a call argument, a default parameter value, RHS of an assignment, or a dict/list value.
    """
    code = """
import hashlib
import hashlib as hl
from hashlib import sha1, sha256 as h256

# 1. Right side of assignment (hashlib attr and from-import alias)
h_ref = hashlib.md5
h_from_ref = sha1

# 2. Dict values
METHODS = {"sha256": h256, "sha512": hl.sha512}

# 3. List values
ALGOS = [hashlib.sha384, sha1]

# 4. Default parameter value
def make_hasher(digest=hashlib.sha1, fallback=h256):
    # 5. Call argument
    return register_algo(digest_fn=hl.sha256, secondary=hashlib.md5)
"""
    test_file = tmp_path / "hash_refs.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    expected_expl = "algorithm referenced, not called; how it is used depends on the surrounding code"
    assert len(findings) == 10
    for f in findings:
        assert f.operation == Operation.HASH
        assert f.confidence == Confidence.POTENTIAL
        assert f.api_or_library == "hashlib"
        assert f.explanation == expected_expl

    algos = [f.algorithm for f in findings]
    assert algos == [
        "MD5",
        "SHA-1",
        "SHA-256",
        "SHA-512",
        "SHA-384",
        "SHA-1",
        "SHA-1",
        "SHA-256",
        "SHA-256",
        "MD5",
    ]


def test_hmac_pbkdf2_scrypt_detection_and_unresolved_ignored(tmp_path: Path):
    """
    Verify hmac.new, hashlib.pbkdf2_hmac, and hashlib.scrypt detect literal or direct hashlib
    digest references while unresolved digests produce no finding.
    HMAC findings include the SHA-1 collision guidance note.
    """
    code = """
import hmac
from hmac import new as hmac_new
import hashlib
from hashlib import sha1, pbkdf2_hmac, scrypt

def ops(key, data, salt, dyn_digest):
    # Resolvable hmac calls
    h1 = hmac.new(key, data, "sha1")
    h2 = hmac_new(key, data, digestmod=hashlib.sha256)
    h3 = hmac.new(key, data, sha1)

    # Unresolved hmac call -> 0 findings
    h_unk = hmac.new(key, data, dyn_digest)

    # Resolvable pbkdf2_hmac calls
    k1 = hashlib.pbkdf2_hmac("sha256", key, salt, 100000)
    k2 = pbkdf2_hmac(hash_name=hashlib.sha1, password=key, salt=salt, iterations=100000)

    # Unresolved pbkdf2_hmac call -> 0 findings
    k_unk = hashlib.pbkdf2_hmac(dyn_digest, key, salt, 100000)

    # hashlib.scrypt without hash arg -> 0 findings; with explicit hash_name -> resolved
    s_std = scrypt(key, salt=salt, n=16384, r=8, p=1)
    s_kw = hashlib.scrypt(key, salt=salt, n=16384, r=8, p=1, hash_name="sha256")
    return h1, h2, h3, h_unk, k1, k2, k_unk, s_std, s_kw
"""
    test_file = tmp_path / "hmac_kdf.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    assert len(findings) == 6

    hmac_findings = [f for f in findings if f.api_or_library == "hmac"]
    assert len(hmac_findings) == 3
    assert [f.algorithm for f in hmac_findings] == ["SHA-1", "SHA-256", "SHA-1"]
    for f in hmac_findings:
        assert f.operation == Operation.HASH
        assert f.confidence == Confidence.CONFIRMED
        if f.algorithm == "SHA-1":
            assert "SHA-1 in HMAC is not affected by known collision attacks; check current NIST guidance." in f.explanation
        else:
            assert "SHA-1" not in f.explanation

    kdf_findings = [f for f in findings if f.api_or_library == "hashlib"]
    assert len(kdf_findings) == 3
    assert [f.algorithm for f in kdf_findings] == ["SHA-256", "SHA-1", "SHA-256"]
    for f in kdf_findings:
        assert f.operation == Operation.HASH
        assert f.confidence == Confidence.CONFIRMED


def test_hashlib_and_hmac_traps_produce_zero_findings(tmp_path: Path):
    """
    Trap tests that must produce NO finding:
    - hashlib._Hash in a type annotation
    - "hashlib.md5" in a string or comment
    - "sha1" or "SHA1" in comparisons
    - digest in [hashlib.md5, hashlib.shake_128]
    - local name or function called sha1
    """
    code = """
import hashlib

def check_digest(digest: hashlib._Hash | None, algo: str) -> hashlib._Hash | None:
    # hashlib.md5 should not trigger inside comments
    comment_str = "hashlib.md5"
    annotated: hashlib._Hash | None = None

    if algo == "sha1" or algo != "SHA1":
        pass

    if digest in [hashlib.md5, hashlib.shake_128]:
        return annotated

    if digest not in [hashlib.md5, hashlib.sha1] and digest is not hashlib.sha256:
        pass

    if digest == hashlib.md5:
        return None

    # Local function and variable named sha1 without hashlib.sha1 import
    def sha1(x):
        return x

    local_sha1 = sha1
    return local_sha1(b"data")

def shadowed_import_trap():
    sha1 = "shadowed_local_string"
    x = sha1
    return x
"""
    test_file = tmp_path / "traps_hashlib.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)
    assert len(findings) == 0


def test_scanner_version_is_0_3_2():
    """Verify single SCANNER_VERSION constant is bumped to 0.3.2."""
    from app.scanner.version import SCANNER_VERSION

    assert SCANNER_VERSION == "0.3.2"


def test_sha256_and_aes256_explanations_and_remediation_wording(tmp_path: Path):
    """
    Verify:
    - SHA-256 explanation reflects ~128-bit quantum preimage resistance under Grover (not 256-bit).
    - AES-256 remediation uses 'no known practical quantum attack' rather than 'post-quantum safe'.
    """
    code = """
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def encrypt_aes_256(key, iv):
    digest = hashes.Hash(hashes.SHA256())
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    return digest, cipher
"""
    test_file = tmp_path / "wording.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    sha_findings = [f for f in findings if f.algorithm == "SHA-256"]
    aes_findings = [f for f in findings if f.algorithm == "AES-256"]
    assert len(sha_findings) == 1
    assert len(aes_findings) == 1

    sha_exp = sha_findings[0].explanation.lower()
    assert "256 bits of preimage" not in sha_exp
    assert "128" in sha_exp
    assert "grover" in sha_exp

    aes_rem = aes_findings[0].remediation.lower()
    assert "post-quantum safe" not in aes_rem
    assert "no known practical quantum attack" in aes_rem


def test_sha3_sha384_sha512_shake256_explanations_from_adapter(tmp_path: Path):
    """
    Verify property invariants on adapter-emitted hash and symmetric explanations:
    - No hash or symmetric explanation claims a quantum collision number.
    - All direct hash and symmetric cipher findings mention Grover.
    - SHAKE128 and SHAKE256 contain no fixed bit number and mention output length and capacity.
    - No explanation or remediation contains 'safe', 'secure', 'sufficient', 'adequate', or 'guarantee'.
    """
    code = """
import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def run_all(key, iv):
    d0 = hashlib.sha256(b"data")
    d1 = hashlib.sha3_256(b"data")
    d2 = hashlib.sha384(b"data")
    d3 = hashlib.sha512(b"data")
    d4 = hashlib.sha3_384(b"data")
    d5 = hashlib.sha3_512(b"data")
    d6 = hashlib.shake_128(b"data")
    d7 = hashlib.shake_256(b"data")
    d8 = hashes.Hash(hashes.SHA3_256())
    c1 = Cipher(algorithms.AES(key), modes.GCM(iv))
    c2 = Cipher(algorithms.ChaCha20(key, iv), mode=None)
    return d0, d1, d2, d3, d4, d5, d6, d7, d8, c1, c2
"""
    test_file = tmp_path / "hashes_grover.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)
    by_algo = {f.algorithm: f for f in findings}

    expected_algos = {
        "SHA-256",
        "SHA3-256",
        "SHA-384",
        "SHA-512",
        "SHA3-384",
        "SHA3-512",
        "SHAKE128",
        "SHAKE256",
        "AES",
        "ChaCha20",
    }
    assert set(by_algo.keys()) == expected_algos

    for algo, f in by_algo.items():
        assert f.risk_class == (RiskClass.QUANTUM_REDUCED_MARGIN if algo == "AES" else RiskClass.NO_KNOWN_QUANTUM_RISK), algo
        exp_lower = f.explanation.lower()
        rem_lower = f.remediation.lower()
        assert "grover" in exp_lower, f"{algo} explanation must mention Grover: {f.explanation}"
        assert "collision" not in exp_lower, (
            f"{algo} explanation must not claim a collision number: {f.explanation}"
        )
        for bad in ("safe", "secure", "sufficient", "adequate", "guarantee"):
            assert bad not in exp_lower, f"Forbidden word '{bad}' in {algo} explanation: {f.explanation}"
            assert bad not in rem_lower, f"Forbidden word '{bad}' in {algo} remediation: {f.remediation}"

    for shake in ("SHAKE128", "SHAKE256"):
        assert by_algo[shake].risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK
        assert "output length" in by_algo[shake].explanation.lower()
        assert "capacity" in by_algo[shake].explanation.lower()
        assert not any(ch.isdigit() for ch in by_algo[shake].explanation)


def test_hashlib_tuple_set_refs_and_traps(tmp_path: Path):
    """
    Verify hashlib references in tuple/set literals are detected when not in a comparison,
    and tuple/set comparisons, annotations, strings, comments, and local sha1 produce 0 findings.
    """
    code = """
import hashlib
from hashlib import sha1

ALLOWED_TUPLE = (hashlib.sha256, hashlib.md5)
ALLOWED_SET = {hashlib.sha384}

def check_traps(digest: hashlib._Hash | None = None, algorithm: str = "sha1", value: str = "SHA1"):
    HashType = hashlib._Hash
    _ = "hashlib.md5"  # hashlib.md5 in comment
    if digest in (hashlib.md5, hashlib.shake_128):
        return False
    if digest in {hashlib.md5, hashlib.sha1}:
        return False
    if algorithm != "sha1" and value == "SHA1":
        pass

    def sha1(x):
        return x

    local_ref = sha1
    return local_ref(HashType)
"""
    test_file = tmp_path / "tuple_set_traps.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)
    assert [(f.algorithm, f.confidence, f.operation) for f in findings] == [
        ("SHA-256", Confidence.POTENTIAL, Operation.HASH),
        ("MD5", Confidence.POTENTIAL, Operation.HASH),
        ("SHA-384", Confidence.POTENTIAL, Operation.HASH),
    ]


def test_key_load_traps_ssl_and_shadowed_local_functions(tmp_path: Path):
    """
    Verify ssl.SSLContext.load_cert_chain, load_verify_locations, and shadowed local
    functions named load_pem_private_key/load_pem_x509_certificate produce 0 key-load findings.
    """
    code = """
import ssl
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509 import load_pem_x509_certificate

ctx = ssl.create_default_context()
ctx.load_cert_chain("cert.pem", "key.pem")
ctx.load_verify_locations("ca.pem")

def wrapper():
    def load_pem_private_key(data, password=None):
        return data

    def load_pem_x509_certificate(data):
        return data

    k = load_pem_private_key(b"not-cryptography")
    c = load_pem_x509_certificate(b"not-cryptography")
    return k, c
"""
    test_file = tmp_path / "key_load_traps.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)
    assert len(findings) == 0


def test_jwt_none_algorithm_explanation_and_risk_class(tmp_path: Path):
    """Verify PyJWT alg='none' keeps RiskClass.UNKNOWN and carries the exact explanation."""
    code = """
import jwt

tok = jwt.encode({"sub": "1"}, None, algorithm="none")
decoded = jwt.decode(tok, None, algorithms=["none"])
"""
    test_file = tmp_path / "jwt_none.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)
    assert len(findings) == 2
    expected_expl = (
        "Unsigned token (alg none). This is a classical authentication concern, not a quantum issue; "
        "supporting it intentionally in a JWT library is common, accepting it in an application is a vulnerability."
    )
    assert [f.operation for f in findings] == [Operation.SIGN, Operation.VERIFY]
    for f in findings:
        assert f.algorithm == "none"
        assert f.risk_class == RiskClass.UNKNOWN
        assert f.explanation == expected_expl


def test_s3_confirmed_triage_fixes_decrypt_tlsv12_ed25519_and_ecdsa(tmp_path: Path):
    """
    Verify fixes for confirmed patterns from results/notes.md:
    - Cipher(...).decryptor() / cipher.decryptor() emits Operation.DECRYPT (not ENCRYPT)
    - TLSVersion.TLSv1_2 and TLSv1_3 do not falsely match TLSv1
    - Generic candidate.verify(sig, data) with ed25519 imported does not falsely match Ed25519
    - ecdsa.SigningKey.generate(c) does not falsely match PyCryptodome DSA
    """
    code = """
import ssl
import ecdsa
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def decrypt_aes_256(key, iv, tag, ct):
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
    d = cipher.decryptor()
    return d.update(ct) + d.finalize()

def encrypt_aes_256(key, iv, pt):
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    e = cipher.encryptor()
    return e.update(pt) + e.finalize()

def configure_modern_tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx

def verify_wrapper(candidate, sig, data):
    return candidate.verify(sig, data)

def ecdsa_bench(curve):
    return ecdsa.SigningKey.generate(curve).sign(b"msg")
"""
    test_file = tmp_path / "triage_fixes.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)
    assert [(f.algorithm, f.operation) for f in findings] == [
        ("AES-256", Operation.DECRYPT),
        ("AES-256", Operation.ENCRYPT),
    ]


def test_ed25519_or_ed448_narrow_detection_and_traps(tmp_path: Path):
    """
    Narrow Ed25519/Ed448 sign/verify detection:
    - Union annotation Ed25519PrivateKey | Ed448PrivateKey -> "Ed25519 or Ed448", potential
    - TypeAlias AllowedOKPKeys + IfExp isinstance -> "Ed25519 or Ed448", potential
    - SSHCertificateBuilder()...sign(ca) where ca is an Ed25519 key -> Ed25519 sign, confirmed
    - isinstance(self.key, ed25519.Ed25519PublicKey) guard -> Ed25519 verify, confirmed
    - Traps (candidate.verify, CRL builder.sign with non-Ed key, mixed AllowedKeys union) -> 0 findings
    """
    code = """
from typing import TypeAlias, Union
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey, Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

try:
    AllowedOKPKeys: TypeAlias = Union[
        Ed25519PrivateKey, Ed25519PublicKey, Ed448PrivateKey, Ed448PublicKey
    ]
    AllowedKeys: TypeAlias = Union[RSAPrivateKey, AllowedOKPKeys]
except ModuleNotFoundError:
    AllowedOKPKeys = object
    AllowedKeys = object


class OKPAlgorithm:
    def sign(self, msg: bytes, key: Ed25519PrivateKey | Ed448PrivateKey) -> bytes:
        return key.sign(msg)

    def verify(self, msg: bytes, key: AllowedOKPKeys, sig: bytes) -> None:
        public_key = (
            key.public_key()
            if isinstance(key, (Ed25519PrivateKey, Ed448PrivateKey))
            else key
        )
        public_key.verify(sig, msg)


def make_ssh_cert(private_key):
    ca = ed25519.Ed25519PrivateKey.generate()
    return (
        serialization.SSHCertificateBuilder()
        .public_key(private_key.public_key())
        .sign(ca)
    )


class KeyWrapper:
    def __init__(self, key):
        self.key = key

    def verify(self, signature: bytes, data: bytes) -> None:
        if isinstance(self.key, ed25519.Ed25519PublicKey):
            self.key.verify(signature=signature, data=data)


def traps_must_not_trigger(candidate, builder, crl_key, mixed_key: AllowedKeys):
    candidate.verify(b"sig", b"data")
    builder.sign(crl_key, algorithm=hashes.SHA512())
    x509.CertificateRevocationListBuilder().sign(crl_key, algorithm=hashes.SHA512())
    mixed_key.sign(b"msg")
"""
    test_file = tmp_path / "ed_narrow.py"
    test_file.write_text(code, encoding="utf-8")

    adapter = PythonLanguageAdapter()
    findings = adapter.extract_crypto_operations(test_file)

    got = [(f.algorithm, f.operation, f.confidence, f.risk_class) for f in findings]
    assert got == [
        ("Ed25519 or Ed448", Operation.SIGN, Confidence.POTENTIAL, RiskClass.QUANTUM_VULNERABLE),
        ("Ed25519 or Ed448", Operation.VERIFY, Confidence.POTENTIAL, RiskClass.QUANTUM_VULNERABLE),
        ("Ed25519", Operation.KEYGEN, Confidence.CONFIRMED, RiskClass.QUANTUM_VULNERABLE),
        ("Ed25519", Operation.SIGN, Confidence.CONFIRMED, RiskClass.QUANTUM_VULNERABLE),
        ("Ed25519", Operation.VERIFY, Confidence.CONFIRMED, RiskClass.QUANTUM_VULNERABLE),
    ]




