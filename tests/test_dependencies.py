"""
Unit tests for Python dependency analysis (backend/app/scanner/dependencies.py).

Verifies static parsing of:
- requirements*.txt: extras, version specifiers, environment markers, line continuations,
  -r includes within root, -r includes pointing outside root ignored, and traps.
- pyproject.toml: tomllib parsing of project.dependencies, project.optional-dependencies,
  and [tool.poetry.dependencies].
- setup.py: ast parsing of install_requires and extras_require literals,
  computed requirements produce ScanWarnings without guessing.
- 100% agreement with sample_repos/python_deps/expected_dependencies.json.
- Zero execution of scanned manifests.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.models.finding import Confidence, Operation, RiskClass, SupportedLanguage
from app.scanner.adapters.python_adapter import PythonLanguageAdapter
from app.scanner.base import ScanWarning
from app.scanner.dependencies import (
    DependencyAnalyzer,
    analyze_python_dependencies,
    extract_package_from_specifier,
    normalize_pep503,
)

FIXTURES_DIR = Path("sample_repos/python_deps")
EXPECTED_FILE = FIXTURES_DIR / "expected_dependencies.json"


def test_normalize_pep503():
    """Verify PEP 503 package name normalization."""
    assert normalize_pep503("cryptography") == "cryptography"
    assert normalize_pep503("CRYPTOGRAPHY") == "cryptography"
    assert normalize_pep503("PyCryptodome") == "pycryptodome"
    assert normalize_pep503("pycryptodomeX") == "pycryptodomex"
    assert normalize_pep503("py_OpenSSL") == "py-openssl"
    assert normalize_pep503("py.nacl") == "py-nacl"
    assert normalize_pep503("rsa_tools") == "rsa-tools"


def test_extract_package_from_specifier_variants():
    """Verify extraction of package name from various specifier formats and traps."""
    # Standard versions
    assert extract_package_from_specifier("cryptography>=43.0.0") == ("cryptography", "cryptography")
    assert extract_package_from_specifier("fastapi==0.115.0") is None

    # Extras
    assert extract_package_from_specifier("cryptography[ssh]>=43.0.0") == ("cryptography", "cryptography")
    assert extract_package_from_specifier("pyjwt[crypto]~=2.8.0") == ("pyjwt", "pyjwt")

    # Environment markers
    assert extract_package_from_specifier("paramiko>=2.11.0; python_version >= '3.10'") == ("paramiko", "paramiko")
    assert extract_package_from_specifier("pynacl>=1.5.0; sys_platform != 'win32'") == ("pynacl", "pynacl")

    # Uppercase
    assert extract_package_from_specifier("PYOPENSSL>=24.0.0") == ("PYOPENSSL", "pyopenssl")

    # Look-alike traps (MUST NOT match)
    assert extract_package_from_specifier("cryptography-fake>=1.0.0") is None
    assert extract_package_from_specifier("rsa-tools==0.2.0") is None
    assert extract_package_from_specifier("paramiko-helper>=1.0.0") is None

    # Comment traps
    assert extract_package_from_specifier("# cryptography>=43.0.0") is None
    assert extract_package_from_specifier("   # pip install rsa") is None

    # Inline comment trap
    assert extract_package_from_specifier("requests==2.31.0 # Requires pyjwt internally") is None

    # Options and VCS traps
    assert extract_package_from_specifier("--index-url https://pypi.org/simple") is None
    assert extract_package_from_specifier("-e git+https://github.com/org/repo.git") is None
    assert extract_package_from_specifier("git+https://github.com/pyca/cryptography.git#egg=cryptography") == (
        "cryptography",
        "cryptography",
    )


def test_sample_repos_python_deps_matches_expected_dependencies():
    """
    End-to-end test against sample_repos/python_deps/ comparing all extracted findings
    with expected_dependencies.json.
    """
    assert EXPECTED_FILE.exists(), f"Missing expected file: {EXPECTED_FILE}"
    with open(EXPECTED_FILE, encoding="utf-8") as f:
        expected_items = json.load(f)

    assert len(expected_items) == 9

    findings, warnings = analyze_python_dependencies(FIXTURES_DIR, relative_to=FIXTURES_DIR)
    assert len(findings) == 9, f"Expected 9 findings, got {len(findings)}: {findings}"

    # Verify no unexpected warnings
    assert len(warnings) == 0, f"Unexpected warnings: {warnings}"

    # Map findings by (file, line)
    finding_map = {(f.file_path, f.line_number): f for f in findings}
    assert len(finding_map) == 9

    for exp in expected_items:
        key = (exp["file"], exp["line"])
        assert key in finding_map, f"Missing expected finding at {key}"
        finding = finding_map[key]

        assert finding.file_path == exp["file"]
        assert finding.line_number == exp["line"]
        assert finding.language == SupportedLanguage.PYTHON
        assert finding.algorithm == exp["algorithm"]
        assert finding.api_or_library == exp["api_or_library"]
        assert finding.operation == Operation.DEPENDENCY
        assert finding.operation.value == exp["operation"]
        assert finding.risk_class == RiskClass.UNKNOWN
        assert finding.risk_class.value == exp["risk_class"]
        assert finding.confidence == Confidence.POTENTIAL
        assert finding.confidence.value == exp["confidence"]
        assert finding.evidence == exp["evidence"]
        assert finding.explanation == exp["explanation"]
        assert "Declares " in finding.explanation
        assert "cryptographic library" in finding.explanation


def test_outside_root_r_include_is_ignored(tmp_path: Path):
    """
    Verify -r include pointing outside the scanned project root is strictly ignored
    and produces no findings from the external file.
    """
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_req = outside_dir / "external.txt"
    outside_req.write_text("cryptography>=43.0.0\n", encoding="utf-8")

    project_dir = tmp_path / "project"
    project_dir.mkdir()
    inside_req = project_dir / "requirements.txt"
    # Point outside project root
    inside_req.write_text(f"-r ../outside/external.txt\nfastapi==0.115.0\n", encoding="utf-8")

    findings, warnings = analyze_python_dependencies(project_dir)
    # The external cryptography finding must NOT be present
    assert len(findings) == 0


def test_setup_py_dynamic_install_requires_records_scan_warning(tmp_path: Path):
    """
    Verify setup.py with dynamically computed install_requires records a ScanWarning
    and does not guess packages.
    """
    setup_file = tmp_path / "setup.py"
    setup_file.write_text(
        """
from setuptools import setup

def parse_reqs():
    return ["cryptography>=43.0.0"]

setup(
    name="computed-pkg",
    version="1.0.0",
    install_requires=parse_reqs(),
)
""",
        encoding="utf-8",
    )

    findings, warnings = analyze_python_dependencies(tmp_path)
    assert len(findings) == 0
    assert len(warnings) == 1
    assert "computed dynamically" in warnings[0].message
    assert "install_requires" in warnings[0].message


def test_setup_py_dynamic_extras_require_records_scan_warning(tmp_path: Path):
    """
    Verify setup.py with dynamic extras_require records a ScanWarning.
    """
    setup_file = tmp_path / "setup.py"
    setup_file.write_text(
        """
from setuptools import setup

setup(
    name="computed-extras",
    version="1.0.0",
    install_requires=["click>=8.0"],
    extras_require="some_external_variable",
)
""",
        encoding="utf-8",
    )

    findings, warnings = analyze_python_dependencies(tmp_path)
    assert len(findings) == 0
    assert len(warnings) == 1
    assert "extras_require is computed dynamically" in warnings[0].message


def test_pyproject_toml_syntax_error_records_scan_warning(tmp_path: Path):
    """Verify invalid TOML syntax in pyproject.toml records a ScanWarning gracefully."""
    pyproject_file = tmp_path / "pyproject.toml"
    pyproject_file.write_text("[project\ninvalid toml syntax", encoding="utf-8")

    findings, warnings = analyze_python_dependencies(tmp_path)
    assert len(findings) == 0
    assert len(warnings) == 1
    assert "Failed to parse pyproject.toml syntax" in warnings[0].message


def test_python_language_adapter_delegation(tmp_path: Path):
    """Verify PythonLanguageAdapter.analyze_dependencies correctly delegates and records warnings."""
    setup_file = tmp_path / "setup.py"
    setup_file.write_text(
        """
from setuptools import setup
setup(
    name="test-adapter",
    version="1.0.0",
    install_requires=["cryptography>=43.0.0"],
)
""",
        encoding="utf-8",
    )

    adapter = PythonLanguageAdapter()
    findings = adapter.analyze_dependencies(tmp_path)

    assert len(findings) == 1
    assert findings[0].algorithm == "cryptography"
    assert findings[0].operation == Operation.DEPENDENCY
    assert findings[0].confidence == Confidence.POTENTIAL
    assert findings[0].risk_class == RiskClass.UNKNOWN
