"""
Unit tests for validation scripts:
- scripts/validate_repos.py (path_kind classification, multi-repo discovery, CSV exports)
- scripts/sample_for_labeling.py (stratified sampling logic)
"""
from __future__ import annotations

import csv
from pathlib import Path
import tempfile

import pytest

from scripts.sample_for_labeling import draw_stratified_sample
from scripts.validate_repos import (
    classify_path_kind,
    discover_repos,
    scan_single_repo,
    write_csv_reports,
)


def test_classify_path_kind_heuristics():
    """Verify path_kind accurately identifies production, test, example, and vendored paths."""
    # Vendored
    assert classify_path_kind("vendor/crypto/aes.py") == "vendored"
    assert classify_path_kind("src/third_party/rsa.py") == "vendored"
    assert classify_path_kind("externals/openssl/sha.py") == "vendored"

    # Test
    assert classify_path_kind("tests/test_auth.py") == "test"
    assert classify_path_kind("src/auth/tests/test_flow.py") == "test"
    assert classify_path_kind("conftest.py") == "test"
    assert classify_path_kind("app/crypto_test.py") == "test"
    assert classify_path_kind("spec/models_spec.py") == "test"

    # Example
    assert classify_path_kind("examples/quickstart.py") == "example"
    assert classify_path_kind("demo/demo_app.py") == "example"
    assert classify_path_kind("tutorials/step1.py") == "example"
    assert classify_path_kind("src/example_usage.py") == "example"

    # Production
    assert classify_path_kind("app/auth.py") == "production"
    assert classify_path_kind("cryptography_asymmetric.py") == "production"
    assert classify_path_kind("core/crypto/signatures.py") == "production"


def test_validate_repos_on_sample_repos_folder():
    """Verify validate_repos scans sample_repos/python_crypto and writes CSV reports."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_path = Path(tmp_dir) / "results"
        sample_repos_dir = Path("sample_repos")

        repos = discover_repos(sample_repos_dir)
        assert len(repos) >= 1
        assert any(name == "python_crypto" for name, _ in repos)

        repo_name, repo_path = next((name, path) for name, path in repos if name == "python_crypto")
        findings = scan_single_repo(repo_name, repo_path)
        assert len(findings) == 42

        findings_csv, summary_csv = write_csv_reports(findings, out_path)
        assert findings_csv.exists()
        assert summary_csv.exists()

        with findings_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 42
            assert all(r["repo"] == "python_crypto" for r in rows)
            assert all(r["path_kind"] == "production" for r in rows)

        with summary_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            summary_rows = list(reader)
            assert len(summary_rows) == 1
            s = summary_rows[0]
            assert s["repo"] == "python_crypto"
            assert int(s["total_findings"]) == 42
            assert int(s["quantum_vulnerable"]) == 15
            assert int(s["classical_weak"]) == 14
            assert int(s["quantum_reduced_margin"]) == 2
            assert int(s["no_known_quantum_risk"]) == 11
            assert int(s["production"]) == 42


def test_draw_stratified_sample():
    """Verify stratified sampling samples from every non-empty stratum."""
    mock_findings = [
        {"repo": "r", "file": f"f{i}.py", "line": str(i), "algorithm": "RSA", "risk_class": "quantum_vulnerable", "confidence": "confirmed"}
        for i in range(10)
    ] + [
        {"repo": "r", "file": f"g{i}.py", "line": str(i), "algorithm": "MD5", "risk_class": "classical_weak", "confidence": "confirmed"}
        for i in range(5)
    ] + [
        {"repo": "r", "file": f"h{i}.py", "line": str(i), "algorithm": "SSL", "risk_class": "classical_weak", "confidence": "potential"}
        for i in range(3)
    ]

    sample = draw_stratified_sample(mock_findings, target_sample_size=6, seed=123)
    assert len(sample) == 6

    # Verify each stratum is represented in the sample
    strata_in_sample = {(r["risk_class"], r["confidence"]) for r in sample}
    assert ("quantum_vulnerable", "confirmed") in strata_in_sample
    assert ("classical_weak", "confirmed") in strata_in_sample
    assert ("classical_weak", "potential") in strata_in_sample
