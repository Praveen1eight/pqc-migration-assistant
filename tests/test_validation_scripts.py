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

    # Additional S3 path classifications:
    # Non-production: dummyserver/, bench/, benchmark*/, benchmarks/, speed.py, benchmark*.py
    assert classify_path_kind("dummyserver/socketserver.py") == "test"
    assert classify_path_kind("bench/run_bench.py") == "test"
    assert classify_path_kind("benchmark_suite/hash_perf.py") == "test"
    assert classify_path_kind("benchmarks/rsa_bench.py") == "test"
    assert classify_path_kind("speed.py") == "test"
    assert classify_path_kind("benchmark_rsa.py") == "test"

    # Vendored variants
    assert classify_path_kind("vendor/pkg/mod.py") == "vendored"
    assert classify_path_kind("third_party/pkg/mod.py") == "vendored"
    assert classify_path_kind("_vendor/pkg/mod.py") == "vendored"

    # Tooling/docs/normal source paths remain production
    assert classify_path_kind("docs/conf.py") == "production"
    assert classify_path_kind("tools/gen_keys.py") == "production"
    assert classify_path_kind("scripts/helper.py") == "production"
    assert classify_path_kind("src/package/module.py") == "production"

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
        assert len(findings) == 45

        findings_csv, summary_csv = write_csv_reports(findings, out_path)
        assert findings_csv.exists()
        assert summary_csv.exists()

        with findings_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 45
            assert all(r["repo"] == "python_crypto" for r in rows)
            assert all(r["path_kind"] == "production" for r in rows)

        with summary_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            summary_rows = list(reader)
            assert len(summary_rows) == 1
            s = summary_rows[0]
            assert s["repo"] == "python_crypto"
            assert int(s["total_findings"]) == 45
            assert int(s["quantum_vulnerable"]) == 15
            assert int(s["classical_weak"]) == 14
            assert int(s["quantum_reduced_margin"]) == 3
            assert int(s["no_known_quantum_risk"]) == 13
            assert int(s["production"]) == 45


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


def test_validate_repos_out_option_warnings_csv_and_run_info(tmp_path: Path, monkeypatch, capsys):
    """
    Verify:
    - --out creates nested output folder and writes findings.csv, summary.csv, warnings.csv, run_info.json
    - warnings.csv lists unparseable (SyntaxError) and unreadable (invalid UTF-8) files with repo, file, error_type, line
    - run_info.json records project_dirty, input_folder, and scanner_tag
    - main() prints a one-line warning when working tree is dirty
    """
    import json
    import sys

    from scripts import validate_repos

    corpus_dir = tmp_path / "corpus"
    repo_dir = corpus_dir / "bad_repo"
    repo_dir.mkdir(parents=True)

    # Valid file with 1 finding
    (repo_dir / "ok.py").write_text("import hashlib\nh = hashlib.md5(b'a')\n", encoding="utf-8")
    # Unparseable syntax error on line 2
    (repo_dir / "broken_syntax.py").write_text("x = 1\ndef oops(:\n    pass\n", encoding="utf-8")
    # Invalid UTF-8 bytes that fail read_text
    (repo_dir / "bad_bytes.py").write_bytes(b"\xff\xfe\x00\x00invalid utf8")

    out_dir = tmp_path / "nested_out" / "v0.3.0"

    monkeypatch.setattr(validate_repos, "is_project_git_dirty", lambda: True)
    monkeypatch.setattr(validate_repos, "get_project_git_tag", lambda: None)
    monkeypatch.setattr(validate_repos, "get_project_git_head", lambda: "abc1234")
    monkeypatch.setattr(
        sys,
        "argv",
        ["validate_repos.py", str(corpus_dir), "--out", str(out_dir)],
    )

    rc = validate_repos.main()
    assert rc == 0

    captured = capsys.readouterr()
    assert "WARNING:" in captured.out
    assert "dirty" in captured.out.lower()

    assert (out_dir / "findings.csv").exists()
    assert (out_dir / "summary.csv").exists()
    warnings_csv = out_dir / "warnings.csv"
    run_info_json = out_dir / "run_info.json"
    assert warnings_csv.exists()
    assert run_info_json.exists()

    with warnings_csv.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == ["repo", "file", "error_type", "line"]
        w_rows = sorted(list(reader), key=lambda r: r["file"])

    assert len(w_rows) == 2
    assert w_rows[0]["repo"] == "bad_repo"
    assert w_rows[0]["file"] == "bad_bytes.py"
    assert w_rows[0]["error_type"] in ("UnicodeDecodeError", "ReadError")
    assert w_rows[0]["line"] == ""

    assert w_rows[1]["repo"] == "bad_repo"
    assert w_rows[1]["file"] == "broken_syntax.py"
    assert w_rows[1]["error_type"] == "SyntaxError"
    assert w_rows[1]["line"] == "2"

    run_info = json.loads(run_info_json.read_text(encoding="utf-8"))
    assert run_info["project_dirty"] is True
    assert run_info["input_folder"] == str(corpus_dir.resolve())
    assert run_info["scanner_tag"] is None
    assert run_info["project_commit"] == "abc1234"


def test_validate_repos_clean_tree_with_tag(tmp_path: Path, monkeypatch, capsys):
    """Verify clean tree prints no dirty warning and records scanner_tag in run_info.json."""
    import json
    import sys

    from scripts import validate_repos

    corpus_dir = tmp_path / "clean_corpus"
    repo_dir = corpus_dir / "clean_repo"
    repo_dir.mkdir(parents=True)
    (repo_dir / "app.py").write_text("import hashlib\nh = hashlib.sha256(b'a')\n", encoding="utf-8")

    out_dir = tmp_path / "out_clean"

    monkeypatch.setattr(validate_repos, "is_project_git_dirty", lambda: False)
    monkeypatch.setattr(validate_repos, "get_project_git_tag", lambda: "scanner-v0.3.0")
    monkeypatch.setattr(validate_repos, "get_project_git_head", lambda: "deadbeef")
    monkeypatch.setattr(
        sys,
        "argv",
        ["validate_repos.py", str(corpus_dir), "--out", str(out_dir)],
    )

    rc = validate_repos.main()
    assert rc == 0

    captured = capsys.readouterr()
    assert "dirty" not in captured.out.lower()

    run_info = json.loads((out_dir / "run_info.json").read_text(encoding="utf-8"))
    assert run_info["project_dirty"] is False
    assert run_info["scanner_tag"] == "scanner-v0.3.0"
    assert run_info["input_folder"] == str(corpus_dir.resolve())
