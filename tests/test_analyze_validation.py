"""Tests for scripts/analyze_validation.py using synthetic CSV fixtures."""
from __future__ import annotations

import csv
from pathlib import Path

import pytest


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, str]]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


def test_wilson_interval_edge_and_midpoint():
    """Verify Wilson score interval for 0 of 0 and 5 of 10."""
    from scripts.analyze_validation import wilson

    assert wilson(0, 0) == (0.0, 0.0)

    lo, hi = wilson(5, 10)
    assert lo == pytest.approx(0.2365895936154873, rel=1e-9)
    assert hi == pytest.approx(0.7634104063845127, rel=1e-9)
    assert lo + hi == pytest.approx(1.0, rel=1e-9)


def test_precision_counts_exclusions_and_unlabeled_warning(tmp_path: Path, capsys):
    """Verify precision counts, 'path_kind wrong' exclusion, and unlabeled row warning."""
    from scripts.analyze_validation import precision

    fieldnames = [
        "repo",
        "file",
        "line",
        "algorithm",
        "risk_class",
        "confidence",
        "operation",
        "usage_correct",
        "class_reasonable",
        "notes",
    ]
    rows = [
        # Labeled, kept (usage_correct=1)
        {
            "repo": "r1",
            "file": "a.py",
            "line": "10",
            "algorithm": "RSA",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "operation": "sign",
            "usage_correct": "1",
            "class_reasonable": "1",
            "notes": "",
        },
        # Labeled, kept (usage_correct=0)
        {
            "repo": "r1",
            "file": "b.py",
            "line": "20",
            "algorithm": "MD5",
            "risk_class": "classical_weak",
            "confidence": "potential",
            "operation": "hash",
            "usage_correct": "0",
            "class_reasonable": "0",
            "notes": "comment trap",
        },
        # Labeled, excluded because notes contain "path_kind wrong"
        {
            "repo": "r1",
            "file": "dummyserver/srv.py",
            "line": "5",
            "algorithm": "RSA",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "operation": "sign",
            "usage_correct": "1",
            "class_reasonable": "1",
            "notes": "helper server: path_kind wrong",
        },
        # Unlabeled row -> must be ignored with warning
        {
            "repo": "r2",
            "file": "c.py",
            "line": "30",
            "algorithm": "SHA-256",
            "risk_class": "no_known_quantum_risk",
            "confidence": "confirmed",
            "operation": "hash",
            "usage_correct": "",
            "class_reasonable": "",
            "notes": "",
        },
    ]
    csv_path = _write_csv(tmp_path / "labeling_production.csv", fieldnames, rows)

    precision(str(csv_path))
    out = capsys.readouterr().out

    assert "Rows: 4, labeled: 3, unlabeled: 1, excluded (path_kind wrong): 1, analysed: 2" in out
    assert "WARNING: unlabeled rows are ignored; finish labeling before quoting numbers." in out
    assert "| all | 2 | 1 | 50.0% |" in out
    assert "| quantum_vulnerable | 1 | 1 | 100.0% |" in out
    assert "| classical_weak | 1 | 0 | 0.0% |" in out
    assert "| confirmed | 1 | 1 | 100.0% |" in out
    assert "| potential | 1 | 0 | 0.0% |" in out
    assert "| sign | 1 | 1 | 100.0% |" in out
    assert "| hash | 1 | 0 | 0.0% |" in out


def test_prevalence_counts_repos_and_ignores_deps_and_non_production(tmp_path: Path, capsys):
    """Verify prevalence counts unique repositories and excludes dependency and non-production findings."""
    from scripts.analyze_validation import prevalence

    findings_fields = [
        "repo",
        "file",
        "line",
        "algorithm",
        "risk_class",
        "confidence",
        "operation",
        "path_kind",
    ]
    findings_rows = [
        # Multiple RSA findings in repo_a -> must count as 1/3 repositories, not 2
        {
            "repo": "repo_a",
            "file": "app/auth.py",
            "line": "10",
            "algorithm": "RSA",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "operation": "sign",
            "path_kind": "production",
        },
        {
            "repo": "repo_a",
            "file": "app/kex.py",
            "line": "25",
            "algorithm": "RSA",
            "risk_class": "quantum_vulnerable",
            "confidence": "confirmed",
            "operation": "encrypt",
            "path_kind": "production",
        },
        # Dependency finding in repo_b -> MUST be ignored
        {
            "repo": "repo_b",
            "file": "requirements.txt",
            "line": "1",
            "algorithm": "cryptography",
            "risk_class": "unknown",
            "confidence": "confirmed",
            "operation": "dependency",
            "path_kind": "production",
        },
        # Non-production (test) finding in repo_b -> MUST be ignored
        {
            "repo": "repo_b",
            "file": "tests/test_crypto.py",
            "line": "12",
            "algorithm": "MD5",
            "risk_class": "classical_weak",
            "confidence": "confirmed",
            "operation": "hash",
            "path_kind": "test",
        },
    ]
    findings_csv = _write_csv(tmp_path / "findings.csv", findings_fields, findings_rows)

    # repo_c has 0 findings at all, present only in summary.csv -> total repos = 3
    summary_csv = _write_csv(
        tmp_path / "summary.csv",
        ["repo", "total_findings"],
        [
            {"repo": "repo_a", "total_findings": "2"},
            {"repo": "repo_b", "total_findings": "2"},
            {"repo": "repo_c", "total_findings": "0"},
        ],
    )

    prevalence(str(findings_csv), str(summary_csv))
    out = capsys.readouterr().out

    assert "Repositories: 3; production code findings: 2 (dependency and non-production findings excluded)" in out
    assert "| quantum_vulnerable | 1/3 | 33.3% |" in out
    assert "| RSA | 1/3 |" in out
    assert "classical_weak" not in out
    assert "MD5" not in out
    assert "cryptography" not in out
