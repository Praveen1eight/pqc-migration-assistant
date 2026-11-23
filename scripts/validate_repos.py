#!/usr/bin/env python3
"""
scripts/validate_repos.py — Static multi-repo analysis and validation script.

Takes a directory containing cloned repositories (or a single repository),
runs the directory walker, Python AST adapter, and dependency manifest analysis,
and generates structured CSV reports for evaluation and validation.

Never imports or executes any scanned or sample code.
Outputs:
- results/findings.csv (repo, file, line, algorithm, risk_class, confidence, evidence, path_kind)
- results/summary.csv  (repo, total_findings, quantum_vulnerable, classical_weak, ...)
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from pathlib import Path
import sys

# Ensure backend package is importable without requiring global install
REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.models.finding import FindingBase, RiskClass, SupportedLanguage  # noqa: E402
from app.scanner.adapters.python_adapter import PythonLanguageAdapter  # noqa: E402
from app.scanner.language import detect_language  # noqa: E402
from app.scanner.walker import walk_directory  # noqa: E402


def classify_path_kind(rel_path: str | Path) -> str:
    """
    Classify a repository-relative file path into:
    - 'vendored'
    - 'test'
    - 'example'
    - 'production'

    Classification is deterministic and purely heuristic based on path components and file naming.
    """
    path_obj = Path(rel_path)
    parts_lower = [p.lower() for p in path_obj.parts]
    filename_lower = path_obj.name.lower()

    # 1. Vendored heuristics: third-party, vendor, externals, bundles
    vendored_indicators = {
        "vendor",
        "vendored",
        "_vendor",
        "third_party",
        "thirdparty",
        "extern",
        "external",
        "externals",
        "site-packages",
        "dist-packages",
        "node_modules",
        "bundle",
    }
    if any(p in vendored_indicators for p in parts_lower[:-1]):
        return "vendored"

    # 2. Test heuristics: test suites, fixtures, specs
    test_dir_indicators = {
        "test",
        "tests",
        "testing",
        "spec",
        "specs",
        "unit_tests",
        "integration_tests",
        "functional_tests",
        "test_cases",
        "testdata",
        "test_data",
        "fixtures",
    }
    if any(p in test_dir_indicators for p in parts_lower[:-1]):
        return "test"
    if (
        filename_lower.startswith("test_")
        or filename_lower.endswith(("_test.py", "_tests.py"))
        or filename_lower in {"test.py", "tests.py", "conftest.py"}
    ):
        return "test"

    # 3. Example heuristics: samples, demos, tutorials, documentation code
    example_dir_indicators = {
        "example",
        "examples",
        "sample",
        "samples",
        "demo",
        "demos",
        "tutorial",
        "tutorials",
        "snippet",
        "snippets",
        "cookbook",
    }
    if any(p in example_dir_indicators for p in parts_lower[:-1]):
        return "example"
    if (
        filename_lower.startswith(("example_", "demo_", "sample_"))
        or filename_lower.endswith(("_example.py", "_demo.py", "_sample.py"))
    ):
        return "example"

    # 4. Default to production code
    return "production"


def discover_repos(base_dir: Path) -> list[tuple[str, Path]]:
    """
    Discover repositories in base_dir.
    If base_dir has subdirectories (excluding hidden, cache, and venv dirs),
    each subdirectory is treated as an individual repository.
    Otherwise, base_dir itself is analyzed as a single repository.
    """
    base = base_dir.resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Target path does not exist or is not a directory: {base}")

    subdirs = [
        d
        for d in sorted(base.iterdir())
        if d.is_dir()
        and not d.name.startswith((".", "_"))
        and d.name not in {"node_modules", ".venv", "__pycache__", "results"}
    ]

    if subdirs:
        return [(d.name, d) for d in subdirs]

    return [(base.name, base)]


def scan_single_repo(repo_name: str, repo_dir: Path) -> list[dict[str, str | int]]:
    """
    Perform static analysis across a single repository directory.
    Returns findings as standardized dictionaries including classified path_kind.
    Never executes or imports repository code.
    """
    adapter = PythonLanguageAdapter()
    findings_rows: list[dict[str, str | int]] = []

    # 1. Walk repository safely with resource limits
    for file_path in walk_directory(repo_dir):
        lang = detect_language(file_path)
        if lang == SupportedLanguage.PYTHON:
            extracted = adapter.extract_crypto_operations(file_path, relative_to=repo_dir)
            for f in extracted:
                path_kind = classify_path_kind(f.file_path)
                risk_val = f.risk_class.value if hasattr(f.risk_class, "value") else str(f.risk_class)
                conf_val = f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence)
                evidence_clean = " ".join(f.evidence.strip().splitlines())
                findings_rows.append(
                    {
                        "repo": repo_name,
                        "file": f.file_path,
                        "line": f.line_number,
                        "algorithm": f.algorithm,
                        "risk_class": risk_val,
                        "confidence": conf_val,
                        "evidence": evidence_clean,
                        "path_kind": path_kind,
                    }
                )

    # 2. Static dependency manifest analysis
    dep_findings = adapter.analyze_dependencies(repo_dir)
    for f in dep_findings:
        path_kind = classify_path_kind(f.file_path)
        risk_val = f.risk_class.value if hasattr(f.risk_class, "value") else str(f.risk_class)
        conf_val = f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence)
        evidence_clean = " ".join(f.evidence.strip().splitlines())
        findings_rows.append(
            {
                "repo": repo_name,
                "file": f.file_path,
                "line": f.line_number,
                "algorithm": f.algorithm,
                "risk_class": risk_val,
                "confidence": conf_val,
                "evidence": evidence_clean,
                "path_kind": path_kind,
            }
        )

    # Deterministic sort by repo, file, line, algorithm
    findings_rows.sort(
        key=lambda r: (str(r["repo"]), str(r["file"]), int(r["line"]), str(r["algorithm"]))
    )
    return findings_rows


def write_csv_reports(
    all_findings: list[dict[str, str | int]],
    output_dir: Path,
) -> tuple[Path, Path]:
    """
    Write results/findings.csv and results/summary.csv.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    findings_csv = output_dir / "findings.csv"
    summary_csv = output_dir / "summary.csv"

    # 1. Write findings.csv
    fieldnames = [
        "repo",
        "file",
        "line",
        "algorithm",
        "risk_class",
        "confidence",
        "evidence",
        "path_kind",
    ]
    with findings_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_findings)

    # 2. Compute summary per repo
    repo_groups: dict[str, list[dict[str, str | int]]] = {}
    for row in all_findings:
        r_name = str(row["repo"])
        repo_groups.setdefault(r_name, []).append(row)

    summary_rows: list[dict[str, str | int]] = []
    for repo_name, items in sorted(repo_groups.items()):
        risk_counts = Counter(str(r["risk_class"]) for r in items)
        path_counts = Counter(str(r["path_kind"]) for r in items)

        summary_rows.append(
            {
                "repo": repo_name,
                "total_findings": len(items),
                "quantum_vulnerable": risk_counts.get(RiskClass.QUANTUM_VULNERABLE.value, 0),
                "classical_weak": risk_counts.get(RiskClass.CLASSICAL_WEAK.value, 0),
                "quantum_reduced_margin": risk_counts.get(RiskClass.QUANTUM_REDUCED_MARGIN.value, 0),
                "no_known_quantum_risk": risk_counts.get(RiskClass.NO_KNOWN_QUANTUM_RISK.value, 0),
                "unknown": risk_counts.get(RiskClass.UNKNOWN.value, 0),
                "production": path_counts.get("production", 0),
                "test": path_counts.get("test", 0),
                "example": path_counts.get("example", 0),
                "vendored": path_counts.get("vendored", 0),
            }
        )

    summary_fields = [
        "repo",
        "total_findings",
        "quantum_vulnerable",
        "classical_weak",
        "quantum_reduced_margin",
        "no_known_quantum_risk",
        "unknown",
        "production",
        "test",
        "example",
        "vendored",
    ]
    with summary_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerows(summary_rows)

    return findings_csv, summary_csv


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static repository validation: analyze repositories and export structured CSV reports."
    )
    parser.add_argument(
        "repos_dir",
        nargs="?",
        default="sample_repos",
        help="Path to directory containing repositories to validate (defaults to sample_repos)",
    )
    parser.add_argument(
        "--output-dir",
        "-o",
        default="results",
        help="Directory where findings.csv and summary.csv are written (defaults to results)",
    )
    args = parser.parse_args()

    target_dir = Path(args.repos_dir)
    out_dir = Path(args.output_dir)

    try:
        repos = discover_repos(target_dir)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Discovered {len(repos)} repository folder(s) in {target_dir.resolve()}:")
    for name, path in repos:
        print(f"  - {name} ({path})")

    all_findings: list[dict[str, str | int]] = []
    for name, path in repos:
        print(f"\nScanning repository '{name}' statically...")
        findings = scan_single_repo(name, path)
        print(f"  Extracted {len(findings)} cryptographic finding(s).")
        all_findings.extend(findings)

    findings_file, summary_file = write_csv_reports(all_findings, out_dir)
    print(f"\nGenerated CSV Reports:")
    print(f"  Findings: {findings_file.resolve()} ({len(all_findings)} rows)")
    print(f"  Summary:  {summary_file.resolve()}")

    # Print quick summary to console
    if all_findings:
        print("\nFindings by Risk Class:")
        risk_counts = Counter(str(r["risk_class"]) for r in all_findings)
        for rc in [
            "quantum_vulnerable",
            "classical_weak",
            "quantum_reduced_margin",
            "no_known_quantum_risk",
            "unknown",
        ]:
            print(f"  {rc:<24}: {risk_counts.get(rc, 0):>4}")

        print("\nFindings by Path Kind:")
        path_counts = Counter(str(r["path_kind"]) for r in all_findings)
        for pk in ["production", "test", "example", "vendored"]:
            print(f"  {pk:<24}: {path_counts.get(pk, 0):>4}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
