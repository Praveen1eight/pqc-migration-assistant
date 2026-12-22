#!/usr/bin/env python3
"""
scripts/validate_repos.py — Static multi-repo analysis and validation script.

Takes a directory containing cloned repositories (or a single repository),
runs the directory walker, Python AST adapter, and static dependency analysis,
and writes structured validation outputs:
- findings.csv (repo, file, line, algorithm, risk_class, confidence, operation, evidence, path_kind)
- summary.csv  (per repo: file count, Python file count, counts by risk class and confidence, runtime, parse warnings)
- warnings.csv (repo, file, error_type, line)
- run_info.json (scanner version, scanner git tag, git rev-parse HEAD, project_dirty, input_folder, date, repos with commit hashes)

Static analysis only: never imports or executes scanned code, never runs pip or tests inside repos.
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

# Ensure backend package is importable without requiring global install
REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.models.finding import Confidence, RiskClass, SupportedLanguage  # noqa: E402
from app.scanner.adapters.python_adapter import PythonLanguageAdapter  # noqa: E402
from app.scanner.language import detect_language  # noqa: E402
from app.scanner.path_kind import classify_path_kind  # noqa: E402
from app.scanner.version import SCANNER_VERSION  # noqa: E402
from app.scanner.walker import walk_directory  # noqa: E402

DEFAULT_CORPUS_DIR = r"C:\Users\Prave\scan-corpus"

FINDINGS_FIELDNAMES = [
    "repo",
    "file",
    "line",
    "algorithm",
    "risk_class",
    "confidence",
    "operation",
    "evidence",
    "path_kind",
]

SUMMARY_FIELDNAMES = [
    "repo",
    "file_count",
    "python_file_count",
    "total_findings",
    "quantum_vulnerable",
    "classical_weak",
    "quantum_reduced_margin",
    "no_known_quantum_risk",
    "unknown",
    "confirmed",
    "potential",
    "confidence_unknown",
    "production",
    "test",
    "example",
    "vendored",
    "runtime_seconds",
    "parse_warnings",
]

WARNINGS_FIELDNAMES = [
    "repo",
    "file",
    "error_type",
    "line",
]


def discover_repos(base_dir: Path) -> list[tuple[str, Path]]:
    """
    Discover repositories in base_dir.
    If base_dir contains subdirectories (excluding hidden/cache/venv/results dirs)
    and looks like a multi-repo corpus rather than a single repo with .git/src files,
    treat each subdirectory as an individual repository; otherwise analyze base_dir itself.
    """
    base = base_dir.resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Target path does not exist or is not a directory: {base}")

    # If base_dir itself contains .git or .py files directly at top level, treat it as a single repo.
    has_direct_py = any(p.is_file() and p.suffix == ".py" for p in base.iterdir())
    if (base / ".git").exists() or has_direct_py:
        return [(base.name, base)]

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


def read_repo_commit_from_git_dir(repo_dir: Path) -> str | None:
    """
    Read the checked-out commit hash directly from a repository's .git folder
    without executing any code or commands inside the scanned repository.
    """
    git_entry = repo_dir / ".git"
    if not git_entry.exists():
        return None

    git_dir: Path
    if git_entry.is_file():
        try:
            text = git_entry.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            return None
        if not text.lower().startswith("gitdir:"):
            return None
        raw_path = text.split(":", 1)[1].strip()
        candidate = Path(raw_path)
        git_dir = candidate if candidate.is_absolute() else (repo_dir / candidate).resolve()
    else:
        git_dir = git_entry

    head_file = git_dir / "HEAD"
    if not head_file.is_file():
        return None

    try:
        head_content = head_file.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return None

    if not head_content:
        return None

    if head_content.startswith("ref:"):
        ref_name = head_content.split(":", 1)[1].strip()
        ref_file = git_dir / ref_name
        if ref_file.is_file():
            try:
                sha = ref_file.read_text(encoding="utf-8", errors="ignore").strip()
                return sha or None
            except OSError:
                return None

        packed_refs = git_dir / "packed-refs"
        if packed_refs.is_file():
            try:
                for line in packed_refs.read_text(encoding="utf-8", errors="ignore").splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "^")):
                        continue
                    parts = stripped.split(" ", 1)
                    if len(parts) == 2 and parts[1].strip() == ref_name:
                        return parts[0].strip() or None
            except OSError:
                return None
        return None

    return head_content


def get_project_git_head(repo_root: Path = REPO_ROOT) -> str | None:
    """Run git rev-parse HEAD for this project repository."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return out.strip() or None
    except Exception:
        return None


def is_project_git_dirty(repo_root: Path = REPO_ROOT) -> bool:
    """Return True if git status --porcelain in this project shows uncommitted changes."""
    try:
        out = subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return bool(out.strip())
    except Exception:
        return False


def get_project_git_tag(repo_root: Path = REPO_ROOT) -> str | None:
    """Return the exact git tag pointing at HEAD if present, otherwise None."""
    try:
        out = subprocess.check_output(
            ["git", "describe", "--tags", "--exact-match"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return out.strip() or None
    except Exception:
        return None


def _format_warning_row(repo_name: str, repo_dir: Path, warning: Any) -> dict[str, str | int]:
    """Convert a ScanWarning into a normalized warnings.csv row (repo, file, error_type, line)."""
    raw_file = str(getattr(warning, "file_path", ""))
    try:
        rel_file = Path(raw_file).resolve().relative_to(repo_dir.resolve()).as_posix()
    except (OSError, ValueError):
        rel_file = Path(raw_file).as_posix() if raw_file else ""

    msg = str(getattr(warning, "message", ""))
    msg_lower = msg.lower()
    if msg.startswith("Syntax error"):
        error_type = "SyntaxError"
    elif msg.startswith("Failed to read file"):
        error_type = (
            "UnicodeDecodeError"
            if ("decode" in msg_lower or "codec" in msg_lower)
            else "ReadError"
        )
    elif "toml" in msg_lower:
        error_type = "TOMLDecodeError"
    else:
        error_type = msg.split(":", 1)[0].strip() or "ScanWarning"

    line_no = getattr(warning, "line_number", None)
    return {
        "repo": repo_name,
        "file": rel_file,
        "error_type": error_type,
        "line": line_no if line_no is not None else "",
    }


def _enum_str(val: Any) -> str:
    return val.value if hasattr(val, "value") else str(val)


def scan_single_repo_full(
    repo_name: str, repo_dir: Path
) -> tuple[list[dict[str, str | int]], dict[str, str | int | float], list[dict[str, str | int]]]:
    """
    Perform static analysis across a single repository directory.
    Returns (findings_rows, summary_row, warning_rows).
    Never executes or imports repository code.
    """
    start = time.perf_counter()
    adapter = PythonLanguageAdapter()
    findings_rows: list[dict[str, str | int]] = []
    file_count = 0
    python_file_count = 0

    def _to_row(f: Any) -> dict[str, str | int]:
        path_kind = classify_path_kind(f.file_path)
        evidence_clean = " ".join(f.evidence.strip().splitlines())
        return {
            "repo": repo_name,
            "file": f.file_path,
            "line": f.line_number,
            "algorithm": f.algorithm,
            "risk_class": _enum_str(f.risk_class),
            "confidence": _enum_str(f.confidence),
            "operation": _enum_str(f.operation),
            "evidence": evidence_clean,
            "path_kind": path_kind,
        }

    # 1. Walk repository safely with resource limits
    for file_path in walk_directory(repo_dir):
        file_count += 1
        lang = detect_language(file_path)
        if lang == SupportedLanguage.PYTHON:
            python_file_count += 1
            extracted = adapter.extract_crypto_operations(file_path, relative_to=repo_dir)
            for f in extracted:
                findings_rows.append(_to_row(f))

    # 2. Static dependency manifest analysis
    dep_findings = adapter.analyze_dependencies(repo_dir)
    for f in dep_findings:
        findings_rows.append(_to_row(f))

    elapsed = round(time.perf_counter() - start, 4)

    # Deterministic sort by repo, file, line, algorithm
    findings_rows.sort(
        key=lambda r: (str(r["repo"]), str(r["file"]), int(r["line"]), str(r["algorithm"]))
    )

    warning_rows = [_format_warning_row(repo_name, repo_dir, w) for w in adapter.warnings]
    warning_rows.sort(
        key=lambda r: (str(r["repo"]), str(r["file"]), str(r["line"]), str(r["error_type"]))
    )

    risk_counts = Counter(str(r["risk_class"]) for r in findings_rows)
    conf_counts = Counter(str(r["confidence"]) for r in findings_rows)
    path_counts = Counter(str(r["path_kind"]) for r in findings_rows)

    summary_row: dict[str, str | int | float] = {
        "repo": repo_name,
        "file_count": file_count,
        "python_file_count": python_file_count,
        "total_findings": len(findings_rows),
        "quantum_vulnerable": risk_counts.get(RiskClass.QUANTUM_VULNERABLE.value, 0),
        "classical_weak": risk_counts.get(RiskClass.CLASSICAL_WEAK.value, 0),
        "quantum_reduced_margin": risk_counts.get(RiskClass.QUANTUM_REDUCED_MARGIN.value, 0),
        "no_known_quantum_risk": risk_counts.get(RiskClass.NO_KNOWN_QUANTUM_RISK.value, 0),
        "unknown": risk_counts.get(RiskClass.UNKNOWN.value, 0),
        "confirmed": conf_counts.get(Confidence.CONFIRMED.value, 0),
        "potential": conf_counts.get(Confidence.POTENTIAL.value, 0),
        "confidence_unknown": conf_counts.get(Confidence.UNKNOWN.value, 0),
        "production": path_counts.get("production", 0),
        "test": path_counts.get("test", 0),
        "example": path_counts.get("example", 0),
        "vendored": path_counts.get("vendored", 0),
        "runtime_seconds": elapsed,
        "parse_warnings": len(adapter.warnings),
    }

    return findings_rows, summary_row, warning_rows


def scan_single_repo_with_metrics(
    repo_name: str, repo_dir: Path
) -> tuple[list[dict[str, str | int]], dict[str, str | int | float]]:
    """Backwards-compatible helper returning (findings_rows, summary_row)."""
    findings_rows, summary_row, _ = scan_single_repo_full(repo_name, repo_dir)
    return findings_rows, summary_row


def scan_single_repo(repo_name: str, repo_dir: Path) -> list[dict[str, str | int]]:
    """Backwards-compatible helper returning only the findings list for a single repo."""
    findings_rows, _ = scan_single_repo_with_metrics(repo_name, repo_dir)
    return findings_rows


def write_csv_reports(
    all_findings: list[dict[str, str | int]],
    output_dir: Path,
    summary_rows: list[dict[str, str | int | float]] | None = None,
) -> tuple[Path, Path]:
    """
    Write findings.csv and summary.csv into output_dir.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    findings_csv = output_dir / "findings.csv"
    summary_csv = output_dir / "summary.csv"

    with findings_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FINDINGS_FIELDNAMES)
        writer.writeheader()
        writer.writerows(all_findings)

    if summary_rows is None:
        repo_groups: dict[str, list[dict[str, str | int]]] = {}
        for row in all_findings:
            repo_groups.setdefault(str(row["repo"]), []).append(row)
        computed_summary: list[dict[str, str | int | float]] = []
        for r_name, items in sorted(repo_groups.items()):
            risk_counts = Counter(str(r["risk_class"]) for r in items)
            conf_counts = Counter(str(r["confidence"]) for r in items)
            path_counts = Counter(str(r["path_kind"]) for r in items)
            computed_summary.append(
                {
                    "repo": r_name,
                    "file_count": len({str(r["file"]) for r in items}),
                    "python_file_count": len({str(r["file"]) for r in items if str(r["file"]).endswith(".py")}),
                    "total_findings": len(items),
                    "quantum_vulnerable": risk_counts.get(RiskClass.QUANTUM_VULNERABLE.value, 0),
                    "classical_weak": risk_counts.get(RiskClass.CLASSICAL_WEAK.value, 0),
                    "quantum_reduced_margin": risk_counts.get(RiskClass.QUANTUM_REDUCED_MARGIN.value, 0),
                    "no_known_quantum_risk": risk_counts.get(RiskClass.NO_KNOWN_QUANTUM_RISK.value, 0),
                    "unknown": risk_counts.get(RiskClass.UNKNOWN.value, 0),
                    "confirmed": conf_counts.get(Confidence.CONFIRMED.value, 0),
                    "potential": conf_counts.get(Confidence.POTENTIAL.value, 0),
                    "confidence_unknown": conf_counts.get(Confidence.UNKNOWN.value, 0),
                    "production": path_counts.get("production", 0),
                    "test": path_counts.get("test", 0),
                    "example": path_counts.get("example", 0),
                    "vendored": path_counts.get("vendored", 0),
                    "runtime_seconds": 0.0,
                    "parse_warnings": 0,
                }
            )
    else:
        computed_summary = sorted(summary_rows, key=lambda r: str(r["repo"]))

    with summary_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=SUMMARY_FIELDNAMES)
        writer.writeheader()
        writer.writerows(computed_summary)

    return findings_csv, summary_csv


def write_outputs(
    all_findings: list[dict[str, str | int]],
    summary_rows: list[dict[str, str | int | float]],
    repo_metadata: list[dict[str, str | None]],
    output_dir: Path,
    warning_rows: list[dict[str, str | int]] | None = None,
    input_folder: str | None = None,
    project_dirty: bool | None = None,
) -> tuple[Path, Path, Path, Path]:
    """
    Write findings.csv, summary.csv, warnings.csv, and run_info.json into output_dir.
    """
    findings_csv, summary_csv = write_csv_reports(
        all_findings=all_findings,
        output_dir=output_dir,
        summary_rows=summary_rows,
    )

    warnings_csv = output_dir / "warnings.csv"
    with warnings_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=WARNINGS_FIELDNAMES)
        writer.writeheader()
        writer.writerows(warning_rows or [])

    run_info_json = output_dir / "run_info.json"
    dirty = is_project_git_dirty() if project_dirty is None else project_dirty
    run_info = {
        "scanner_version": SCANNER_VERSION,
        "scanner_tag": get_project_git_tag(),
        "project_commit": get_project_git_head(),
        "project_dirty": dirty,
        "input_folder": input_folder,
        "date": datetime.now(timezone.utc).isoformat(),
        "repos": repo_metadata,
    }
    run_info_json.write_text(json.dumps(run_info, indent=2) + "\n", encoding="utf-8")

    return findings_csv, summary_csv, warnings_csv, run_info_json


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static repository validation: analyze repositories and export CSV/JSON reports."
    )
    parser.add_argument(
        "repos_dir",
        nargs="?",
        default=DEFAULT_CORPUS_DIR,
        help=f"Path to folder of cloned repositories (defaults to {DEFAULT_CORPUS_DIR})",
    )
    parser.add_argument(
        "output_pos",
        nargs="?",
        default=None,
        help="Optional positional output folder (defaults to results/)",
    )
    parser.add_argument(
        "--out",
        "--output-dir",
        "-o",
        dest="output_dir",
        default=None,
        help="Output folder for findings.csv, summary.csv, warnings.csv, and run_info.json (defaults to results)",
    )
    args = parser.parse_args()

    target_dir = Path(args.repos_dir)
    out_dir = Path(args.output_dir or args.output_pos or "results")

    try:
        repos = discover_repos(target_dir)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    dirty = is_project_git_dirty()
    if dirty:
        print(
            "WARNING: working tree is dirty (uncommitted changes); recorded commit may not match disk."
        )

    print(f"Scanner version: {SCANNER_VERSION}")
    print(f"Discovered {len(repos)} repository folder(s) in {target_dir.resolve()}:")
    for name, path in repos:
        print(f"  - {name} ({path})")

    all_findings: list[dict[str, str | int]] = []
    summary_rows: list[dict[str, str | int | float]] = []
    all_warnings: list[dict[str, str | int]] = []
    repo_metadata: list[dict[str, str | None]] = []

    for name, path in repos:
        print(f"\nScanning repository '{name}' statically...")
        findings, summary_row, warning_rows = scan_single_repo_full(name, path)
        commit_hash = read_repo_commit_from_git_dir(path)
        print(
            f"  Files: {summary_row['file_count']} ({summary_row['python_file_count']} Python), "
            f"Findings: {summary_row['total_findings']}, "
            f"Warnings: {summary_row['parse_warnings']}, "
            f"Runtime: {summary_row['runtime_seconds']}s"
        )
        all_findings.extend(findings)
        summary_rows.append(summary_row)
        all_warnings.extend(warning_rows)
        repo_metadata.append(
            {
                "name": name,
                "path": str(path),
                "commit": commit_hash,
            }
        )

    findings_file, summary_file, warnings_file, run_info_file = write_outputs(
        all_findings=all_findings,
        summary_rows=summary_rows,
        repo_metadata=repo_metadata,
        output_dir=out_dir,
        warning_rows=all_warnings,
        input_folder=str(target_dir.resolve()),
        project_dirty=dirty,
    )
    print("\nGenerated Reports:")
    print(f"  Findings: {findings_file.resolve()} ({len(all_findings)} rows)")
    print(f"  Summary:  {summary_file.resolve()}")
    print(f"  Warnings: {warnings_file.resolve()} ({len(all_warnings)} rows)")
    print(f"  Run info: {run_info_file.resolve()}")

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

        print("\nFindings by Confidence:")
        conf_counts = Counter(str(r["confidence"]) for r in all_findings)
        for cf in ["confirmed", "potential", "unknown"]:
            print(f"  {cf:<24}: {conf_counts.get(cf, 0):>4}")

        print("\nFindings by Path Kind:")
        path_counts = Counter(str(r["path_kind"]) for r in all_findings)
        for pk in ["production", "test", "example", "vendored"]:
            print(f"  {pk:<24}: {path_counts.get(pk, 0):>4}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
