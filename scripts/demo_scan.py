#!/usr/bin/env python3
"""
CLI demonstration script for PQC Migration Assistant scanner.

Performs static-only analysis using directory walker and Python AST adapter.
Never executes or imports scanned repository code.
Outputs findings in tabular format along with counts grouped by risk class.
"""
from __future__ import annotations

import argparse
from collections import Counter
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


def run_demo_scan(target_dir: Path | str) -> tuple[list[FindingBase], int, int]:
    """
    Run static analysis on target_dir using walker and Python adapter.

    Returns:
        (findings, total_files_scanned, python_files_scanned)
    """
    root = Path(target_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Target path does not exist or is not a directory: {root}")

    adapter = PythonLanguageAdapter()
    all_findings: list[FindingBase] = []
    total_files = 0
    python_files = 0

    # 1. Walk directory safely and run AST analysis on Python files
    for file_path in walk_directory(root):
        total_files += 1
        lang = detect_language(file_path)
        if lang == SupportedLanguage.PYTHON:
            python_files += 1
            file_findings = adapter.extract_crypto_operations(file_path, relative_to=root)
            all_findings.extend(file_findings)

    # 2. Run static manifest dependency analysis
    dep_findings = adapter.analyze_dependencies(root)
    all_findings.extend(dep_findings)

    # Sort deterministically by (file_path, line_number)
    all_findings.sort(key=lambda f: (f.file_path, f.line_number))

    return all_findings, total_files, python_files


def format_table(findings: list[FindingBase]) -> str:
    """Format findings list as an aligned ASCII table."""
    headers = ["File", "Line", "Algorithm", "Risk Class", "Confidence", "Evidence"]

    rows: list[list[str]] = []
    for f in findings:
        risk_val = f.risk_class.value if hasattr(f.risk_class, "value") else str(f.risk_class)
        conf_val = f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence)
        evidence_clean = " ".join(f.evidence.strip().splitlines())
        rows.append(
            [
                f.file_path,
                str(f.line_number),
                f.algorithm,
                risk_val,
                conf_val,
                evidence_clean,
            ]
        )

    # Compute column widths
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if len(cell) > col_widths[i]:
                col_widths[i] = len(cell)

    # Build border and separator strings
    border = "+" + "+".join("-" * (w + 2) for w in col_widths) + "+"
    header_line = (
        "|"
        + "|".join(
            f" {headers[i]:<{col_widths[i]}} " if i != 1 else f" {headers[i]:>{col_widths[i]}} "
            for i in range(len(headers))
        )
        + "|"
    )

    lines = [border, header_line, border]
    for row in rows:
        line_parts = []
        for i, cell in enumerate(row):
            if i == 1:
                # Right-align line number
                line_parts.append(f" {cell:>{col_widths[i]}} ")
            else:
                line_parts.append(f" {cell:<{col_widths[i]}} ")
        lines.append("|" + "|".join(line_parts) + "|")
    lines.append(border)

    return "\n".join(lines)


def print_risk_summary(findings: list[FindingBase]) -> None:
    """Print count of findings grouped by risk class."""
    counts = Counter(
        (f.risk_class.value if hasattr(f.risk_class, "value") else str(f.risk_class))
        for f in findings
    )

    # Standard RiskClass ordering
    standard_classes = [
        RiskClass.QUANTUM_VULNERABLE.value,
        RiskClass.CLASSICAL_WEAK.value,
        RiskClass.QUANTUM_REDUCED_MARGIN.value,
        RiskClass.NO_KNOWN_QUANTUM_RISK.value,
        RiskClass.UNKNOWN.value,
    ]

    print("\nFindings by Risk Class:")
    print("-" * 34)
    for rc in standard_classes:
        count = counts.get(rc, 0)
        print(f"  {rc:<24}: {count:>4}")
    print("-" * 34)
    print(f"  {'Total findings':<24}: {len(findings):>4}\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static CLI scanner: inspect a directory for classical cryptography and quantum risk."
    )
    parser.add_argument(
        "folder_path",
        nargs="?",
        default="sample_repos/python_crypto",
        help="Path to folder to scan (defaults to sample_repos/python_crypto)",
    )
    args = parser.parse_args()

    target = Path(args.folder_path)
    if not target.exists():
        print(f"Error: Target path does not exist: {target}", file=sys.stderr)
        return 1
    if not target.is_dir():
        print(f"Error: Target path is not a directory: {target}", file=sys.stderr)
        return 1

    print(f"Scanning target directory: {target.resolve()}")
    try:
        findings, total_files, python_files = run_demo_scan(target)
    except Exception as exc:
        print(f"Scan failed with error: {exc}", file=sys.stderr)
        return 1

    print(f"Traversed {total_files} file(s) ({python_files} Python file(s) analyzed statically).\n")

    if not findings:
        print("No cryptographic operations or dependencies detected.")
    else:
        print(format_table(findings))
        print_risk_summary(findings)

    return 0


if __name__ == "__main__":
    sys.exit(main())
