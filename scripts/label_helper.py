#!/usr/bin/env python3
"""
scripts/label_helper.py — Interactive manual labeling helper for production findings.

Reads labeling_production.csv (auto-discovered in the project or C:\\Users\\Prave\\scan-results),
selects 30 random rows with a fixed seed, prints each finding with 5 lines of plain-text
source context above and below the flagged line from C:\\Users\\Prave\\scan-corpus (never
importing or executing target files), prompts neutrally for usage_correct, class_reasonable
(y/n/unsure), and notes, and saves progress after every row to labeling_done.csv next to
the input file so sessions can resume where they stopped.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import csv
from pathlib import Path, PurePosixPath
import random
import sys
from typing import TextIO

DEFAULT_CORPUS_DIR = Path(r"C:\Users\Prave\scan-corpus")
DEFAULT_SCAN_RESULTS_DIR = Path(r"C:\Users\Prave\scan-results")
DEFAULT_SAMPLE_SIZE = 30
DEFAULT_SEED = 42
DEFAULT_CONTEXT_LINES = 5

_LABEL_MAP: dict[str, str] = {
    "y": "1",
    "yes": "1",
    "1": "1",
    "n": "0",
    "no": "0",
    "0": "0",
    "u": "unsure",
    "unsure": "unsure",
}


class QuitSession(Exception):
    """Raised when the reviewer chooses to quit and resume later."""


def find_labeling_csv(
    explicit_path: Path | None = None,
    search_roots: Sequence[Path] | None = None,
) -> Path | None:
    """Locate labeling_production.csv from an explicit path or default project/results locations."""
    if explicit_path is not None:
        return explicit_path if explicit_path.is_file() else None

    roots = list(
        search_roots
        if search_roots is not None
        else [
            Path.cwd(),
            Path(__file__).resolve().parent.parent,
            DEFAULT_SCAN_RESULTS_DIR,
        ]
    )

    seen: set[Path] = set()
    for root in roots:
        for candidate in (
            root / "labeling_production.csv",
            root / "results" / "labeling_production.csv",
        ):
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                if candidate.is_file():
                    return candidate

        if root.is_dir():
            for candidate in sorted(root.rglob("labeling_production.csv")):
                resolved = candidate.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    if candidate.is_file():
                        return candidate

    return None


def select_rows(
    rows: Sequence[dict[str, str]],
    *,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    seed: int = DEFAULT_SEED,
) -> list[dict[str, str]]:
    """Deterministically select up to sample_size random rows using a fixed seed."""
    if not rows or sample_size <= 0:
        return []
    count = min(sample_size, len(rows))
    rng = random.Random(seed)
    return [dict(row) for row in rng.sample(list(rows), count)]


def read_code_context(
    corpus_dir: Path,
    repo: str,
    rel_file: str,
    line_number: int,
    *,
    context: int = DEFAULT_CONTEXT_LINES,
) -> list[tuple[int, str]]:
    """
    Read plain-text source lines around line_number (context lines above and below).

    Never imports or executes scanned files; enforces path containment inside corpus_dir.
    """
    corpus_root = corpus_dir.resolve()
    rel_parts = [p for p in PurePosixPath(rel_file.replace("\\", "/")).parts if p not in ("", ".")]
    target = (corpus_root / repo / Path(*rel_parts)).resolve()

    try:
        target.relative_to(corpus_root)
    except ValueError as exc:
        raise ValueError(f"Refusing path outside corpus directory: {rel_file}") from exc

    text = target.read_text(encoding="utf-8", errors="replace")
    all_lines = text.splitlines()
    if not all_lines:
        return []

    start_line = max(1, line_number - context)
    end_line = min(len(all_lines), line_number + context)
    return [(idx, all_lines[idx - 1]) for idx in range(start_line, end_line + 1)]


def _row_key(row: dict[str, str]) -> tuple[str, ...]:
    return (
        row.get("repo", ""),
        row.get("file", ""),
        str(row.get("line", "")),
        row.get("algorithm", ""),
        row.get("operation", ""),
        row.get("evidence", ""),
    )


def _read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = [dict(r) for r in reader]
    return fieldnames, rows


def _write_csv(path: Path, fieldnames: Sequence[str], rows: Sequence[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(fieldnames), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        f.flush()


def _prompt_label(
    field_label: str,
    input_fn: Callable[[str], str],
    output: TextIO,
) -> str:
    while True:
        try:
            raw = input_fn(f"{field_label} (y/n/unsure, or q to quit): ")
        except (EOFError, KeyboardInterrupt) as exc:
            raise QuitSession from exc
        cleaned = raw.strip().lower()
        if cleaned in ("q", "quit"):
            raise QuitSession
        if cleaned in _LABEL_MAP:
            return _LABEL_MAP[cleaned]
        print("Please enter y, n, unsure, or q to quit.", file=output)


def _prompt_note(input_fn: Callable[[str], str]) -> str:
    try:
        raw = input_fn("note (optional): ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise QuitSession from exc
    return raw.strip()


def run_labeling_session(
    *,
    input_csv: Path,
    corpus_dir: Path = DEFAULT_CORPUS_DIR,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    seed: int = DEFAULT_SEED,
    context_lines: int = DEFAULT_CONTEXT_LINES,
    input_fn: Callable[[str], str] = input,
    output: TextIO = sys.stdout,
) -> Path:
    """
    Run an interactive labeling session, saving each labeled row immediately to
    labeling_done.csv next to input_csv and resuming past already-saved rows.
    """
    input_fields, all_rows = _read_csv(input_csv)
    selected = select_rows(all_rows, sample_size=sample_size, seed=seed)

    fieldnames = list(input_fields)
    for required_col in ("usage_correct", "class_reasonable", "notes"):
        if required_col not in fieldnames:
            fieldnames.append(required_col)

    done_csv = input_csv.parent / "labeling_done.csv"
    done_rows: list[dict[str, str]] = []
    done_keys: set[tuple[str, ...]] = set()
    if done_csv.is_file():
        _, existing_done = _read_csv(done_csv)
        for row in existing_done:
            if row.get("usage_correct", "").strip() and row.get("class_reasonable", "").strip():
                done_rows.append(row)
                done_keys.add(_row_key(row))

    total = len(selected)
    remaining = total - sum(1 for r in selected if _row_key(r) in done_keys)
    print(
        f"Loaded {total} sampled rows from {input_csv}. "
        f"Already saved: {total - remaining}. Remaining: {remaining}.",
        file=output,
    )
    print(f"Saving progress after every row to: {done_csv}", file=output)

    for idx, row in enumerate(selected, start=1):
        key = _row_key(row)
        if key in done_keys:
            continue

        repo = row.get("repo", "")
        rel_file = row.get("file", "")
        line_str = row.get("line", "")
        line_num = int(line_str) if str(line_str).isdigit() else 1

        print("\n" + "=" * 72, file=output)
        print(f"[{idx}/{total}]", file=output)
        print(f"repo      : {repo}", file=output)
        print(f"file      : {rel_file} (line {line_num})", file=output)
        print(f"algorithm : {row.get('algorithm', '')}", file=output)
        print(f"operation : {row.get('operation', '')}", file=output)
        print(f"risk_class: {row.get('risk_class', '')}", file=output)
        print("-" * 72, file=output)

        try:
            ctx = read_code_context(
                corpus_dir, repo, rel_file, line_num, context=context_lines
            )
        except (OSError, ValueError) as exc:
            print(f"[Could not read source file: {exc}]", file=output)
        else:
            if not ctx:
                print("[Source file is empty]", file=output)
            for num, text in ctx:
                marker = ">>>" if num == line_num else "   "
                print(f"{marker} {num:5d} | {text}", file=output)

        print("-" * 72, file=output)
        try:
            usage_correct = _prompt_label("usage_correct", input_fn, output)
            class_reasonable = _prompt_label("class_reasonable", input_fn, output)
            note = _prompt_note(input_fn)
        except QuitSession:
            print(f"\nStopped. Saved {len(done_rows)} labeled row(s) to {done_csv}.", file=output)
            return done_csv

        labeled_row = dict(row)
        labeled_row["usage_correct"] = usage_correct
        labeled_row["class_reasonable"] = class_reasonable
        labeled_row["notes"] = note
        done_rows.append(labeled_row)
        done_keys.add(key)
        _write_csv(done_csv, fieldnames, done_rows)

    print(f"\nAll {total} sampled rows saved to {done_csv}.", file=output)
    return done_csv


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Interactive CLI helper to label 30 sampled production findings."
    )
    parser.add_argument(
        "--input",
        "-i",
        type=Path,
        default=None,
        help="Path to labeling_production.csv (auto-discovered if omitted).",
    )
    parser.add_argument(
        "--corpus",
        "-c",
        type=Path,
        default=DEFAULT_CORPUS_DIR,
        help=f"Path to source corpus directory (default: {DEFAULT_CORPUS_DIR}).",
    )
    parser.add_argument(
        "--sample-size",
        "-n",
        type=int,
        default=DEFAULT_SAMPLE_SIZE,
        help=f"Number of random rows to sample (default: {DEFAULT_SAMPLE_SIZE}).",
    )
    parser.add_argument(
        "--seed",
        "-s",
        type=int,
        default=DEFAULT_SEED,
        help=f"Fixed random seed (default: {DEFAULT_SEED}).",
    )
    args = parser.parse_args()

    input_csv = find_labeling_csv(explicit_path=args.input)
    if input_csv is None:
        print(
            "Error: Could not find labeling_production.csv in the project or C:\\Users\\Prave\\scan-results.",
            file=sys.stderr,
        )
        return 1

    run_labeling_session(
        input_csv=input_csv,
        corpus_dir=args.corpus,
        sample_size=args.sample_size,
        seed=args.seed,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
