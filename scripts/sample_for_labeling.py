#!/usr/bin/env python3
"""
scripts/sample_for_labeling.py — Stratified random sampling for manual validation.

Reads results/findings.csv, draws a stratified random sample partitioned by
(risk_class, confidence), and writes results/labeling.csv with empty columns
'true_positive' and 'notes' for manual security reviewer assessment.

Deterministic with a configurable random seed. Zero external dependencies.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import csv
from pathlib import Path
import random
import sys


def draw_stratified_sample(
    rows: list[dict[str, str]],
    target_sample_size: int,
    seed: int = 42,
    per_stratum: int | None = None,
) -> list[dict[str, str]]:
    """
    Draw a stratified sample partitioned by (risk_class, confidence).

    If per_stratum is set, samples min(per_stratum, len(stratum)) from each stratum.
    Otherwise, allocates target_sample_size proportionally across strata with a minimum
    guarantee of 1 item per non-empty stratum.
    """
    if not rows:
        return []

    rng = random.Random(seed)

    # Group rows by stratum
    strata: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        key = (row.get("risk_class", "unknown"), row.get("confidence", "unknown"))
        strata[key].append(row)

    sampled: list[dict[str, str]] = []

    if per_stratum is not None and per_stratum > 0:
        for key in sorted(strata.keys()):
            items = list(strata[key])
            k = min(len(items), per_stratum)
            sampled.extend(rng.sample(items, k))
    else:
        # If total population is less than or equal to target sample size, take all
        if len(rows) <= target_sample_size:
            sampled = list(rows)
        else:
            total_items = len(rows)
            # Proportional allocation with at least 1 sample per non-empty stratum
            allocations: dict[tuple[str, str], int] = {}
            remaining_quota = target_sample_size

            for key in sorted(strata.keys()):
                stratum_len = len(strata[key])
                # Proportional estimate
                prop = (stratum_len / total_items) * target_sample_size
                alloc = max(1, min(stratum_len, round(prop)))
                allocations[key] = alloc

            # Adjust if sum differs from target_sample_size
            curr_sum = sum(allocations.values())
            if curr_sum > target_sample_size:
                # Reduce from strata with largest allocations
                for key in sorted(strata.keys(), key=lambda k: allocations[k], reverse=True):
                    if curr_sum <= target_sample_size:
                        break
                    if allocations[key] > 1:
                        allocations[key] -= 1
                        curr_sum -= 1
            elif curr_sum < target_sample_size:
                # Add to strata that still have unallocated items
                for key in sorted(strata.keys(), key=lambda k: len(strata[k]) - allocations[k], reverse=True):
                    if curr_sum >= target_sample_size:
                        break
                    if allocations[key] < len(strata[key]):
                        allocations[key] += 1
                        curr_sum += 1

            for key in sorted(strata.keys()):
                items = list(strata[key])
                k = allocations[key]
                sampled.extend(rng.sample(items, k))

    # Sort deterministically for reproducible ordering in the CSV
    sampled.sort(
        key=lambda r: (
            r.get("repo", ""),
            r.get("file", ""),
            int(r.get("line", 0)) if str(r.get("line", "")).isdigit() else 0,
            r.get("algorithm", ""),
        )
    )
    return sampled


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Stratified sampling for ground-truth security evaluation."
    )
    parser.add_argument(
        "--input",
        "-i",
        default="results/findings.csv",
        help="Path to input findings.csv (defaults to results/findings.csv)",
    )
    parser.add_argument(
        "--output",
        "-o",
        default="results/labeling.csv",
        help="Path to output labeling.csv (defaults to results/labeling.csv)",
    )
    parser.add_argument(
        "--sample-size",
        "-n",
        type=int,
        default=None,
        help="Optional target total sample size (overrides --per-stratum if provided)",
    )
    parser.add_argument(
        "--per-stratum",
        "-k",
        type=int,
        default=15,
        help="Fixed sample count per (risk_class, confidence) stratum (defaults to 15)",
    )
    parser.add_argument(
        "--seed",
        "-s",
        type=int,
        default=42,
        help="Random seed for reproducible sampling (defaults to 42)",
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        print(
            f"Error: Input file does not exist: {input_path}\n"
            f"Please run 'python scripts/validate_repos.py' first.",
            file=sys.stderr,
        )
        return 1

    with input_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        input_fieldnames = list(reader.fieldnames or [])
        all_rows = list(reader)

    if not all_rows:
        print(f"Warning: {input_path} contains no findings to sample.", file=sys.stderr)
        return 0

    print(f"Read {len(all_rows)} finding(s) from {input_path}.")
    per_stratum = None if args.sample_size is not None else args.per_stratum
    target_size = args.sample_size if args.sample_size is not None else len(all_rows)
    sampled_rows = draw_stratified_sample(
        rows=all_rows,
        target_sample_size=target_size,
        seed=args.seed,
        per_stratum=per_stratum,
    )

    # Prepare labeling columns: preserve findings columns + true_positive and notes
    base_fields = input_fieldnames or [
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
    fieldnames = list(base_fields)
    for col in ("true_positive", "notes"):
        if col not in fieldnames:
            fieldnames.append(col)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in sampled_rows:
            labeling_row = {k: row.get(k, "") for k in fieldnames}
            labeling_row["true_positive"] = ""
            labeling_row["notes"] = ""
            writer.writerow(labeling_row)

    print(f"Wrote {len(sampled_rows)} sampled row(s) to {output_path.resolve()}.\n")

    # Stratum breakdown printout
    strata_counts: dict[tuple[str, str], int] = defaultdict(int)
    for r in sampled_rows:
        strata_counts[(r["risk_class"], r["confidence"])] += 1

    print("Sample Breakdown by Stratum (risk_class, confidence):")
    print("-" * 55)
    for (rc, conf), count in sorted(strata_counts.items()):
        print(f"  {rc:<26} {conf:<12} : {count:>4}")
    print("-" * 55)
    print(f"  Total Sampled{'':<26} : {len(sampled_rows):>4}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
