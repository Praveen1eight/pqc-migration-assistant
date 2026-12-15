"""Compute validation metrics from labeled scanner output (standard library only).

Usage:
  python scripts/analyze_validation.py precision results/labeling_production.csv
  python scripts/analyze_validation.py prevalence results/findings.csv results/summary.csv

precision  : needs columns risk_class, confidence, usage_correct, class_reasonable, notes.
             Rows whose notes contain "path_kind wrong" are excluded.
prevalence : counts repositories (not findings) with at least one production code finding.
             Dependency findings are never counted as code findings.
"""
import csv
import math
import sys
from collections import defaultdict


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - m) / d, (c + m) / d


def read_rows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def is_label(v):
    return (v or "").strip() in ("0", "1")


def pct(x):
    return f"{100 * x:.1f}%"


def table(title, groups):
    print(f"\n### {title}\n")
    print("| group | n | usage correct | precision | 95% CI | class reasonable |")
    print("|---|---|---|---|---|---|")
    for name in sorted(groups):
        g = groups[name]
        n = len(g)
        k = sum(1 for r in g if r["usage_correct"].strip() == "1")
        lo, hi = wilson(k, n)
        cr = [r for r in g if is_label(r.get("class_reasonable"))]
        crk = sum(1 for r in cr if r["class_reasonable"].strip() == "1")
        cr_txt = f"{crk}/{len(cr)}" if cr else "n/a"
        print(f"| {name} | {n} | {k} | {pct(k / n)} | {pct(lo)} to {pct(hi)} | {cr_txt} |")


def precision(path):
    rows = read_rows(path)
    labeled = [r for r in rows if is_label(r.get("usage_correct"))]
    unlabeled = len(rows) - len(labeled)
    kept = [r for r in labeled if "path_kind wrong" not in (r.get("notes") or "").lower()]
    print(f"Rows: {len(rows)}, labeled: {len(labeled)}, unlabeled: {unlabeled}, "
          f"excluded (path_kind wrong): {len(labeled) - len(kept)}, analysed: {len(kept)}")
    if unlabeled:
        print("WARNING: unlabeled rows are ignored; finish labeling before quoting numbers.")
    by_class, by_conf, by_op = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in kept:
        by_class[r["risk_class"]].append(r)
        by_conf[r["confidence"]].append(r)
        by_op[r["operation"]].append(r)
    table("Overall", {"all": kept})
    table("By risk class", by_class)
    table("By confidence", by_conf)
    table("By operation", by_op)
    print("\nNote: groups with n < 20 have wide intervals; say so when reporting.")
    print("Precision here = share of findings where usage_correct = 1.")


def prevalence(findings_path, summary_path=None):
    rows = read_rows(findings_path)
    code = [r for r in rows if r["path_kind"] == "production" and r["operation"] != "dependency"]
    repos_all = {r["repo"] for r in rows}
    if summary_path:
        repos_all |= {r["repo"] for r in read_rows(summary_path)}
    total = len(repos_all)
    by_class, by_algo = defaultdict(set), defaultdict(set)
    for r in code:
        by_class[r["risk_class"]].add(r["repo"])
        by_algo[r["algorithm"]].add(r["repo"])
    print(f"Repositories: {total}; production code findings: {len(code)} "
          f"(dependency and non-production findings excluded)")
    print("\n### Repositories with at least one production finding, by risk class\n")
    print("| risk class | repos | share | 95% CI |")
    print("|---|---|---|---|")
    for k in sorted(by_class):
        n = len(by_class[k])
        lo, hi = wilson(n, total)
        print(f"| {k} | {n}/{total} | {pct(n / total)} | {pct(lo)} to {pct(hi)} |")
    print("\n### Repositories by algorithm (top 15)\n")
    print("| algorithm | repos |")
    print("|---|---|")
    for k, v in sorted(by_algo.items(), key=lambda kv: -len(kv[1]))[:15]:
        print(f"| {k} | {len(v)}/{total} |")
    print("\nCaveat: the corpus is a hand-picked convenience sample of crypto-heavy libraries; "
          "do not generalise to all Python.")


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("precision", "prevalence"):
        print(__doc__)
        sys.exit(1)
    if sys.argv[1] == "precision":
        precision(sys.argv[2])
    else:
        prevalence(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)


if __name__ == "__main__":
    main()
