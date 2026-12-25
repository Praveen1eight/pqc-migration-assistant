"""Tests for scripts/label_helper.py using fake CSVs and fake source files in tmp_path."""
from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest


def _write_labeling_csv(path: Path, rows: list[dict[str, str]]) -> Path:
    fieldnames = [
        "repo",
        "file",
        "line",
        "algorithm",
        "risk_class",
        "confidence",
        "operation",
        "evidence",
        "path_kind",
        "usage_correct",
        "class_reasonable",
        "notes",
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


def _make_fake_rows(count: int) -> list[dict[str, str]]:
    return [
        {
            "repo": f"repo_{i % 3}",
            "file": f"pkg/mod_{i}.py",
            "line": str((i % 10) + 6),
            "algorithm": "RSA" if i % 2 == 0 else "SHA-1",
            "risk_class": "quantum_vulnerable" if i % 2 == 0 else "classical_weak",
            "confidence": "confirmed",
            "operation": "sign" if i % 2 == 0 else "hash",
            "evidence": f"call_{i}()",
            "path_kind": "production",
            "usage_correct": "",
            "class_reasonable": "",
            "notes": "",
        }
        for i in range(count)
    ]


def test_select_rows_fixed_seed_deterministic() -> None:
    from scripts.label_helper import select_rows

    rows = _make_fake_rows(50)
    pick_a = select_rows(rows, sample_size=30, seed=42)
    pick_b = select_rows(rows, sample_size=30, seed=42)
    pick_c = select_rows(rows, sample_size=30, seed=99)

    assert len(pick_a) == 30
    assert pick_a == pick_b
    assert pick_a != pick_c


def test_extract_code_context_five_lines_above_and_below(tmp_path: Path) -> None:
    from scripts.label_helper import read_code_context

    corpus = tmp_path / "corpus"
    src_file = corpus / "demo_repo" / "src" / "crypto.py"
    src_file.parent.mkdir(parents=True)
    lines = [f"line_{idx} = {idx}" for idx in range(1, 21)]
    src_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Middle line (line 10 -> lines 5..15)
    ctx = read_code_context(corpus, "demo_repo", "src/crypto.py", 10, context=5)
    assert [num for num, _ in ctx] == list(range(5, 16))
    assert ctx[5] == (10, "line_10 = 10")

    # Near top (line 2 -> lines 1..7)
    top_ctx = read_code_context(corpus, "demo_repo", "src/crypto.py", 2, context=5)
    assert [num for num, _ in top_ctx] == list(range(1, 8))

    # Near bottom (line 19 -> lines 14..20)
    bot_ctx = read_code_context(corpus, "demo_repo", "src/crypto.py", 19, context=5)
    assert [num for num, _ in bot_ctx] == list(range(14, 21))


def test_path_traversal_is_refused(tmp_path: Path) -> None:
    from scripts.label_helper import read_code_context

    corpus = tmp_path / "corpus"
    (corpus / "demo_repo").mkdir(parents=True)
    secret = tmp_path / "outside.txt"
    secret.write_text("SECRET_TEXT\n", encoding="utf-8")

    with pytest.raises(ValueError):
        read_code_context(corpus, "demo_repo", "../../outside.txt", 1, context=5)


def test_find_labeling_csv_resolution(tmp_path: Path) -> None:
    from scripts.label_helper import find_labeling_csv

    dir_a = tmp_path / "project"
    dir_b = tmp_path / "fake_results" / "v0.2.0"
    dir_a.mkdir()
    dir_b.mkdir(parents=True)
    target = dir_b / "labeling_production.csv"
    _write_labeling_csv(target, _make_fake_rows(2))

    found = find_labeling_csv(search_roots=[dir_a, tmp_path / "fake_results"])
    assert found == target


def test_interactive_session_saves_every_row_and_resumes(tmp_path: Path) -> None:
    from scripts.label_helper import run_labeling_session

    input_csv = _write_labeling_csv(tmp_path / "labeling_production.csv", _make_fake_rows(5))
    corpus = tmp_path / "corpus"
    for i in range(5):
        f = corpus / f"repo_{i % 3}" / "pkg" / f"mod_{i}.py"
        f.parent.mkdir(parents=True, exist_ok=True)
        code = "\n".join(f"x_{ln} = {ln}" for ln in range(1, 20))
        f.write_text(code + "\n", encoding="utf-8")

    # Session 1: label 2 rows, then quit on row 3
    answers_1 = iter([
        "y", "n", "false positive in comment",
        "unsure", "y", "",
        "q",
    ])
    out_1 = io.StringIO()
    done_path = run_labeling_session(
        input_csv=input_csv,
        corpus_dir=corpus,
        sample_size=5,
        seed=42,
        input_fn=lambda _prompt: next(answers_1),
        output=out_1,
    )

    assert done_path == tmp_path / "labeling_done.csv"
    assert done_path.exists()

    with done_path.open("r", encoding="utf-8", newline="") as f:
        saved_1 = list(csv.DictReader(f))
    assert len(saved_1) == 2
    assert saved_1[0]["usage_correct"] == "1"
    assert saved_1[0]["class_reasonable"] == "0"
    assert saved_1[0]["notes"] == "false positive in comment"
    assert saved_1[1]["usage_correct"] == "unsure"
    assert saved_1[1]["class_reasonable"] == "1"

    printed_1 = out_1.getvalue()
    assert "repo_" in printed_1
    assert "pkg/mod_" in printed_1
    assert "algorithm" in printed_1.lower()
    assert "operation" in printed_1.lower()
    assert "risk_class" in printed_1.lower()
    # Check 5 lines above and below are displayed
    assert "x_1 = 1" in printed_1 or "x_2 = 2" in printed_1

    # Session 2: resume from row 3 and finish remaining 3 rows
    answers_2 = iter([
        "n", "n", "note 3",
        "y", "y", "note 4",
        "y", "unsure", "note 5",
    ])
    out_2 = io.StringIO()
    run_labeling_session(
        input_csv=input_csv,
        corpus_dir=corpus,
        sample_size=5,
        seed=42,
        input_fn=lambda _prompt: next(answers_2),
        output=out_2,
    )

    with done_path.open("r", encoding="utf-8", newline="") as f:
        saved_2 = list(csv.DictReader(f))
    assert len(saved_2) == 5
    assert saved_2[2]["notes"] == "note 3"
    assert saved_2[3]["notes"] == "note 4"
    assert saved_2[4]["notes"] == "note 5"
    assert saved_2[4]["class_reasonable"] == "unsure"
    # Verify answers_2 was exhausted cleanly (exactly 3 rows prompted)
    with pytest.raises(StopIteration):
        next(answers_2)
