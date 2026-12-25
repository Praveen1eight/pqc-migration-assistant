"""Tests validating the GitHub Actions CI workflow and CI portability."""
from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def test_ci_workflow_exists_and_is_configured() -> None:
    """Verify .github/workflows/ci.yml exists with required jobs, pinned runtimes, and no secrets."""
    assert CI_WORKFLOW_PATH.is_file(), f"Missing CI workflow: {CI_WORKFLOW_PATH}"
    content = CI_WORKFLOW_PATH.read_text(encoding="utf-8")

    # Triggers on push and pull_request
    assert re.search(r"(?m)^\s*push\s*:", content), "CI workflow must trigger on push"
    assert re.search(r"(?m)^\s*pull_request\s*:", content), (
        "CI workflow must trigger on pull_request"
    )

    # No secrets referenced
    assert "secrets." not in content, "CI workflow must not use secrets"

    # Pinned Python and Node versions matching the project
    assert re.search(r'python-version\s*:\s*["\']3\.13["\']', content), (
        "CI workflow must pin Python 3.13"
    )
    assert re.search(r'node-version\s*:\s*["\']22["\']', content), (
        "CI workflow must pin Node 22"
    )

    # Backend install and pytest execution (without optional AI deps)
    assert "./backend[dev]" in content or '".[dev]"' in content
    assert "[ai]" not in content
    assert "pytest" in content

    # Frontend install, lint, and build
    assert "npm ci" in content
    assert "npm run lint" in content
    assert "npm run build" in content


def test_tests_do_not_depend_on_windows_paths_or_corpus() -> None:
    """Verify no test file depends on local Windows C:\\ paths or external scan corpus."""
    tests_dir = REPO_ROOT / "tests"
    for path in sorted(tests_dir.glob("*.py")):
        if path.name == "test_ci_workflow.py":
            continue
        text = path.read_text(encoding="utf-8")
        assert "scan-corpus" not in text, f"{path.name} references scan-corpus"
        assert "scan_corpus" not in text, f"{path.name} references scan_corpus"
        assert "scan-results" not in text, f"{path.name} references scan-results"
        assert not re.search(r"C:\\\\", text), f"{path.name} contains a Windows C:\\ path"
