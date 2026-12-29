"""
Deterministic file path heuristic classifier for source code repositories.

Classifies source code file paths into:
- 'production'
- 'test'
- 'example'
- 'vendored'
"""
from __future__ import annotations

from pathlib import Path


VENDORED_DIR_INDICATORS: frozenset[str] = frozenset({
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
})

TEST_DIR_INDICATORS: frozenset[str] = frozenset({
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
    "dummyserver",
    "bench",
    "benchmarks",
})

EXAMPLE_DIR_INDICATORS: frozenset[str] = frozenset({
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
})


def classify_path_kind(rel_path: str | Path) -> str:
    """
    Classify a repository-relative file path into 'production', 'test', 'example', or 'vendored'.

    Classification is deterministic and purely heuristic based on path components and file naming.
    """
    path_obj = Path(rel_path)
    parts_lower = [p.lower() for p in path_obj.parts]
    filename_lower = path_obj.name.lower()

    # 1. Vendored heuristics
    if any(p in VENDORED_DIR_INDICATORS for p in parts_lower[:-1]):
        return "vendored"

    # 2. Test / benchmark / test-server heuristics
    if any(p in TEST_DIR_INDICATORS or p.startswith("benchmark") for p in parts_lower[:-1]):
        return "test"
    if (
        filename_lower.startswith(("test_", "benchmark"))
        or filename_lower.endswith(("_test.py", "_tests.py"))
        or filename_lower in {"test.py", "tests.py", "conftest.py", "speed.py"}
    ):
        return "test"

    # 3. Example heuristics
    if any(p in EXAMPLE_DIR_INDICATORS for p in parts_lower[:-1]):
        return "example"
    if (
        filename_lower.startswith(("example_", "demo_", "sample_"))
        or filename_lower.endswith(("_example.py", "_demo.py", "_sample.py"))
    ):
        return "example"

    # 4. Default to production code
    return "production"
