"""Unit tests for file extension language detection."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.models.finding import SupportedLanguage
from app.scanner.language import detect_language


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("script.py", SupportedLanguage.PYTHON),
        ("module.pyi", SupportedLanguage.PYTHON),
        ("app.pyw", SupportedLanguage.PYTHON),
        ("Main.java", SupportedLanguage.JAVA),
        ("index.js", SupportedLanguage.JAVASCRIPT),
        ("component.jsx", SupportedLanguage.JAVASCRIPT),
        ("bundle.mjs", SupportedLanguage.JAVASCRIPT),
        ("legacy.cjs", SupportedLanguage.JAVASCRIPT),
        ("service.ts", SupportedLanguage.TYPESCRIPT),
        ("Page.tsx", SupportedLanguage.TYPESCRIPT),
        ("util.mts", SupportedLanguage.TYPESCRIPT),
        ("tool.cts", SupportedLanguage.TYPESCRIPT),
    ],
)
def test_detect_language_supported(filename: str, expected: SupportedLanguage):
    """Verify supported language detection for standard file extensions."""
    assert detect_language(filename) == expected
    assert detect_language(Path(filename)) == expected


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("UPPER.PY", SupportedLanguage.PYTHON),
        ("Service.JAVA", SupportedLanguage.JAVA),
        ("Main.TS", SupportedLanguage.TYPESCRIPT),
        ("App.TSX", SupportedLanguage.TYPESCRIPT),
        ("INDEX.JS", SupportedLanguage.JAVASCRIPT),
    ],
)
def test_detect_language_case_insensitivity(filename: str, expected: SupportedLanguage):
    """Verify extension check is case-insensitive."""
    assert detect_language(filename) == expected


@pytest.mark.parametrize(
    "filename",
    [
        "README.md",
        "data.json",
        "config.yaml",
        "styles.css",
        "Dockerfile",
        "license",
        "archive.zip",
        "binary.exe",
    ],
)
def test_detect_language_unsupported_or_other(filename: str):
    """Verify non-source files return None."""
    assert detect_language(filename) is None
