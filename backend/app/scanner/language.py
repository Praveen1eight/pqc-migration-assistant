"""
Language detection utility based on file extensions.

Supports Python, Java, JavaScript, and TypeScript per Agents.md specification.
"""
from __future__ import annotations

from pathlib import Path
from typing import Final

from app.models.finding import SupportedLanguage

# File extension to SupportedLanguage enum mapping
EXTENSION_LANGUAGE_MAP: Final[dict[str, SupportedLanguage]] = {
    # Python
    ".py": SupportedLanguage.PYTHON,
    ".pyi": SupportedLanguage.PYTHON,
    ".pyw": SupportedLanguage.PYTHON,
    # Java
    ".java": SupportedLanguage.JAVA,
    # JavaScript
    ".js": SupportedLanguage.JAVASCRIPT,
    ".jsx": SupportedLanguage.JAVASCRIPT,
    ".mjs": SupportedLanguage.JAVASCRIPT,
    ".cjs": SupportedLanguage.JAVASCRIPT,
    # TypeScript
    ".ts": SupportedLanguage.TYPESCRIPT,
    ".tsx": SupportedLanguage.TYPESCRIPT,
    ".mts": SupportedLanguage.TYPESCRIPT,
    ".cts": SupportedLanguage.TYPESCRIPT,
}


def detect_language(file_path: Path | str) -> SupportedLanguage | None:
    """
    Detect programming language by file extension.

    Returns SupportedLanguage enum member (PYTHON, JAVA, JAVASCRIPT, TYPESCRIPT),
    or None if unrecognized / other.
    """
    path = Path(file_path)
    ext = path.suffix.lower()
    return EXTENSION_LANGUAGE_MAP.get(ext)
