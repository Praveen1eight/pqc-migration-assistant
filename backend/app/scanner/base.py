"""
Base language adapter interface and adapter registry.

Defines the core contract from Agents.md:
    class LanguageAdapter:
        def detect_language(self, file_path): ...
        def extract_crypto_operations(self, file_path): ...
        def analyze_dependencies(self, project_path): ...
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from app.models.finding import FindingBase, SupportedLanguage


@dataclass(frozen=True)
class ScanWarning:
    """Warning recorded when static analysis encounters an issue without crashing."""

    file_path: str
    line_number: int | None
    message: str


class LanguageAdapter(ABC):
    """
    Abstract language adapter interface shared across all language scanners.

    All language adapters (Python, Java, JavaScript, TypeScript) implement this
    common contract and output findings conforming to the FindingBase schema.
    """

    @property
    @abstractmethod
    def language(self) -> SupportedLanguage:
        """The canonical language handled by this adapter."""
        ...

    @abstractmethod
    def detect_language(self, file_path: Path | str) -> bool:
        """Return True if this adapter handles the given file path."""
        ...

    @abstractmethod
    def extract_crypto_operations(self, file_path: Path | str) -> list[FindingBase]:
        """
        Parse source file statically and extract cryptographic operations.

        Must never execute scanned source code on the host.
        """
        ...

    @abstractmethod
    def analyze_dependencies(self, project_path: Path | str) -> list[FindingBase]:
        """
        Analyze project package manifests (e.g. pyproject.toml, package.json, pom.xml)
        for cryptographic library dependencies.
        """
        ...


class AdapterRegistry:
    """Registry managing language adapter implementations."""

    def __init__(self) -> None:
        self._adapters: dict[SupportedLanguage, LanguageAdapter] = {}

    def register(self, adapter: LanguageAdapter) -> None:
        """Register an adapter for its declared language."""
        self._adapters[adapter.language] = adapter

    def unregister(self, language: SupportedLanguage) -> None:
        """Unregister an adapter for a language."""
        self._adapters.pop(language, None)

    def get(self, language: SupportedLanguage | str) -> LanguageAdapter | None:
        """Get the adapter for a language enum or string."""
        if isinstance(language, str):
            try:
                lang_enum = SupportedLanguage(language.lower())
            except ValueError:
                return None
        else:
            lang_enum = language
        return self._adapters.get(lang_enum)

    def get_for_file(self, file_path: Path | str) -> LanguageAdapter | None:
        """Find the matching registered adapter for a given file path."""
        path = Path(file_path)
        for adapter in self._adapters.values():
            if adapter.detect_language(path):
                return adapter
        return None

    def list_adapters(self) -> list[LanguageAdapter]:
        """Return list of all registered adapters."""
        return list(self._adapters.values())

    def clear(self) -> None:
        """Clear all registered adapters."""
        self._adapters.clear()


# Default global registry singleton
default_registry: Final[AdapterRegistry] = AdapterRegistry()
