"""Unit tests for LanguageAdapter base interface and AdapterRegistry."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.models.finding import FindingBase, SupportedLanguage
from app.scanner.base import AdapterRegistry, LanguageAdapter


class DummyPythonAdapter(LanguageAdapter):
    """Concrete test implementation of LanguageAdapter."""

    @property
    def language(self) -> SupportedLanguage:
        return SupportedLanguage.PYTHON

    def detect_language(self, file_path: Path | str) -> bool:
        return str(file_path).endswith(".py")

    def extract_crypto_operations(self, file_path: Path | str) -> list[FindingBase]:
        return []

    def analyze_dependencies(self, project_path: Path | str) -> list[FindingBase]:
        return []


class DummyJavaAdapter(LanguageAdapter):
    """Concrete Java test implementation of LanguageAdapter."""

    @property
    def language(self) -> SupportedLanguage:
        return SupportedLanguage.JAVA

    def detect_language(self, file_path: Path | str) -> bool:
        return str(file_path).endswith(".java")

    def extract_crypto_operations(self, file_path: Path | str) -> list[FindingBase]:
        return []

    def analyze_dependencies(self, project_path: Path | str) -> list[FindingBase]:
        return []


def test_cannot_instantiate_abstract_language_adapter():
    """Verify LanguageAdapter cannot be instantiated without implementing all methods."""
    with pytest.raises(TypeError):
        LanguageAdapter()  # type: ignore[abstract]


def test_adapter_registry_registration_and_lookup():
    """Verify registry registers and retrieves adapters by enum and string."""
    registry = AdapterRegistry()
    py_adapter = DummyPythonAdapter()
    java_adapter = DummyJavaAdapter()

    registry.register(py_adapter)
    registry.register(java_adapter)

    # Lookup by enum
    assert registry.get(SupportedLanguage.PYTHON) is py_adapter
    assert registry.get(SupportedLanguage.JAVA) is java_adapter

    # Lookup by string (case-insensitive)
    assert registry.get("python") is py_adapter
    assert registry.get("PYTHON") is py_adapter
    assert registry.get("java") is java_adapter

    # Non-existent language returns None
    assert registry.get("ruby") is None
    assert registry.get(SupportedLanguage.TYPESCRIPT) is None


def test_adapter_registry_get_for_file():
    """Verify registry finds correct adapter for given file path."""
    registry = AdapterRegistry()
    py_adapter = DummyPythonAdapter()
    java_adapter = DummyJavaAdapter()

    registry.register(py_adapter)
    registry.register(java_adapter)

    assert registry.get_for_file("app/main.py") is py_adapter
    assert registry.get_for_file(Path("src/Main.java")) is java_adapter
    assert registry.get_for_file("README.md") is None


def test_adapter_registry_list_unregister_and_clear():
    """Verify listing, unregistering, and clearing adapters in registry."""
    registry = AdapterRegistry()
    py_adapter = DummyPythonAdapter()

    registry.register(py_adapter)
    assert registry.list_adapters() == [py_adapter]

    registry.unregister(SupportedLanguage.PYTHON)
    assert registry.get(SupportedLanguage.PYTHON) is None
    assert registry.list_adapters() == []

    # Clear
    registry.register(py_adapter)
    registry.clear()
    assert registry.list_adapters() == []
