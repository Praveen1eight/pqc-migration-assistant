"""Static source code scanner module for classical and quantum cryptography detection."""
from app.scanner.base import AdapterRegistry, LanguageAdapter, default_registry
from app.scanner.catalog import (
    ALGORITHM_CATALOG,
    CatalogEntry,
    classify_algorithm,
    get_catalog_entry,
    get_supported_operations,
    normalize_algorithm_name,
)
from app.scanner.language import detect_language
from app.scanner.service import SCANNER_VERSION, ScannerService, scan_project_archive
from app.scanner.walker import WalkerLimits, collect_files, walk_directory

__all__ = [
    "AdapterRegistry",
    "ALGORITHM_CATALOG",
    "CatalogEntry",
    "LanguageAdapter",
    "SCANNER_VERSION",
    "ScannerService",
    "WalkerLimits",
    "classify_algorithm",
    "collect_files",
    "default_registry",
    "detect_language",
    "get_catalog_entry",
    "get_supported_operations",
    "normalize_algorithm_name",
    "scan_project_archive",
    "walk_directory",
]
