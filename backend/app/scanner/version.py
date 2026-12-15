"""Single source of truth for the scanner version.

Bump SCANNER_VERSION whenever any language adapter, the risk catalog,
or classification/recommendation rules change so stored scans record
the exact ruleset version that produced their findings.
"""
from __future__ import annotations

from typing import Final

SCANNER_VERSION: Final[str] = "0.3.0"
