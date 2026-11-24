"""
Tests for PQC Knowledge Base schema validation, NIST standards citations, and unverified library tracking.

Verifies:
- Standard schema compliance for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
- That every factual claim provides an authoritative source citation (document, section).
- Libraries section defaults to status 'unverified'.
- Negative validation cases for missing sources and missing fields.
- Strict compliance: exclusion of prohibited words 'safe' and 'secure'.
"""
from __future__ import annotations

import json
from pathlib import Path
import pytest
from pydantic import ValidationError

from app.knowledge import (
    Claim,
    ClaimSource,
    LibraryEntry,
    PqcKnowledgeBase,
    get_pqc_kb,
    load_pqc_kb,
)
from app.knowledge.loader import get_default_kb_path


def test_load_default_pqc_kb():
    """Verify that the default pqc_kb.json loads successfully with Pydantic schema validation."""
    kb = load_pqc_kb()
    assert isinstance(kb, PqcKnowledgeBase)
    assert kb.version == "1.0.0"
    assert len(kb.standards) >= 3
    assert len(kb.libraries) >= 1

    # Verify cached accessor
    cached_kb = get_pqc_kb()
    assert cached_kb is kb or cached_kb.version == kb.version


def test_required_fips_standards_present():
    """Verify entries for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)."""
    kb = load_pqc_kb()

    # FIPS 203
    fips203 = kb.get_standard("FIPS 203")
    assert fips203 is not None
    assert fips203.algorithm == "ML-KEM"
    assert "key establishment" in fips203.applicable_operations.operations
    assert "encapsulation" in fips203.applicable_operations.operations
    assert "DH" in fips203.applicable_operations.replaces
    assert "ECDH" in fips203.applicable_operations.replaces

    # FIPS 204
    fips204 = kb.get_standard("FIPS 204")
    assert fips204 is not None
    assert fips204.algorithm == "ML-DSA"
    assert "sign" in fips204.applicable_operations.operations
    assert "verify" in fips204.applicable_operations.operations
    assert "RSA" in fips204.applicable_operations.replaces
    assert "ECDSA" in fips204.applicable_operations.replaces

    # FIPS 205
    fips205 = kb.get_standard("FIPS 205")
    assert fips205 is not None
    assert fips205.algorithm == "SLH-DSA"
    assert "sign" in fips205.applicable_operations.operations
    assert "verify" in fips205.applicable_operations.operations
    assert "RSA" in fips205.applicable_operations.replaces


def test_every_standard_has_required_sections():
    """Verify that every standard entry provides purpose, applicable operations, and hybrid notes."""
    kb = load_pqc_kb()
    for std in kb.standards:
        # Purpose
        assert len(std.purpose.text) > 0
        assert std.purpose.source is not None

        # Applicable operations
        assert len(std.applicable_operations.operations) > 0
        assert len(std.applicable_operations.replaces) > 0
        assert std.applicable_operations.source is not None

        # Hybrid notes
        assert len(std.hybrid_notes.text) > 0
        assert std.hybrid_notes.source is not None


def test_every_claim_has_source_and_source_verified():
    """Verify that every claim across standards and libraries has an authoritative source with source_verified field."""
    kb = load_pqc_kb()
    all_claims = kb.all_claims()
    assert len(all_claims) >= 15  # At least 3 per standard + additional claims + libraries

    for claim in all_claims:
        assert isinstance(claim, Claim)
        assert len(claim.statement.strip()) > 0
        assert isinstance(claim.source, ClaimSource)
        assert len(claim.source.document.strip()) > 0
        assert hasattr(claim.source, "source_verified")
        assert claim.source.source_verified is False


def test_libraries_section_default_status_unverified():
    """Verify that every entry in the libraries section defaults to status 'unverified'."""
    kb = load_pqc_kb()
    assert len(kb.libraries) >= 4

    for lib in kb.libraries:
        assert isinstance(lib, LibraryEntry)
        assert lib.status == "unverified", f"Library {lib.name} has status '{lib.status}' instead of 'unverified'"

    # Instantiation default test
    new_lib = LibraryEntry(name="custom-pqc", language="rust")
    assert new_lib.status == "unverified"


def test_schema_validation_rejection_missing_source():
    """Verify schema rejects entries with missing source fields."""
    with pytest.raises(ValidationError):
        # Missing document
        ClaimSource(section="Section 1")  # type: ignore

    with pytest.raises(ValidationError):
        # Empty document
        ClaimSource(document="")

    with pytest.raises(ValidationError):
        # Missing source on claim
        Claim(statement="A claim without source")  # type: ignore


def test_strict_compliance_no_safe_or_secure_terminology():
    """Verify that the prohibited terms 'safe' and 'secure' do not appear anywhere in pqc_kb.json."""
    kb_path = get_default_kb_path()
    raw_content = kb_path.read_text(encoding="utf-8").lower()

    assert "safe" not in raw_content, "Found prohibited term 'safe' in pqc_kb.json"
    assert "secure" not in raw_content, "Found prohibited term 'secure' in pqc_kb.json"
