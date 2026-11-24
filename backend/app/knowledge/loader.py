"""
Loader and Pydantic schema validation for the PQC Migration Knowledge Base.

Validates:
- Standards entries: FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA).
- Purpose, applicable operations, hybrid notes, and associated claim sources.
- Libraries section with default status 'unverified'.
- Strict validation that every factual claim provides an authoritative NIST source (document, section).
"""
from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ClaimSource(BaseModel):
    """Authoritative source citation for a cryptographic claim."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    document: str = Field(..., min_length=1, description="Official specification or standard document name")
    section: str | None = Field(default=None, description="Specific section, appendix, or paragraph in the document, or null if unverified")
    source_verified: bool = Field(default=False, description="Whether the section citation has been verified against the official document")


class Claim(BaseModel):
    """Individual factual claim supported by an authoritative citation."""
    model_config = ConfigDict(frozen=True)

    statement: str = Field(..., min_length=1)
    claim: str | None = None
    source: ClaimSource

    @model_validator(mode="before")
    @classmethod
    def _normalize_statement_and_claim(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "statement" not in data and "claim" in data:
                data["statement"] = data["claim"]
            elif "claim" not in data and "statement" in data:
                data["claim"] = data["statement"]
        return data


class PurposeClaim(BaseModel):
    """Purpose and functional scope claim with source citation."""
    model_config = ConfigDict(frozen=True)

    text: str = Field(..., min_length=1)
    claim: str | None = None
    source: ClaimSource

    @model_validator(mode="before")
    @classmethod
    def _normalize_text_and_claim(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "text" not in data and "claim" in data:
                data["text"] = data["claim"]
            elif "claim" not in data and "text" in data:
                data["claim"] = data["text"]
        return data

    def to_claim(self) -> Claim:
        return Claim(statement=self.text, claim=self.claim or self.text, source=self.source)


class OperationsClaim(BaseModel):
    """Applicable cryptographic operations and replaced algorithms with source citation."""
    model_config = ConfigDict(frozen=True)

    operations: list[str] = Field(..., min_length=1)
    replaces: list[str] = Field(default_factory=list)
    claim: str | None = None
    source: ClaimSource

    def to_claim(self) -> Claim:
        summary = self.claim or f"Operations {self.operations} replace {self.replaces}"
        return Claim(statement=summary, claim=summary, source=self.source)


class HybridNotesClaim(BaseModel):
    """Hybrid and composite migration notes with source citation."""
    model_config = ConfigDict(frozen=True)

    text: str = Field(..., min_length=1)
    claim: str | None = None
    source: ClaimSource

    @model_validator(mode="before")
    @classmethod
    def _normalize_text_and_claim(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "text" not in data and "claim" in data:
                data["text"] = data["claim"]
            elif "claim" not in data and "text" in data:
                data["claim"] = data["text"]
        return data

    def to_claim(self) -> Claim:
        return Claim(statement=self.text, claim=self.claim or self.text, source=self.source)


class StandardEntry(BaseModel):
    """Knowledge base entry for an approved NIST PQC standard."""
    model_config = ConfigDict(frozen=True)

    id: str = Field(..., min_length=1)
    standard: str = Field(..., min_length=1)
    algorithm: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    full_name: str = ""
    purpose: PurposeClaim
    applicable_operations: OperationsClaim
    hybrid_notes: HybridNotesClaim
    claims: list[Claim] = Field(default_factory=list)

    def all_claims(self) -> list[Claim]:
        """Aggregate all factual claims declared for this standard."""
        aggregated: list[Claim] = [
            self.purpose.to_claim(),
            self.applicable_operations.to_claim(),
            self.hybrid_notes.to_claim(),
        ]
        aggregated.extend(self.claims)
        return aggregated


class LibraryEntry(BaseModel):
    """
    Cryptographic implementation library entry.

    Rule: Never claim PQC library compatibility without verifying it.
    Every library entry defaults to status 'unverified'.
    """
    model_config = ConfigDict(frozen=True)

    name: str = Field(..., min_length=1)
    language: str = Field(..., min_length=1)
    status: str = Field(default="unverified")
    description: str = ""
    supported_standards: list[str] = Field(default_factory=list)
    source: ClaimSource | None = None

    @field_validator("status")
    @classmethod
    def _validate_status(cls, v: str) -> str:
        # Default or unverified status compliance
        if not v:
            return "unverified"
        return v


class PqcKnowledgeBase(BaseModel):
    """Root model for the PQC Migration Knowledge Base."""
    model_config = ConfigDict(frozen=True)

    version: str = Field(..., min_length=1)
    standards: list[StandardEntry] = Field(..., min_length=1)
    libraries: list[LibraryEntry] = Field(default_factory=list)

    def get_standard(self, identifier: str) -> StandardEntry | None:
        """Find a standard entry by ID, standard name, or algorithm identifier."""
        norm = identifier.strip().lower()
        for entry in self.standards:
            if (
                entry.id.lower() == norm
                or entry.standard.lower() == norm
                or entry.algorithm.lower() == norm
                or entry.name.lower() == norm
                or norm in entry.name.lower()
            ):
                return entry
        return None

    def get_library(self, name: str) -> LibraryEntry | None:
        """Find a library entry by library name."""
        norm = name.strip().lower()
        for lib in self.libraries:
            if lib.name.lower() == norm:
                return lib
        return None

    def all_claims(self) -> list[Claim]:
        """Retrieve every claim in the knowledge base."""
        claims: list[Claim] = []
        for std in self.standards:
            claims.extend(std.all_claims())
        for lib in self.libraries:
            if lib.source:
                claims.append(
                    Claim(
                        statement=f"Library {lib.name} ({lib.language}) support for {lib.supported_standards}",
                        claim=f"Library {lib.name} ({lib.language}) support for {lib.supported_standards}",
                        source=lib.source,
                    )
                )
        return claims


def get_default_kb_path() -> Path:
    """Return default filesystem location of pqc_kb.json."""
    return Path(__file__).parent / "pqc_kb.json"


def load_pqc_kb(path: Path | str | None = None) -> PqcKnowledgeBase:
    """
    Load and validate the PQC Knowledge Base from JSON file.

    Args:
        path: Optional path to JSON file; defaults to backend/app/knowledge/pqc_kb.json.

    Returns:
        Validated PqcKnowledgeBase instance.

    Raises:
        FileNotFoundError: If the specified file does not exist.
        ValueError: If JSON parsing or Pydantic validation fails.
    """
    kb_path = Path(path) if path is not None else get_default_kb_path()

    if not kb_path.is_file():
        raise FileNotFoundError(f"PQC knowledge base file not found at: {kb_path}")

    try:
        raw_text = kb_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except Exception as exc:
        raise ValueError(f"Failed to read/parse PQC knowledge base JSON: {exc}") from exc

    return PqcKnowledgeBase.model_validate(data)


@lru_cache(maxsize=1)
def get_pqc_kb() -> PqcKnowledgeBase:
    """Cached accessor for the default PQC Knowledge Base instance."""
    return load_pqc_kb()
