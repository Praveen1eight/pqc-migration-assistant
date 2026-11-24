from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class FIPSStandard(StrEnum):
    """NIST Post-Quantum Cryptography FIPS standards."""
    ML_KEM = "FIPS-203"  # Key Encapsulation (replaces DH / ECDH / X25519 / RSA key exchange)
    ML_DSA = "FIPS-204"  # Primary digital signature (replaces RSA / ECDSA / Ed25519)
    SLH_DSA = "FIPS-205"  # Stateless hash-based digital signature (conservative alternative)


class PriorityTier(StrEnum):
    """Deterministic remediation priority tiers."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    REVIEW = "review"


class RecommendationBase(BaseModel):
    finding_id: UUID
    pqc_algorithm: str | None = Field(default=None, description="NIST standard PQC algorithm name, e.g. ML-KEM-768")
    fips_standard: FIPSStandard | None = Field(default=None, description="NIST PQC standard (FIPS-203, FIPS-204, FIPS-205)")
    conservative_algorithm: str | None = Field(default=None, description="Conservative PQC option, e.g. SLH-DSA-SHA2-128s")
    conservative_fips: FIPSStandard | None = Field(default=None, description="FIPS standard for conservative option")
    classical_replacement: str | None = Field(default=None, description="Classical replacement for classical-weak or reduced-margin algorithms")
    priority: PriorityTier = Field(default=PriorityTier.MEDIUM, description="Deterministic priority tier: high, medium, low, review")
    priority_reason: str = Field(default="", description="One-line deterministic explanation for priority tier")
    path_kind: str = Field(default="production", description="Path heuristic classification: production, test, example, vendored")
    rationale: str = Field(description="Engineering reasoning based on operation, not name matching")
    hybrid: bool = Field(default=False, description="Whether a classical + PQC hybrid is recommended")
    hybrid_reason: str = Field(default="", description="Reason for requiring classical hybrid")
    candidate_libraries: list[str] = Field(default_factory=list, description="Candidate implementation libraries")
    candidate_libraries_notice: str = Field(
        default="candidate, unverified; check maturity and licensing before use",
        description="Notice regarding candidate library verification status",
    )
    library_verified: bool = Field(
        default=False,
        description="Rule 10: unverified unless explicitly proven working"
    )


class RecommendationCreate(RecommendationBase):
    pass


class Recommendation(RecommendationBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID = Field(default_factory=uuid4)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
