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


class RecommendationBase(BaseModel):
    finding_id: UUID
    pqc_algorithm: str = Field(description="NIST standard PQC algorithm name, e.g. ML-KEM-768")
    fips_standard: FIPSStandard
    rationale: str = Field(description="Engineering reasoning based on operation, not name matching")
    hybrid: bool = Field(default=False, description="Whether a classical + PQC hybrid is recommended")
    hybrid_reason: str = Field(default="", description="Reason for requiring classical hybrid")
    library: str = Field(description="Target PQC library name, e.g. liboqs")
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
