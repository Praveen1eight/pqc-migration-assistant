from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class SupportedLanguage(StrEnum):
    PYTHON = "python"
    JAVA = "java"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"


class RiskClass(StrEnum):
    """
    Quantum risk classification.

    Per AGENTS.md rules:
    - Never label anything 'safe' or 'secure'.
    - Quantum-vulnerable: RSA, DH, ECDH, ECDSA, ECC, DSA, Ed25519, X25519 (Shor-broken).
    - Classical-weak: MD5, SHA-1, 3DES (conventionally weak, not quantum).
    - Quantum-reduced-margin: AES-128 (Grover halves key bits).
    - No-known-quantum-risk: AES-256, SHA-256, SHA-384, SHA-512.
    """
    QUANTUM_VULNERABLE = "quantum_vulnerable"
    CLASSICAL_WEAK = "classical_weak"
    QUANTUM_REDUCED_MARGIN = "quantum_reduced_margin"
    NO_KNOWN_QUANTUM_RISK = "no_known_quantum_risk"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    UNKNOWN = "unknown"


class Operation(StrEnum):
    KEYGEN = "keygen"
    KEY_LOAD = "key-load"
    SIGN = "sign"
    VERIFY = "verify"
    KEY_EXCHANGE = "key-exchange"
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    HASH = "hash"
    TLS_CONFIG = "tls-config"
    DEPENDENCY = "dependency"


class FindingBase(BaseModel):
    file_path: str = Field(min_length=1)
    line_number: int = Field(ge=1, description="1-based line number")
    language: SupportedLanguage = Field(description="python, java, javascript, or typescript")
    algorithm: str = Field(min_length=1)
    api_or_library: str = Field(min_length=1)
    operation: Operation
    risk_class: RiskClass
    explanation: str = Field(min_length=1)
    evidence: str = Field(min_length=1, description="Exact non-empty code snippet extracted from source")
    remediation: str = Field(min_length=1)
    confidence: Confidence = Confidence.UNKNOWN
    parameters: dict[str, Any] = Field(
        default_factory=dict,
        description="Extracted parameters such as key_size, curve, etc.",
    )


class FindingCreate(FindingBase):
    scan_id: UUID


class Finding(FindingBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID = Field(default_factory=uuid4)
    scan_id: UUID
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
