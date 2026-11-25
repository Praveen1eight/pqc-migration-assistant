"""
Deterministic Priority Scoring Engine for Cryptographic Findings.

Evaluates findings across four deterministic dimensions:
1. Risk Class: quantum_vulnerable, classical_weak, quantum_reduced_margin, no_known_quantum_risk, unknown
2. Operation Type: key-exchange, sign, verify, keygen, encrypt, decrypt, hash, tls-config
3. Confidence: confirmed, potential, unknown
4. Path Kind: production vs non-production (test, example, vendored)

Tiers:
- high: Urgent remediation required (production quantum-vulnerable key exchange or encryption/key
        transport subject to harvest-now-decrypt-later -- noting that the scanner cannot know how long
        the data must stay confidential -- or actively broken classical primitives).
- medium: Moderate remediation priority (confirmed production signatures and JWT signing by default,
          high only for long-lived uses like certificates, code signing, or firmware which the scanner
          cannot determine; key generation alone; non-production quantum-vulnerable code; potential
          confidence findings; or production classical weak hash/reduced-margin ciphers).
- low: Informational / baseline priority (algorithms with adequate quantum margin, or
       non-production classical weak/reduced-margin findings).
- review: Unclassified findings or unknown risk/confidence requiring developer inspection (needs review).

Priority Decision Matrix
========================
| Rule ID | Risk Class             | Operation                      | Confidence | Path Kind   | Tier   | Reason                                                                                                          |
|---------|------------------------|--------------------------------|------------|-------------|--------|-----------------------------------------------------------------------------------------------------------------|
| H1      | quantum_vulnerable     | key-exchange, encrypt, decrypt | confirmed  | production  | high   | Confirmed production key exchange or encryption exposes confidential data to retrospective decryption (harvest now, decrypt later; the scanner cannot know how long the data must stay confidential). |
| H2      | classical_weak         | 3DES, DES, RC4, TLS, SSL       | confirmed  | production  | high   | Active production usage of broken cipher or deprecated protocol vulnerable to immediate classical exploits.     |
| M1      | quantum_vulnerable     | sign, verify                   | confirmed  | production  | medium | Confirmed production signature defaults to medium priority (high only for long-lived uses such as certificates, code signing, or firmware, which the scanner cannot determine). |
| M2      | quantum_vulnerable     | keygen                         | confirmed  | production  | medium | Confirmed production key generation defaults to medium priority; specific purpose must be determined from related operations. |
| M3      | quantum_vulnerable     | any                            | any        | test/ex/ven | medium | Quantum-vulnerable cryptography located in non-production code; remediation needed before code promotion.       |
| M4      | quantum_vulnerable     | any                            | potential  | production  | medium | Potential quantum-vulnerable cryptographic usage in production code requiring developer verification.           |
| M5      | classical_weak         | hash (MD5, SHA-1), or generic  | any        | production  | medium | Conventionally weak hash function in production code susceptible to classical collision attacks.                |
| M6      | quantum_reduced_margin | encrypt, decrypt, keygen       | any        | production  | medium | Production symmetric key margin reduced to 64 bits by Grover's algorithm; upgrade to AES-256 advised.           |
| L1      | no_known_quantum_risk  | any                            | any        | any         | low    | Algorithm retains adequate quantum security margin; no migration action required.                                |
| L2      | classical_weak         | any                            | any        | test/ex/ven | low    | Conventionally weak cryptography located in non-production code.                                                |
| L3      | quantum_reduced_margin | any                            | any        | test/ex/ven | low    | Reduced-margin symmetric cipher located in non-production code.                                                 |
| R1      | unknown                | any                            | any        | any         | review | needs review                                                                                                    |
"""
from __future__ import annotations

from enum import StrEnum
from typing import NamedTuple

from app.scanner.path_kind import classify_path_kind


class PriorityTier(StrEnum):
    """Deterministic priority tiers for cryptographic remediation."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    REVIEW = "review"


class PriorityResult(NamedTuple):
    """Result of deterministic priority evaluation."""
    tier: PriorityTier
    reason: str
    path_kind: str


def calculate_priority(
    *,
    operation: str,
    risk_class: str,
    confidence: str,
    file_path: str,
    algorithm: str = "",
) -> PriorityResult:
    """
    Calculate deterministic priority tier and one-line explanation.

    Args:
        operation: Operation type (key-exchange, sign, verify, keygen, encrypt, decrypt, hash, tls-config).
        risk_class: Risk classification (quantum_vulnerable, classical_weak, quantum_reduced_margin, no_known_quantum_risk, unknown).
        confidence: Detection confidence (confirmed, potential, unknown).
        file_path: Relative or absolute file path used to determine path_kind.
        algorithm: Optional algorithm name for fine-grained classical weakness distinction.

    Returns:
        PriorityResult containing (tier, reason, path_kind).
    """
    path_kind = classify_path_kind(file_path)
    is_production = path_kind == "production"

    op_norm = operation.strip().lower()
    risk_norm = risk_class.strip().lower()
    conf_norm = confidence.strip().lower()
    algo_upper = algorithm.strip().upper()

    # Rule L1: No known quantum risk (any path, any confidence)
    if risk_norm == "no_known_quantum_risk":
        return PriorityResult(
            tier=PriorityTier.LOW,
            reason="Algorithm retains adequate quantum security margin; no migration action required.",
            path_kind=path_kind,
        )

    # Rule R1: Unknown or unclassified findings must not be "low"; use "review" tier with reason "needs review"
    if risk_norm == "unknown" or conf_norm == "unknown" or op_norm == "key-load":
        return PriorityResult(
            tier=PriorityTier.REVIEW,
            reason="needs review",
            path_kind=path_kind,
        )

    # -------------------------------------------------------------------------
    # Non-Production Code Branches (test, example, vendored)
    # -------------------------------------------------------------------------
    if not is_production:
        if risk_norm == "quantum_vulnerable":
            # Rule M3
            return PriorityResult(
                tier=PriorityTier.MEDIUM,
                reason=(
                    f"Quantum-vulnerable cryptography located in non-production code ({path_kind}); "
                    "remediation needed before code promotion."
                ),
                path_kind=path_kind,
            )
        if risk_norm == "classical_weak":
            # Rule L2
            return PriorityResult(
                tier=PriorityTier.LOW,
                reason=f"Conventionally weak cryptography located in non-production code ({path_kind}).",
                path_kind=path_kind,
            )
        if risk_norm == "quantum_reduced_margin":
            # Rule L3
            return PriorityResult(
                tier=PriorityTier.LOW,
                reason=f"Reduced-margin symmetric cipher located in non-production code ({path_kind}).",
                path_kind=path_kind,
            )

    # -------------------------------------------------------------------------
    # Production Code Branches
    # -------------------------------------------------------------------------
    if risk_norm == "quantum_vulnerable":
        if conf_norm == "confirmed":
            if op_norm in ("key-exchange", "encrypt", "decrypt"):
                # Rule H1: Confirmed production key exchange and encryption/key transport stay high
                return PriorityResult(
                    tier=PriorityTier.HIGH,
                    reason=(
                        "Confirmed production key exchange or encryption exposes confidential data to "
                        "retrospective decryption (harvest now, decrypt later; the scanner cannot know "
                        "how long the data must stay confidential)."
                    ),
                    path_kind=path_kind,
                )
            if op_norm in ("sign", "verify"):
                # Rule M1: Confirmed production signatures and JWT signing default to medium
                return PriorityResult(
                    tier=PriorityTier.MEDIUM,
                    reason=(
                        "Confirmed production signature defaults to medium priority (high only for "
                        "long-lived uses such as certificates, code signing, or firmware, which the "
                        "scanner cannot determine)."
                    ),
                    path_kind=path_kind,
                )
            if op_norm == "keygen":
                # Rule M2: Keygen alone is never high
                return PriorityResult(
                    tier=PriorityTier.MEDIUM,
                    reason=(
                        "Confirmed production key generation defaults to medium priority; specific "
                        "purpose must be determined from related operations."
                    ),
                    path_kind=path_kind,
                )
            # Default confirmed quantum-vulnerable
            return PriorityResult(
                tier=PriorityTier.MEDIUM,
                reason="Confirmed quantum-vulnerable cryptographic operation in production code.",
                path_kind=path_kind,
            )

        # Rule M4: Potential confidence in production
        return PriorityResult(
            tier=PriorityTier.MEDIUM,
            reason="Potential quantum-vulnerable cryptographic usage in production code requiring developer verification.",
            path_kind=path_kind,
        )

    if risk_norm == "classical_weak":
        # Rule H2: Severely broken ciphers or protocols in production
        is_severe_weakness = any(k in algo_upper for k in ("3DES", "DES", "RC4", "TLS", "SSL")) or op_norm == "tls-config"
        if is_severe_weakness and conf_norm == "confirmed":
            return PriorityResult(
                tier=PriorityTier.HIGH,
                reason="Active production usage of broken cipher or deprecated protocol vulnerable to immediate classical exploits.",
                path_kind=path_kind,
            )
        # Rule M5: Weak hash function (MD5, SHA-1) or potential in production
        return PriorityResult(
            tier=PriorityTier.MEDIUM,
            reason="Conventionally weak cryptography in production code susceptible to classical cryptanalysis.",
            path_kind=path_kind,
        )

    if risk_norm == "quantum_reduced_margin":
        # Rule M6: AES-128 in production
        return PriorityResult(
            tier=PriorityTier.MEDIUM,
            reason="Production symmetric key margin reduced to 64 bits by Grover's algorithm; upgrade to AES-256 advised.",
            path_kind=path_kind,
        )

    # Fallback to Review for unclassified findings
    return PriorityResult(
        tier=PriorityTier.REVIEW,
        reason="needs review",
        path_kind=path_kind,
    )
