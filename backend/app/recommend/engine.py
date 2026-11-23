"""
Deterministic PQC Migration Recommendation Engine.

Maps static analysis cryptographic findings to post-quantum and classical
remediation recommendations based strictly on cryptographic operation and
protocol context, never by algorithm name similarity.

Core principles:
- Key exchange (DH, ECDH, X25519) -> FIPS 203 ML-KEM.
- RSA encryption or key transport -> ML-KEM + symmetric encryption (not a direct swap).
- Signatures (RSA, ECDSA, Ed25519, DSA, JWT RS256/ES256/EdDSA) -> FIPS 204 ML-DSA, with FIPS 205 SLH-DSA conservative option.
- Classical-weak (MD5, SHA-1, 3DES, deprecated TLS) -> classical replacements, never PQC.
- AES-128 -> AES-256 (Grover symmetric margin defense).
- Hybrid flags & reasons enabled wherever protocol compatibility matters.
- Library verified is False everywhere per Rule 10.
- Strict compliance: Prohibited security labels are excluded.
"""
from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from app.models.finding import Operation, RiskClass
from app.models.recommendation import FIPSStandard, PriorityTier, Recommendation
from app.models.risk_summary import RiskSummary
from app.recommend.priority import calculate_priority


def _extract_val(obj: Any, key: str, default: Any = None) -> Any:
    """Helper to extract attribute from dict or object."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def recommend_for_finding(finding: Any) -> Recommendation:
    """
    Generate a deterministic migration recommendation for a single finding.

    Analyzes operation type and risk class to select appropriate NIST FIPS standards
    or classical replacements, configuring hybrid flags and non-verified library status.
    """
    raw_id = _extract_val(finding, "id", None)
    if isinstance(raw_id, UUID):
        finding_id = raw_id
    elif isinstance(raw_id, str):
        try:
            finding_id = UUID(raw_id)
        except ValueError:
            finding_id = uuid4()
    else:
        finding_id = uuid4()

    algorithm = str(_extract_val(finding, "algorithm", "")).strip()
    operation = str(_extract_val(finding, "operation", "")).strip()
    risk_class = str(_extract_val(finding, "risk_class", "")).strip()
    confidence = str(_extract_val(finding, "confidence", "confirmed")).strip()
    file_path = str(_extract_val(finding, "file_path", "") or _extract_val(finding, "file", "")).strip()
    algo_upper = algorithm.upper()

    p_res = calculate_priority(
        operation=operation,
        risk_class=risk_class,
        confidence=confidence,
        file_path=file_path,
        algorithm=algorithm,
    )

    def _build_rec(
        *,
        pqc_algorithm: str | None,
        fips_standard: FIPSStandard | None,
        conservative_algorithm: str | None,
        conservative_fips: FIPSStandard | None,
        classical_replacement: str | None,
        rationale: str,
        hybrid: bool,
        hybrid_reason: str,
        library: str,
        library_verified: bool = False,
    ) -> Recommendation:
        return Recommendation(
            finding_id=finding_id,
            pqc_algorithm=pqc_algorithm,
            fips_standard=fips_standard,
            conservative_algorithm=conservative_algorithm,
            conservative_fips=conservative_fips,
            classical_replacement=classical_replacement,
            priority=p_res.tier,
            priority_reason=p_res.reason,
            path_kind=p_res.path_kind,
            rationale=rationale,
            hybrid=hybrid,
            hybrid_reason=hybrid_reason,
            library=library,
            library_verified=library_verified,
        )

    # -------------------------------------------------------------------------
    # 1. Classical-Weak findings (MD5, SHA-1, 3DES, deprecated TLS)
    # Rule: Replace with approved classical algorithms, NEVER with PQC.
    # -------------------------------------------------------------------------
    if risk_class == RiskClass.CLASSICAL_WEAK or risk_class == "classical_weak":
        if any(h in algo_upper for h in ("MD5", "SHA-1", "SHA1")):
            return _build_rec(
                pqc_algorithm=None,
                fips_standard=None,
                conservative_algorithm=None,
                conservative_fips=None,
                classical_replacement="SHA-256",
                rationale=(
                    f"{algorithm} suffers from practical collision attacks and is conventionally weak. "
                    "This is a classical cryptanalytic vulnerability, not a quantum-specific issue. "
                    "Do not migrate to post-quantum algorithms for hashing; replace with an approved "
                    "classical hash function such as SHA-256 or SHA-512."
                ),
                hybrid=False,
                hybrid_reason="",
                library="hashlib",
                library_verified=False,
            )
        if any(c in algo_upper for c in ("3DES", "DES", "RC4")):
            return _build_rec(
                pqc_algorithm=None,
                fips_standard=None,
                conservative_algorithm=None,
                conservative_fips=None,
                classical_replacement="AES-256-GCM",
                rationale=(
                    f"{algorithm} is a legacy cipher with a 64-bit block size vulnerable to Sweet32 collision attacks "
                    "and has been deprecated by NIST. Replace with classical AES-256 in Galois/Counter Mode (GCM). "
                    "Do not use post-quantum KEM or signature schemes for symmetric bulk data encryption."
                ),
                hybrid=False,
                hybrid_reason="",
                library="cryptography",
                library_verified=False,
            )
        if any(t in algo_upper for t in ("TLS", "SSL")):
            return _build_rec(
                pqc_algorithm=None,
                fips_standard=None,
                conservative_algorithm=None,
                conservative_fips=None,
                classical_replacement="TLS 1.3",
                rationale=(
                    f"Deprecated classical protocol {algorithm} is vulnerable to known protocol-level attacks. "
                    "Configure minimum protocol version to classical TLS 1.2 or TLS 1.3. "
                    "Do not apply post-quantum algorithm migration to deprecated transport protocols."
                ),
                hybrid=False,
                hybrid_reason="",
                library="ssl",
                library_verified=False,
            )

        # Generic classical weak fallback
        return _build_rec(
            pqc_algorithm=None,
            fips_standard=None,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement="AES-256-GCM / SHA-256",
            rationale=(
                f"{algorithm} is flagged as classically weak. Replace with current approved classical "
                "cryptographic primitives."
            ),
            hybrid=False,
            hybrid_reason="",
            library="unverified",
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 2. Quantum-Reduced Margin: AES-128 -> AES-256
    # -------------------------------------------------------------------------
    if risk_class == RiskClass.QUANTUM_REDUCED_MARGIN or risk_class == "quantum_reduced_margin":
        return _build_rec(
            pqc_algorithm=None,
            fips_standard=None,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement="AES-256-GCM",
            rationale=(
                f"Symmetric cipher {algorithm} is subject to Grover's quantum search algorithm, which provides a quadratic "
                "speedup, halving effective brute-force complexity from 128 bits to 64 bits. "
                "Upgrade key length to AES-256 to retain a 128-bit quantum resistance margin."
            ),
            hybrid=False,
            hybrid_reason="",
            library="cryptography",
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 3. No Known Quantum Risk (AES-256, ChaCha20, SHA-256 preimage, HS256)
    # -------------------------------------------------------------------------
    if risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK or risk_class == "no_known_quantum_risk":
        return _build_rec(
            pqc_algorithm=None,
            fips_standard=None,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=(
                f"{algorithm} provides adequate quantum resistance margin under currently known quantum cryptanalysis "
                "(256-bit symmetric keys retain 128-bit post-quantum margin under Grover's algorithm; "
                "SHA-256 retains sufficient preimage and collision resistance). No algorithm migration required."
            ),
            hybrid=False,
            hybrid_reason="",
            library="unverified",
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 4. RSA Asymmetric Encryption or Key Transport
    # Rule: Map to KEM plus symmetric encryption, explaining it is NOT a direct swap.
    # -------------------------------------------------------------------------
    if "RSA" in algo_upper and operation in ("encrypt", "decrypt"):
        return _build_rec(
            pqc_algorithm="ML-KEM-768 + AES-256-GCM",
            fips_standard=FIPSStandard.ML_KEM,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=(
                "Integer factorization underlying RSA encryption is broken in polynomial time by Shor's algorithm. "
                "Engineering notice: This is not a direct API swap. NIST PQC standards standardize Key Encapsulation "
                "Mechanisms (KEMs), not public-key encryption schemes. Migrate from RSA public-key encryption to a "
                "hybrid KEM-DEM pattern: use NIST FIPS 203 ML-KEM to encapsulate a shared key, followed by AES-256-GCM "
                "for symmetric data encapsulation."
            ),
            hybrid=True,
            hybrid_reason=(
                "A KEM plus symmetric encryption architecture (KEM-DEM) is required because post-quantum KEMs "
                "encapsulate a shared key rather than directly encrypting arbitrary plaintext."
            ),
            library="liboqs-python",
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 5. Key Exchange (DH, ECDH, X25519, X448)
    # Rule: Map to ML-KEM, set hybrid flag & reason for protocol compatibility.
    # -------------------------------------------------------------------------
    if (
        operation == Operation.KEY_EXCHANGE
        or operation == "key-exchange"
        or (operation == "keygen" and any(k in algo_upper for k in ("DH", "ECDH", "X25519", "X448")) and "ECDSA" not in algo_upper)
    ):
        return _build_rec(
            pqc_algorithm="ML-KEM-768",
            fips_standard=FIPSStandard.ML_KEM,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=(
                f"Finite-field and elliptic-curve discrete logarithm problems used in {algorithm} are broken in polynomial "
                "time by Shor's quantum algorithm. Replace key agreement with NIST FIPS 203 ML-KEM "
                "(Module-Lattice-Based Key-Encapsulation Mechanism)."
            ),
            hybrid=True,
            hybrid_reason=(
                f"Transitional hybrid key exchange (e.g. combining classical {algorithm} with ML-KEM-768 per NIST SP 800-227) "
                "is recommended for network protocol compatibility and defense in depth during the migration period."
            ),
            library="liboqs-python",
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 6. Digital Signatures (RSA, ECDSA, Ed25519, DSA, JWT RS256/ES256/EdDSA)
    # Rule: Map to ML-DSA as primary, with SLH-DSA as conservative option.
    # -------------------------------------------------------------------------
    if (
        operation in (Operation.SIGN, Operation.VERIFY, "sign", "verify")
        or (operation == "keygen" and any(algo_upper == s or algo_upper.startswith(s) for s in ("ED25519", "ED448")) or algo_upper == "DSA")
    ):
        return _build_rec(
            pqc_algorithm="ML-DSA-65",
            fips_standard=FIPSStandard.ML_DSA,
            conservative_algorithm="SLH-DSA-128s",
            conservative_fips=FIPSStandard.SLH_DSA,
            classical_replacement=None,
            rationale=(
                f"Digital signature scheme {algorithm} is vulnerable to discrete logarithm or factoring resolution via Shor's algorithm. "
                "Primary replacement is NIST FIPS 204 ML-DSA (Module-Lattice-Based Digital Signature Algorithm). "
                "For high-security verification environments where conservative hash-based assumptions are preferred, "
                "NIST FIPS 205 SLH-DSA serves as the conservative alternative."
            ),
            hybrid=True,
            hybrid_reason=(
                "Composite/dual signatures combining a classical signature with ML-DSA are recommended for backward interoperability "
                "where legacy verifiers cannot process pure PQC signatures."
            ),
            library="liboqs-python",
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 7. Asymmetric Dual-Use Keygen (RSA, ECDSA/ECDH general key generation)
    # -------------------------------------------------------------------------
    if operation in (Operation.KEYGEN, "keygen"):
        return _build_rec(
            pqc_algorithm="ML-DSA-65 / ML-KEM-768",
            fips_standard=FIPSStandard.ML_DSA,
            conservative_algorithm="SLH-DSA-128s",
            conservative_fips=FIPSStandard.SLH_DSA,
            classical_replacement=None,
            rationale=(
                f"Asymmetric key generation for {algorithm} is vulnerable to Shor's algorithm. "
                "For digital signature workflows, migrate to NIST FIPS 204 ML-DSA (with NIST FIPS 205 SLH-DSA as a conservative option). "
                "For key exchange or encryption workflows, migrate to NIST FIPS 203 ML-KEM using KEM plus symmetric encryption."
            ),
            hybrid=True,
            hybrid_reason=(
                "Hybrid dual-key generation is recommended to maintain backward compatibility with classical clients "
                "while deploying post-quantum algorithms."
            ),
            library="liboqs-python",
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 8. Fallback
    # -------------------------------------------------------------------------
    return _build_rec(
        pqc_algorithm="ML-KEM-768",
        fips_standard=FIPSStandard.ML_KEM,
        conservative_algorithm="SLH-DSA-128s",
        conservative_fips=FIPSStandard.SLH_DSA,
        classical_replacement=None,
        rationale=f"Review cryptographic operation for {algorithm} and migrate according to NIST PQC standards.",
        hybrid=False,
        hybrid_reason="",
        library="unverified",
        library_verified=False,
    )


def generate_recommendations(findings: list[Any]) -> list[Recommendation]:
    """
    Generate recommendations for a collection of findings deterministically.
    """
    return [recommend_for_finding(f) for f in findings]


def generate_risk_summary(scan: Any) -> RiskSummary:
    """
    Generate aggregated risk metrics for a completed scan:
    - counts by risk class
    - counts by priority tier
    - counts by operation type
    - counts by path kind
    - count of findings where hybrid scheme is required
    """
    scan_id = _extract_val(scan, "id", uuid4())
    project_id = _extract_val(scan, "project_id", uuid4())
    scanned_at = _extract_val(scan, "completed_at", None) or _extract_val(scan, "created_at", None)

    findings = _extract_val(scan, "findings", []) or []
    recommendations = generate_recommendations(findings)

    by_risk_class: dict[str, int] = {
        "quantum_vulnerable": 0,
        "classical_weak": 0,
        "quantum_reduced_margin": 0,
        "no_known_quantum_risk": 0,
        "unknown": 0,
    }
    by_priority: dict[str, int] = {
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    by_operation: dict[str, int] = {}
    by_path_kind: dict[str, int] = {
        "production": 0,
        "test": 0,
        "example": 0,
        "vendored": 0,
    }
    hybrid_count = 0

    for f, r in zip(findings, recommendations):
        risk = str(_extract_val(f, "risk_class", "unknown")).strip().lower()
        by_risk_class[risk] = by_risk_class.get(risk, 0) + 1

        priority_str = str(r.priority.value if hasattr(r.priority, "value") else r.priority).lower()
        by_priority[priority_str] = by_priority.get(priority_str, 0) + 1

        op = str(_extract_val(f, "operation", "unknown")).strip().lower()
        by_operation[op] = by_operation.get(op, 0) + 1

        pk = str(r.path_kind).lower()
        by_path_kind[pk] = by_path_kind.get(pk, 0) + 1

        if r.hybrid:
            hybrid_count += 1

    return RiskSummary(
        scan_id=scan_id,
        project_id=project_id,
        total_findings=len(findings),
        by_risk_class=by_risk_class,
        by_priority=by_priority,
        by_operation=by_operation,
        by_path_kind=by_path_kind,
        hybrid_required=hybrid_count,
        scanned_at=scanned_at,
    )

