"""
Deterministic PQC Migration Recommendation Engine.

Maps static analysis cryptographic findings to post-quantum and classical
remediation recommendations based strictly on cryptographic operation and
protocol context, never by algorithm name similarity.

Core principles:
- Key exchange (DH, ECDH, X25519) -> FIPS 203 ML-KEM-768 (suggested default, Category 3).
- RSA encryption or key transport -> "KEM plus symmetric encryption (hybrid public-key encryption), not a direct swap".
- Signatures (RSA, ECDSA, Ed25519, DSA, JWT RS256/ES256/EdDSA) -> FIPS 204 ML-DSA-65 (suggested default, Category 3), with FIPS 205 SLH-DSA-SHA2-128s conservative option.
- Keygen -> No PQC algorithm or FIPS standard assigned; purpose must be determined from related findings in the same file.
- Classical-weak (MD5, SHA-1, 3DES, deprecated TLS) -> classical replacements, never PQC.
- AES-128 -> AES-256 (Grover symmetric margin defense).
- Hybrid flags & conditional reasons enabled where protocol compatibility matters; composite signatures not claimed standardized by NIST.
- candidate_libraries is a list with unverified status and notice.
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


def _no_known_quantum_risk_rationale(
    algorithm: str, operation: str, api_or_library: str
) -> str:
    """Build neutral per-family rationale for no_known_quantum_risk findings."""
    algo_upper = algorithm.upper()
    op_lower = operation.lower()
    api_lower = api_or_library.lower()
    ending = (
        "No algorithm migration required. "
        "No known practical quantum attack at these parameters; this is not a guarantee."
    )

    if algo_upper in ("HS256", "HS384", "HS512") or "HMAC" in algo_upper or "hmac" in api_lower:
        return (
            f"{algorithm} is a symmetric message authentication code (MAC) whose strength relies on "
            "key length and hash PRF properties rather than integer factorization or discrete "
            f"logarithms; Grover's algorithm roughly halves key-search strength. {ending}"
        )

    if op_lower == "hash" or any(
        prefix in algo_upper for prefix in ("SHA", "SHA3", "SHAKE", "BLAKE")
    ):
        return (
            f"{algorithm} is a cryptographic hash function or XOF not broken by Shor's algorithm; "
            "Grover's algorithm roughly halves preimage search strength relative to classical "
            f"output and capacity bounds. {ending}"
        )

    return (
        f"{algorithm} is a symmetric cipher not broken by Shor's algorithm; "
        "Grover's algorithm roughly halves exhaustive key-search strength relative to classical "
        f"key size. {ending}"
    )


def recommend_for_finding(finding: Any) -> Recommendation:
    """
    Generate a deterministic migration recommendation for a single finding.

    Analyzes operation type and risk class to select appropriate NIST FIPS standards
    or classical replacements, configuring hybrid flags and candidate library status.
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
        candidate_libraries: list[str],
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
            candidate_libraries=candidate_libraries,
            candidate_libraries_notice="candidate, unverified; check maturity and licensing before use",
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
                candidate_libraries=["hashlib"],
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
                candidate_libraries=["cryptography"],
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
                candidate_libraries=["ssl"],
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
            candidate_libraries=["cryptography"],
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
            candidate_libraries=["cryptography"],
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 3. No Known Quantum Risk (per-family: symmetric cipher, hash, MAC)
    # -------------------------------------------------------------------------
    if risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK or risk_class == "no_known_quantum_risk":
        api_or_library = str(_extract_val(finding, "api_or_library", "")).strip()
        return _build_rec(
            pqc_algorithm=None,
            fips_standard=None,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=_no_known_quantum_risk_rationale(algorithm, operation, api_or_library),
            hybrid=False,
            hybrid_reason="",
            candidate_libraries=[],
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 3b. Key and Certificate Loading & Unknown Risk Findings
    # Must run before operation-based rules so unknown / alg="none" does not
    # trigger Shor / ML-DSA / ML-KEM recommendations.
    # -------------------------------------------------------------------------
    if operation in (Operation.KEY_LOAD, "key-load"):
        return _build_rec(
            pqc_algorithm=None,
            fips_standard=None,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale="Determine the key type first; no post-quantum replacement can be chosen until then.",
            hybrid=False,
            hybrid_reason="",
            candidate_libraries=[],
            library_verified=False,
        )

    if risk_class == RiskClass.UNKNOWN or risk_class == "unknown":
        if algo_upper == "NONE":
            rationale = (
                "Unsigned JWT token (alg none) omits cryptographic signatures. "
                "This is a classical authentication issue rather than a quantum vulnerability; "
                "confirm whether unsigned tokens are intentionally permitted in this context."
            )
        else:
            rationale = (
                f"Review cryptographic operation for {algorithm}; risk classification is unknown "
                "and requires manual verification before selecting any algorithm replacement."
            )
        return _build_rec(
            pqc_algorithm=None,
            fips_standard=None,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=rationale,
            hybrid=False,
            hybrid_reason="",
            candidate_libraries=[],
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 4. Keygen Operation (Point 3)
    # Rule: Do not assign pqc_algorithm or fips_standard to keygen findings.
    # Purpose must be determined from related findings in the same file.
    # -------------------------------------------------------------------------
    if operation in (Operation.KEYGEN, "keygen"):
        is_rsa = any(r in algo_upper for r in ("RSA", "RS256", "RS384", "RS512"))
        vuln_mech = "factoring" if is_rsa else "discrete logarithms"
        return _build_rec(
            pqc_algorithm=None,
            fips_standard=None,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=(
                f"Asymmetric key generation for {algorithm} is vulnerable to Shor's algorithm via {vuln_mech}. "
                "The specific purpose of key generation must be determined from related findings (sign, key exchange, encrypt) "
                "in the same file before selecting a post-quantum replacement."
            ),
            hybrid=True,
            hybrid_reason=(
                "Dual or hybrid key generation may be needed if legacy verifiers or peer systems do not yet "
                "support post-quantum credentials; composite mechanisms are not currently standardized by NIST."
            ),
            candidate_libraries=["liboqs-python"],
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 5. RSA Asymmetric Encryption or Key Transport (Point 1 & 8)
    # Rule: Map to "KEM plus symmetric encryption (hybrid public-key encryption), not a direct swap".
    # -------------------------------------------------------------------------
    if "RSA" in algo_upper and operation in ("encrypt", "decrypt"):
        return _build_rec(
            pqc_algorithm="KEM plus symmetric encryption (hybrid public-key encryption), not a direct swap",
            fips_standard=FIPSStandard.ML_KEM,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=(
                "RSA is vulnerable to Shor's algorithm via factoring. "
                "Engineering notice: This is not a direct swap. NIST standards specify Key Encapsulation "
                "Mechanisms (KEMs), not public-key encryption. Migrate RSA encryption or key transport to "
                "KEM plus symmetric encryption (hybrid public-key encryption), not a direct swap: use NIST FIPS 203 "
                "ML-KEM-768 (suggested default, Category 3; not derived from the current key size) to encapsulate "
                "a shared key, followed by AES-256-GCM for data encryption."
            ),
            hybrid=True,
            hybrid_reason=(
                "A KEM plus symmetric encryption architecture (hybrid public-key encryption) is required because "
                "post-quantum KEMs encapsulate a shared key rather than directly encrypting arbitrary plaintext."
            ),
            candidate_libraries=["liboqs-python"],
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 6. Key Exchange (DH, ECDH, X25519, X448) (Point 4, 5, 8)
    # Rule: Map to ML-KEM-768 (suggested default, Category 3).
    # -------------------------------------------------------------------------
    if operation in (Operation.KEY_EXCHANGE, "key-exchange"):
        return _build_rec(
            pqc_algorithm="ML-KEM-768",
            fips_standard=FIPSStandard.ML_KEM,
            conservative_algorithm=None,
            conservative_fips=None,
            classical_replacement=None,
            rationale=(
                f"{algorithm} is vulnerable to Shor's algorithm via discrete logarithms. "
                "Replace key agreement with NIST FIPS 203 ML-KEM-768 "
                "(suggested default, Category 3; not derived from the current key size)."
            ),
            hybrid=True,
            hybrid_reason=(
                f"Hybrid key exchange (combining classical {algorithm} with ML-KEM-768 per NIST SP 800-227) "
                "may be required during transition if network protocol compatibility or defense in depth is needed."
            ),
            candidate_libraries=["liboqs-python"],
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 7. Digital Signatures (RSA, ECDSA, Ed25519, DSA, JWT RS256/ES256/EdDSA) (Point 4, 5, 7, 8)
    # Rule: Map to ML-DSA-65 (suggested default, Category 3), SLH-DSA-SHA2-128s conservative option.
    # -------------------------------------------------------------------------
    if operation in (Operation.SIGN, Operation.VERIFY, "sign", "verify"):
        is_rsa = any(r in algo_upper for r in ("RSA", "RS256", "RS384", "RS512"))
        vuln_mech = "factoring" if is_rsa else "discrete logarithms"
        return _build_rec(
            pqc_algorithm="ML-DSA-65",
            fips_standard=FIPSStandard.ML_DSA,
            conservative_algorithm="SLH-DSA-SHA2-128s",
            conservative_fips=FIPSStandard.SLH_DSA,
            classical_replacement=None,
            rationale=(
                f"Digital signature scheme {algorithm} is vulnerable to Shor's algorithm via {vuln_mech}. "
                "Primary replacement is NIST FIPS 204 ML-DSA-65 (suggested default, Category 3; not derived from the current key size). "
                "For high-security verification environments where conservative hash-based assumptions are preferred, "
                "NIST FIPS 205 SLH-DSA-SHA2-128s serves as the conservative alternative. Priority defaults to medium; "
                "high priority applies only to long-lived verification contexts (certificates, code signing, firmware), "
                "which the scanner cannot determine."
            ),
            hybrid=True,
            hybrid_reason=(
                "Dual or composite signatures combining a classical signature with ML-DSA may be needed if legacy "
                "verifiers or protocols cannot process pure post-quantum signatures; composite signatures are not currently "
                "standardized by NIST."
            ),
            candidate_libraries=["liboqs-python"],
            library_verified=False,
        )

    # -------------------------------------------------------------------------
    # 8. Fallback
    # -------------------------------------------------------------------------
    return _build_rec(
        pqc_algorithm=None,
        fips_standard=None,
        conservative_algorithm=None,
        conservative_fips=None,
        classical_replacement=None,
        rationale=f"Review cryptographic operation for {algorithm} and determine remediation path according to NIST PQC standards.",
        hybrid=False,
        hybrid_reason="",
        candidate_libraries=[],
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

    all_findings = _extract_val(scan, "findings", []) or []
    findings = [
        f
        for f in all_findings
        if str(_extract_val(f, "operation", "")).strip().lower() != Operation.DEPENDENCY.value
    ]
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
        "review": 0,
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
