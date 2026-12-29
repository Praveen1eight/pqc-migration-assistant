"""
Deterministic cryptographic risk catalog.

Maps cryptographic algorithms, key sizes, and elliptic curves to their quantum risk
classification and supported operation types.

Rules:
- Quantum-vulnerable: RSA, DH, ECDH, ECDSA, ECC, DSA, Ed25519, X25519 (Shor-broken).
- Quantum-reduced margin: AES-128 (Grover halves key bits), SHA-256 in collision contexts.
- No known quantum risk: AES-256, ChaCha20, SHA-384, SHA-512, SHA3, SHAKE.
- Classically weak: MD5, SHA-1, DES, 3DES, RC4, deprecated TLS protocols (TLSv1, SSLv23).

Strict compliance note: The terms 'safe' and 'secure' are never used anywhere in this catalog.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from app.models.finding import Operation, RiskClass


@dataclass(frozen=True)
class CatalogEntry:
    """Deterministic cryptographic catalog entry defining quantum risk and supported operations."""

    canonical_name: str
    risk_class: RiskClass
    operations: tuple[Operation, ...]
    rationale: str
    key_size_bits: int | None = None
    curve: str | None = None
    pqc_replacement: str | None = None


# Core catalog table mapping canonical identifiers to metadata
ALGORITHM_CATALOG: Final[dict[str, CatalogEntry]] = {
    # --- Asymmetric: Quantum-Vulnerable (Shor's algorithm) ---
    "RSA": CatalogEntry(
        canonical_name="RSA",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(
            Operation.KEYGEN,
            Operation.SIGN,
            Operation.VERIFY,
            Operation.ENCRYPT,
            Operation.DECRYPT,
        ),
        rationale="Integer factorization is broken in polynomial time by Shor's quantum algorithm.",
        pqc_replacement="FIPS 203 ML-KEM or FIPS 204 ML-DSA",
    ),
    "DH": CatalogEntry(
        canonical_name="DH",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.KEY_EXCHANGE),
        rationale="Finite-field discrete logarithm problem is broken in polynomial time by Shor's quantum algorithm.",
        pqc_replacement="FIPS 203 ML-KEM",
    ),
    "ECDH": CatalogEntry(
        canonical_name="ECDH",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.KEY_EXCHANGE),
        rationale="Elliptic-curve discrete logarithm problem is broken in polynomial time by Shor's quantum algorithm.",
        pqc_replacement="FIPS 203 ML-KEM or hybrid classical+PQC",
    ),
    "ECDSA": CatalogEntry(
        canonical_name="ECDSA",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.SIGN, Operation.VERIFY),
        rationale="Elliptic-curve discrete logarithm signature scheme is broken in polynomial time by Shor's quantum algorithm.",
        pqc_replacement="FIPS 204 ML-DSA or FIPS 205 SLH-DSA",
    ),
    "ECC": CatalogEntry(
        canonical_name="ECC",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(
            Operation.KEYGEN,
            Operation.KEY_EXCHANGE,
            Operation.SIGN,
            Operation.VERIFY,
        ),
        rationale="Generic elliptic-curve cryptography relies on discrete logarithms broken by Shor's algorithm.",
        pqc_replacement="FIPS 203 ML-KEM or FIPS 204 ML-DSA",
    ),
    "ECDSA/ECDH": CatalogEntry(
        canonical_name="ECDSA/ECDH",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(
            Operation.KEYGEN,
            Operation.KEY_EXCHANGE,
            Operation.SIGN,
            Operation.VERIFY,
        ),
        rationale="Elliptic Curve key generation is vulnerable to discrete logarithm resolution via Shor's algorithm.",
        pqc_replacement="Replace EC key generation with FIPS 203 ML-KEM or FIPS 204 ML-DSA.",
    ),
    "DSA": CatalogEntry(
        canonical_name="DSA",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.SIGN, Operation.VERIFY),
        rationale="Discrete logarithm digital signature algorithm is broken in polynomial time by Shor's quantum algorithm.",
        pqc_replacement="FIPS 204 ML-DSA or FIPS 205 SLH-DSA",
    ),
    "Ed25519": CatalogEntry(
        canonical_name="Ed25519",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.SIGN, Operation.VERIFY),
        rationale="Edwards-curve digital signature algorithm on Curve25519 is broken by Shor's quantum algorithm.",
        curve="Ed25519",
        pqc_replacement="FIPS 204 ML-DSA or FIPS 205 SLH-DSA",
    ),
    "X25519": CatalogEntry(
        canonical_name="X25519",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.KEY_EXCHANGE),
        rationale="Montgomery-curve Diffie-Hellman key agreement on Curve25519 is broken by Shor's quantum algorithm.",
        curve="X25519",
        pqc_replacement="FIPS 203 ML-KEM or hybrid X25519+ML-KEM-768",
    ),
    "Ed448": CatalogEntry(
        canonical_name="Ed448",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.SIGN, Operation.VERIFY),
        rationale="Edwards-curve digital signature algorithm on Curve448 is broken by Shor's quantum algorithm.",
        curve="Ed448",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "X448": CatalogEntry(
        canonical_name="X448",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.KEYGEN, Operation.KEY_EXCHANGE),
        rationale="Montgomery-curve Diffie-Hellman key agreement on Curve448 is broken by Shor's quantum algorithm.",
        curve="X448",
        pqc_replacement="FIPS 203 ML-KEM",
    ),

    # --- Symmetric Ciphers: Quantum-Reduced Margin ---
    "AES-128": CatalogEntry(
        canonical_name="AES-128",
        risk_class=RiskClass.QUANTUM_REDUCED_MARGIN,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="Grover's quantum search reduces effective key strength from 128 bits down to 64 bits.",
        key_size_bits=128,
        pqc_replacement="AES-256 (provides 128-bit quantum resistance margin)",
    ),
    "AES-192": CatalogEntry(
        canonical_name="AES-192",
        risk_class=RiskClass.QUANTUM_REDUCED_MARGIN,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="Grover's quantum search reduces effective key strength from 192 bits down to 96 bits.",
        key_size_bits=192,
        pqc_replacement="AES-256",
    ),
    "AES": CatalogEntry(
        canonical_name="AES",
        risk_class=RiskClass.QUANTUM_REDUCED_MARGIN,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="Unspecified AES key size requires verification of 256-bit key length; Grover's algorithm roughly halves symmetric key-search strength.",
        pqc_replacement="AES-256",
    ),

    # --- Symmetric Ciphers: No Known Quantum Risk ---
    "AES-256": CatalogEntry(
        canonical_name="AES-256",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="Maintains 128-bit resistance level under Grover's quantum search with no known polynomial attacks.",
        key_size_bits=256,
        pqc_replacement=None,
    ),
    "ChaCha20": CatalogEntry(
        canonical_name="ChaCha20",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="256-bit stream cipher maintains a 128-bit post-quantum resistance margin against Grover's algorithm.",
        key_size_bits=256,
        pqc_replacement=None,
    ),

    # --- Conventionally Weak Ciphers ---
    "DES": CatalogEntry(
        canonical_name="DES",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="Conventionally weak 56-bit key space vulnerable to classical brute-force exhaustion attacks.",
        key_size_bits=56,
        pqc_replacement="AES-256-GCM",
    ),
    "3DES": CatalogEntry(
        canonical_name="3DES",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="Conventionally weak 64-bit block cipher vulnerable to Sweet32 classical birthday collision attacks.",
        key_size_bits=168,
        pqc_replacement="AES-256-GCM",
    ),
    "RC4": CatalogEntry(
        canonical_name="RC4",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.ENCRYPT, Operation.DECRYPT),
        rationale="Conventionally weak stream cipher with severe statistical keystream biases prohibited by RFC 7465.",
        pqc_replacement="AES-256-GCM",
    ),

    # --- Conventionally Weak Hashes ---
    "MD5": CatalogEntry(
        canonical_name="MD5",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.HASH,),
        rationale="Conventionally broken hash function with practical classical collision attacks.",
        pqc_replacement="SHA-256, SHA-384, or SHA-512",
    ),
    "SHA-1": CatalogEntry(
        canonical_name="SHA-1",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.HASH,),
        rationale="Conventionally weak hash function with demonstrated practical collision attacks.",
        pqc_replacement="SHA-256, SHA-384, or SHA-512",
    ),

    # --- Hash Functions: No Known Quantum Risk / Reduced Margin Context ---
    "SHA-256": CatalogEntry(
        canonical_name="SHA-256",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Provides about 128-bit quantum preimage resistance under Grover's algorithm (reduced from 256-bit classical preimage strength).",
        pqc_replacement=None,
    ),
    "SHA-256-COLLISION": CatalogEntry(
        canonical_name="SHA-256-COLLISION",
        risk_class=RiskClass.QUANTUM_REDUCED_MARGIN,
        operations=(Operation.HASH,),
        rationale="Quantum BHT collision algorithm reduces effective collision resistance of 256-bit hash to 85 bits.",
        pqc_replacement="SHA-384 or SHA-512",
    ),
    "SHA-384": CatalogEntry(
        canonical_name="SHA-384",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Provides about 192-bit quantum preimage resistance under Grover's algorithm (reduced from 384-bit classical preimage strength).",
        pqc_replacement=None,
    ),
    "SHA-512": CatalogEntry(
        canonical_name="SHA-512",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Provides about 256-bit quantum preimage resistance under Grover's algorithm (reduced from 512-bit classical preimage strength).",
        pqc_replacement=None,
    ),
    "SHA3-256": CatalogEntry(
        canonical_name="SHA3-256",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Keccak sponge construction provides about 128-bit quantum preimage resistance under Grover's algorithm (reduced from 256-bit classical preimage strength).",
        pqc_replacement=None,
    ),
    "SHA3-384": CatalogEntry(
        canonical_name="SHA3-384",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Keccak sponge construction provides about 192-bit quantum preimage resistance under Grover's algorithm (reduced from 384-bit classical preimage strength).",
        pqc_replacement=None,
    ),
    "SHA3-512": CatalogEntry(
        canonical_name="SHA3-512",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Keccak sponge construction provides about 256-bit quantum preimage resistance under Grover's algorithm (reduced from 512-bit classical preimage strength).",
        pqc_replacement=None,
    ),
    "SHAKE128": CatalogEntry(
        canonical_name="SHAKE128",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Extendable-output function (XOF) whose classical and quantum strength depends on the requested output length and capacity; Grover's algorithm roughly halves preimage search strength.",
        pqc_replacement=None,
    ),
    "SHAKE256": CatalogEntry(
        canonical_name="SHAKE256",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.HASH,),
        rationale="Extendable-output function (XOF) whose classical and quantum strength depends on the requested output length and capacity; Grover's algorithm roughly halves preimage search strength.",
        pqc_replacement=None,
    ),

    # --- Protocols & TLS Configurations ---
    "TLSv1": CatalogEntry(
        canonical_name="TLSv1",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.TLS_CONFIG,),
        rationale="Deprecated protocol version prohibited by RFC 8996 with CBC and handshake weaknesses.",
        pqc_replacement="TLS 1.3 with post-quantum hybrid key exchange",
    ),
    "TLSv1_1": CatalogEntry(
        canonical_name="TLSv1_1",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.TLS_CONFIG,),
        rationale="Deprecated TLS 1.1 protocol version prohibited by RFC 8996.",
        pqc_replacement="TLS 1.3 with post-quantum hybrid key exchange",
    ),
    "SSLv23": CatalogEntry(
        canonical_name="SSLv23",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.TLS_CONFIG,),
        rationale="Deprecated legacy SSL protocol configuration alias susceptible to version downgrade.",
        pqc_replacement="TLS 1.3",
    ),
    "CERT_NONE": CatalogEntry(
        canonical_name="CERT_NONE",
        risk_class=RiskClass.CLASSICAL_WEAK,
        operations=(Operation.TLS_CONFIG,),
        rationale="Disabling certificate verification permits man-in-the-middle attacks.",
        pqc_replacement="Enable certificate validation using ssl.CERT_REQUIRED with trusted CA bundle.",
    ),

    # --- Token Algorithms (PyJWT / JOSE) ---
    "RS256": CatalogEntry(
        canonical_name="RS256",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="RSASSA-PKCS1-v1_5 signature scheme is vulnerable to integer factorization on quantum computers.",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "PS256": CatalogEntry(
        canonical_name="PS256",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="RSASSA-PSS signature scheme is vulnerable to integer factorization on quantum computers.",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "EdDSA": CatalogEntry(
        canonical_name="EdDSA",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="Edwards-curve digital signature algorithm is broken in polynomial time by Shor's quantum algorithm.",
        pqc_replacement="FIPS 204 ML-DSA or FIPS 205 SLH-DSA",
    ),
    "RS384": CatalogEntry(
        canonical_name="RS384",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="RSASSA-PKCS1-v1_5 with SHA-384 is vulnerable to integer factorization on quantum computers.",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "RS512": CatalogEntry(
        canonical_name="RS512",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="RSASSA-PKCS1-v1_5 with SHA-512 is vulnerable to integer factorization on quantum computers.",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "ES256": CatalogEntry(
        canonical_name="ES256",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="ECDSA over P-256 is vulnerable to elliptic-curve discrete logarithm on quantum computers.",
        curve="P-256",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "ES384": CatalogEntry(
        canonical_name="ES384",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="ECDSA over P-384 is vulnerable to elliptic-curve discrete logarithm on quantum computers.",
        curve="P-384",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "ES512": CatalogEntry(
        canonical_name="ES512",
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="ECDSA over P-521 is vulnerable to elliptic-curve discrete logarithm on quantum computers.",
        curve="P-521",
        pqc_replacement="FIPS 204 ML-DSA",
    ),
    "HS256": CatalogEntry(
        canonical_name="HS256",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="HMAC-SHA256 symmetric message authentication has no known polynomial quantum attack.",
        key_size_bits=256,
        pqc_replacement=None,
    ),
    "HS384": CatalogEntry(
        canonical_name="HS384",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="HMAC-SHA384 symmetric message authentication has no known polynomial quantum attack.",
        key_size_bits=384,
        pqc_replacement=None,
    ),
    "HS512": CatalogEntry(
        canonical_name="HS512",
        risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
        operations=(Operation.SIGN, Operation.VERIFY),
        rationale="HMAC-SHA512 symmetric message authentication has no known polynomial quantum attack.",
        key_size_bits=512,
        pqc_replacement=None,
    ),
}

# Elliptic curve normalization map: all curves are quantum-vulnerable
CURVE_CATALOG: Final[dict[str, str]] = {
    # NIST curves
    "SECP256R1": "P-256",
    "P-256": "P-256",
    "PRIME256V1": "P-256",
    "SECP384R1": "P-384",
    "P-384": "P-384",
    "SECP521R1": "P-521",
    "P-521": "P-521",
    # Koblitz curves
    "SECP256K1": "secp256k1",
    # Edwards curves
    "ED25519": "Ed25519",
    "ED448": "Ed448",
    # Montgomery curves
    "CURVE25519": "X25519",
    "X25519": "X25519",
    "CURVE448": "X448",
    "X448": "X448",
    # Brainpool curves
    "BRAINPOOLP256R1": "brainpoolP256r1",
    "BRAINPOOLP384R1": "brainpoolP384r1",
    "BRAINPOOLP512R1": "brainpoolP512r1",
}

# Alias resolution mapping variant spellings and imports to canonical catalog keys
ALGORITHM_ALIASES: Final[dict[str, str]] = {
    "SHA1": "SHA-1",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
    "SHAKE_128": "SHAKE128",
    "SHAKE_256": "SHAKE256",
    "SHAKE128": "SHAKE128",
    "SHAKE256": "SHAKE256",
    "DES3": "3DES",
    "TRIPLEDES": "3DES",
    "TRIPLE_DES": "3DES",
    "CHACHA": "ChaCha20",
    "CHACHA20POLY1305": "ChaCha20",
    "DIFFIE_HELLMAN": "DH",
    "DIFFIEHELLMAN": "DH",
    "ELLIPTIC_CURVE": "ECC",
    "PROTOCOL_TLSV1": "TLSv1",
    "PROTOCOL_TLSV1_1": "TLSv1_1",
    "PROTOCOL_SSLV23": "SSLv23",
}


def normalize_algorithm_name(name: str) -> str:
    """Normalize algorithm identifier for deterministic catalog lookup."""
    clean = name.strip()
    # Check direct canonical match
    if clean in ALGORITHM_CATALOG:
        return clean

    # Check case-insensitive canonical match
    upper = clean.upper()
    for canonical in ALGORITHM_CATALOG:
        if canonical.upper() == upper:
            return canonical

    # Check alias lookup
    normalized_alias = upper.replace(" ", "_").replace("-", "_")
    if normalized_alias in ALGORITHM_ALIASES:
        return ALGORITHM_ALIASES[normalized_alias]
    if upper in ALGORITHM_ALIASES:
        return ALGORITHM_ALIASES[upper]

    # Handle prefixed names (e.g., AES-CBC, AES-GCM -> AES)
    if upper.startswith("AES"):
        if "128" in upper:
            return "AES-128"
        if "192" in upper:
            return "AES-192"
        if "256" in upper:
            return "AES-256"
        return "AES"

    return clean


def get_catalog_entry(
    algorithm: str,
    *,
    key_size_bits: int | None = None,
    curve: str | None = None,
    is_collision_context: bool = False,
) -> CatalogEntry | None:
    """Look up deterministic catalog entry by algorithm, key size, and curve parameters."""
    normalized = normalize_algorithm_name(algorithm)

    # Contextual check: SHA-256 in collision context
    if normalized == "SHA-256" and is_collision_context:
        return ALGORITHM_CATALOG["SHA-256-COLLISION"]

    # Key size resolution for AES
    if normalized in ("AES", "AES-128", "AES-192", "AES-256") and key_size_bits is not None:
        if key_size_bits == 256:
            return ALGORITHM_CATALOG["AES-256"]
        if key_size_bits == 192:
            return ALGORITHM_CATALOG["AES-192"]
        if key_size_bits == 128:
            return ALGORITHM_CATALOG["AES-128"]

    if normalized in ALGORITHM_CATALOG:
        return ALGORITHM_CATALOG[normalized]

    # Curve lookup if curve supplied
    if curve:
        clean_curve = curve.strip().upper().replace("-", "").replace("_", "")
        if clean_curve in CURVE_CATALOG:
            return ALGORITHM_CATALOG["ECC"]

    return None


def classify_algorithm(
    algorithm: str,
    *,
    key_size_bits: int | None = None,
    curve: str | None = None,
    is_collision_context: bool = False,
) -> RiskClass:
    """
    Deterministic classification of cryptographic algorithms into quantum risk classes.

    Returns UNKNOWN if the algorithm is not recognized in the catalog.
    """
    entry = get_catalog_entry(
        algorithm,
        key_size_bits=key_size_bits,
        curve=curve,
        is_collision_context=is_collision_context,
    )
    if entry is not None:
        return entry.risk_class

    return RiskClass.UNKNOWN


def get_supported_operations(algorithm: str) -> tuple[Operation, ...]:
    """Return the tuple of supported operations for the algorithm, or empty tuple if unknown."""
    entry = get_catalog_entry(algorithm)
    if entry is not None:
        return entry.operations
    return ()
