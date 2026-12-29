"""
NO-FINDING TRAPS TEST FILE.

This docstring mentions RSA, ECDSA, ECDH, Diffie-Hellman, Ed25519, X25519,
MD5, SHA1, DES3, and AES-256. A correct AST scanner must NOT produce any findings
from this docstring.
"""


import hashlib


def trap_comments_and_variable_names():
    # Comment mentioning RSA-2048 and ECDSA P-256: do not flag this!
    # TODO: Migrate all DH and 3DES keys to ML-KEM and ML-DSA
    rsa_key_name = "legacy_rsa_public_key_reference"
    ecdsa_curve_id = "SECP256R1"
    sha1_log_header = "SHA1: deprecated hash output"
    md5_checksum_path = "/tmp/cache/md5_checksum.txt"
    des3_block_mode = "DES3-CBC-DISABLED"
    chacha20_dummy_label = "ChaCha20_Config_V1"

    return {
        "rsa": rsa_key_name,
        "ec": ecdsa_curve_id,
        "sha1": sha1_log_header,
        "md5": md5_checksum_path,
        "des3": des3_block_mode,
        "chacha": chacha20_dummy_label,
    }


def trap_string_literals_and_print_messages():
    # String literals containing algorithm names
    log_message = "Audit notice: RSA, DSA, and MD5 algorithms must be audited."
    config_entry = "feature_flag: enable_ed25519_support=false"
    error_message = "Error: Invalid X25519 key exchange payload received"

    print(log_message)
    print(config_entry)
    print(error_message)


class TrapClassWithCryptoNames:
    """Class named after RSA and MD5 but contains no cryptographic operations."""

    rsa_identifier: str = "RSA_SIMULATION_STUB"
    ecdh_public_param: str = "ECDH_DUMMY_STRING"

    def verify_nothing(self):
        # Function named verify but performs no cryptography
        return "verification_success_string"


def trap_annotations_comparisons_and_local_sha1(
    digest: hashlib._Hash | None = None,
    algo_name: str = "sha1",
) -> hashlib._Hash | None:
    # "hashlib.md5" in a comment and string literal must produce 0 findings
    _ = "hashlib.md5"
    annotated_var: hashlib._Hash | None = digest

    # Comparisons against strings or hashlib members must produce 0 findings
    if algo_name == "sha1" or algo_name == "SHA1":
        pass
    if digest in [hashlib.md5, hashlib.shake_128]:
        raise ValueError("Unsupported digest")
    if digest not in [hashlib.md5, hashlib.sha1] and digest is not hashlib.md5:
        pass
    if digest in (hashlib.sha256, hashlib.sha384):
        raise ValueError("Tuple comparison trap")
    if digest not in {hashlib.md5, hashlib.sha1}:
        pass

    # Local name/function called sha1 (not imported from hashlib) must produce 0 findings
    def sha1(val: bytes) -> bytes:
        return val

    local_ref = sha1
    return local_ref(b"noop") if annotated_var else None


def trap_s3_tls_keyload_shadowing_and_method_wrappers(ctx, candidate, pem_bytes: bytes, cert_bytes: bytes):
    import ssl
    from cryptography.hazmat.primitives.asymmetric import ed25519

    # Modern TLS versions containing 'TLSv1' substring must produce 0 findings
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    # SSLContext file-loading methods must not be flagged as key-load
    ctx.load_cert_chain("cert.pem", "key.pem")
    ctx.load_verify_locations("ca.pem")

    # Local functions shadowing cryptography loader names must produce 0 findings
    def load_pem_private_key(data: bytes, password=None):
        return data

    def load_pem_x509_certificate(data: bytes):
        return data

    _ = load_pem_private_key(pem_bytes, password=None)
    _ = load_pem_x509_certificate(cert_bytes)

    # Generic candidate.verify wrapper with ed25519 imported must produce 0 findings
    _ = ed25519
    return candidate.verify(b"sig", b"data")

