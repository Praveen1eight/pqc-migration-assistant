# Python Crypto Scanner Limitations

## Overview
The Python language adapter (`backend/app/scanner/adapters/python_adapter.py`) uses Python's standard library `ast` module for purely static analysis. Scanned code is never imported, loaded, or executed on the host system.

## Golden File Coverage (Scanner v0.3.2)
In the synthetic test suite (`sample_repos/python_crypto/expected_findings.json`):
- **Detected**: 45 / 45 expected findings across all 7 test files (`cryptography_asymmetric.py`, `cryptography_symmetric_and_hashes.py`, `hashlib_refs_and_hmac.py`, `hashlib_usage.py`, `pycryptodome_usage.py`, `ssl_and_jwt.py`, `s3_regression_cases.py`).
- **Traps**: 0 false positives detected in `traps_no_findings.py` (comment references, docstring references, string literals, variable naming traps, `hashlib._Hash` type annotations, list/tuple/set membership comparisons, string comparisons, local `sha1` symbols, `TLSVersion.TLSv1_2`/`TLSv1_3`, `SSLContext.load_cert_chain`/`load_verify_locations`, shadowed local loader functions, and generic `candidate.verify` wrappers). Unit tests in `tests/test_python_adapter.py` additionally verify narrow `Ed25519`/`Ed448` detection and CRL/mixed-union traps.
- **Missed from golden file**: 0 items.

> **Note on Corpus Tuning & Validation**: Scanner changes in `0.3.0`–`0.3.2` were tuned on the same 13-repository open-source Python corpus, guided in part by unverified AI triage notes. Human labeling of production findings and version diffs is still pending, so precision and recall on real-world repositories remain unmeasured.

## Known Technical Limitations

### 1. Dynamic Algorithm & Key Selection
- **Limitation**: If cryptographic algorithm names, curves, or key sizes are loaded dynamically at runtime (e.g. `os.environ.get("JWT_ALGO")`, database lookups, or configuration dictionaries), static AST cannot resolve the runtime string.
- **Handling**: Emitted as `potential` or skipped if the call argument cannot be statically traced to a supported cryptographic provider.

### 2. Cross-File Symbol Resolution
- **Limitation**: The adapter operates on single-file AST parsing. While it resolves intra-file imports, aliases (`import x as y`, `from x import y as z`), and local variable assignments (such as `parameters = dh.generate_parameters(...)` followed by `parameters.generate_private_key()`), it does not construct a global cross-module call graph.
- **Impact**: Keys, ciphers, or parameters instantiated in one module and passed across module boundaries are evaluated within the consumer module with reduced context.

### 3. Dynamic Execution & Reflection
- **Limitation**: Dynamic invocation mechanisms such as `__import__`, `importlib.import_module()`, `eval()`, `exec()`, or `getattr(module, dynamic_name)()` cannot be statically inspected.
- **Handling**: These patterns are intentionally not evaluated to maintain determinism and host isolation.

### 4. Dynamic Key Size and Curve Computation
- **Limitation**: When key sizes or curves are computed via expressions or functions (e.g. `RSA.generate(get_key_size())` or `ec.generate_private_key(select_curve())`), the algorithm is detected, but specific parameters (`key_size`, `curve`) remain unpopulated or default to `unknown`.

### 5. Wire Protocol & Runtime SSL Negotiation
- **Limitation**: Static analysis detects explicit configuration parameters (e.g. `PROTOCOL_TLSv1`, `PROTOCOL_SSLv23`, `minimum_version = TLSv1`, `verify_mode = CERT_NONE`). Wire-level TLS negotiation, server cipher suite preferences, or runtime protocol downgrades cannot be validated statically.
- **PROTOCOL_SSLv23 Confidence**: `ssl.PROTOCOL_SSLv23` is lowered to `Confidence.POTENTIAL` with the explanation `"deprecated alias of PROTOCOL_TLS, negotiates the best available version"` because the actual negotiated TLS version depends on runtime peer/server capabilities and socket options rather than the constant alone.

### 6. Unresolved Import Confidence Downgrading
- **Limitation**: Calls matching cryptographic method names (e.g. `RSA.generate(...)`, `Cipher(...)`) without a verifiable top-level import of the respective library (`cryptography`, `Crypto`, `Cryptodome`) are downgraded to `Confidence.POTENTIAL` to avoid false positives from identically named user-defined classes.

### 7. Custom Crypto Wrappers, Pure-Python Implementations & C-Extensions
- **Limitation**: Custom or pure-Python cryptographic libraries implementing primitives directly in arithmetic/bit-twiddling (such as `python-rsa` or pure-Python `ecdsa` implementing asymmetric operations without calling `cryptography` or `PyCryptodome`), proprietary wrappers, C-extensions, or foreign function interfaces (`ctypes`, `cffi`) are not identified at the math-primitive level by this adapter.
- **Note**: Dependency manifest analysis still flags recognized package declarations where present, and standard library hash references (`hashlib`) used by such packages are detected.

### 8. Data Confidentiality Lifetime & Operational Purpose
- **Limitation**: The scanner evaluates code statically and cannot know how long the data must stay confidential. Consequently, it cannot determine whether encrypted records or key exchanges require urgent retrospective protection against harvest-now-decrypt-later attacks beyond baseline operational heuristics.
- **Digital Signatures & Key Generation**: The scanner cannot determine whether digital signatures or generated keys are intended for short-lived sessions or long-lived authentication (e.g. root certificates, firmware, or code signing). Priority defaults to medium, and the specific purpose of key generation must be inferred from surrounding cryptographic operations.

### 9. Key and Certificate Loading from Files
- **Limitation**: When keys or certificates are loaded from disk or byte streams via `serialization.load_pem_private_key`, `load_der_private_key`, `load_ssh_private_key`, `load_pem_public_key`, `load_der_public_key`, `x509.load_pem_x509_certificate`, or `load_der_x509_certificate`, the underlying cryptographic algorithm (RSA, EC, Ed25519, etc.) depends entirely on the file content.
- **Handling**: The adapter detects these operations statically and emits findings with `operation="key-load"`, `algorithm="unknown (loaded key)"` or `"unknown (certificate)"`, `risk_class="unknown"`, `confidence="potential"`, and priority tier `"review"`, directing the developer to inspect the key file.

### 10. Dynamic `hmac.new` / KDF Digests & HMAC-SHA1 Context
- **Dynamic digests**: Calls to `hmac.new`, `hashlib.pbkdf2_hmac`, and `hashlib.scrypt` are reported only when the digest parameter (`digestmod` / `hash_name`) is a string literal (e.g., `"sha1"`, `"sha256"`) or a direct `hashlib` reference (`hashlib.sha256` or imported `sha1`). When the digest is passed dynamically via a function parameter or unresolved variable (as commonly occurs in helper wrappers such as HOTP/TOTP or OAuth libraries), no finding is emitted for that call.
- **HMAC-SHA1 Risk Nuance**: The risk catalog classifies `SHA-1` as `classical_weak` because of collision attacks against SHA-1 in digital signatures and certificates. However, SHA-1 inside HMAC relies on pseudorandom function properties rather than collision resistance and is not broken by known collision attacks; HMAC findings therefore carry an explanatory note directing developers to check current NIST guidance.

### 11. Dual-Curve OKP Wrappers & Shared Curve Dispatch
- **Limitation**: Helper wrappers that support multiple Edwards curves in the same module or class (for example `Ed25519PrivateKey | Ed448PrivateKey` or `AllowedOKPKeys` in `PyJWT`) cannot have their specific curve (`Ed25519` vs `Ed448`) resolved without runtime or inter-procedural data-flow tracking.
- **Handling (v0.3.2+)**: When `.sign(...)` or `.verify(...)` has explicit Ed25519/Ed448 type evidence (strict parameter/variable annotations, pure Ed `TypeAlias`/`Union`, positive `isinstance` narrowing, or `cryptography` certificate/SSH builders signing with a tracked Ed key) and the curve is ambiguous across `Ed25519` and `Ed448`, the scanner reports `"Ed25519 or Ed448"` with `Confidence.POTENTIAL`. Unannotated generic wrapper calls (such as `candidate.verify(sig, data)`) and non-Ed builders are not flagged. X25519/X448 dual-curve dispatch and cross-file parameter types remain uninferred.

## Known False Negatives

### 1. Key Passed as Function Parameter
- **Scenario**: A function receives a private key object as a parameter and calls `key.sign(data, pad, hashes.SHA256())`.
- **Limitation**: The adapter performs intra-file AST analysis without inter-procedural type inference or caller call-graph tracking. Because the parameter `key` has no local binding to a cryptographic key constructor in local scope, the adapter cannot determine that `key` is an asymmetric key and reports nothing (0 findings). (Test is marked `xfail`).

### 2. Resolved: Padding Built in a Separate Variable
- **Resolution**: The AST visitor now tracks assignments to variables in local scope (`visit_Assign`) that resolve to cryptography padding calls or attributes (`padding.PSS`, `padding.PKCS1v15`, `padding.OAEP`). When a locally instantiated key calls `key.sign(data, pad, hashes.SHA256())`, the padding argument is resolved via AST scope tracking, accurately emitting an RSA signature finding with confirmed confidence. Variable naming traps (such as `padding_bytes`), literal strings (`"PSS"`), and docstrings do not trigger findings.

