# Python Crypto Scanner Limitations

## Overview
The Python language adapter (`backend/app/scanner/adapters/python_adapter.py`) uses Python's standard library `ast` module for purely static analysis. Scanned code is never imported, loaded, or executed on the host system.

## Golden File Coverage
In the synthetic test suite (`sample_repos/python_crypto/expected_findings.json`):
- **Detected**: 32 / 32 expected findings across all 5 test files (`cryptography_asymmetric.py`, `cryptography_symmetric_and_hashes.py`, `hashlib_usage.py`, `pycryptodome_usage.py`, `ssl_and_jwt.py`).
- **Traps**: 0 false positives detected in `traps_no_findings.py` (comment references, docstring references, string literals, variable naming traps).
- **Missed from golden file**: 0 items.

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

### 6. Unresolved Import Confidence Downgrading
- **Limitation**: Calls matching cryptographic method names (e.g. `RSA.generate(...)`, `Cipher(...)`) without a verifiable top-level import of the respective library (`cryptography`, `Crypto`, `Cryptodome`) are downgraded to `Confidence.POTENTIAL` to avoid false positives from identically named user-defined classes.

### 7. Custom Crypto Wrappers & C-Extensions
- **Limitation**: Proprietary wrappers, custom C-extensions, or direct foreign function interfaces (`ctypes`, `cffi`) wrapping OpenSSL or native crypto libraries that do not expose standard Python APIs are not identified by this adapter.
