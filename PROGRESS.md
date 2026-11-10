# Project Progress & Status

## Current Phase
**Phase 2: Repo Intelligence** (Python adapter complete)

---

## Steps Completed

### Backend & Architecture (Phase 1)
- **Step 1 — Foundation & Skeleton**:
  - FastAPI application factory with lifespan and CORS middleware.
  - Pydantic Settings management reading `.env` safely.
  - Liveness probe endpoint `GET /api/v1/health`.
  - Python 3.13 virtual environment (`.venv`) with pinned core dependencies.
- **Step 2 — Pydantic Schemas & Contract**:
  - Defined 6 core schemas: `Finding`, `Project`, `Scan`, `Recommendation`, `Patch`, `MigrationPlan`.
  - Strict enums: `SupportedLanguage`, `RiskClass` (5 states; never "safe" or "secure"), `Operation`, `Confidence`.
  - Validation: non-empty evidence snippets, 1-based line numbering, timezone-aware UTC timestamps.
  - Optional `[ai]` extra kept out of core dependencies.
- **Step 3 — Database, Projects CRUD, & Stats**:
  - Async SQLAlchemy engine and session factory (`backend/app/database.py`).
  - ORM models with cascade deletion (`Project` → `Scan` → `Finding`).
  - Projects CRUD endpoints (`GET /api/v1/projects`, `POST`, `GET /{id}`, `DELETE /{id}`).
  - `GET /api/v1/stats` returning live DB counts (zeros when empty).
  - In-memory SQLite (`aiosqlite`) test setup.
- **Step 4 — Pytest Configuration, Docker Compose, & Docs**:
  - Root `pytest.ini` with `asyncio_mode = "auto"`.
  - Cascade deletion integration tests.
  - `docker-compose.yml` (Postgres 16, localhost-bound `127.0.0.1:5432`, required password via `.env`).
  - Documentation: `README.md`, `.env.example`, `docs/architecture.md`.

### Frontend & Design (Phase 1)
- **Step 5a — Scaffolding**:
  - Vite + React + TypeScript in `frontend/`.
  - Tailwind CSS v3 with `tailwindcss-animate`.
  - shadcn/ui initialized via `components.json`.
- **Step 5c — UI Shell & Routed Pages**:
  - AppLayout with collapsible sidebar and top bar.
  - Keyboard-driven Command Palette (`Ctrl+K`).
  - 11 placeholder pages matching spec.
  - Unified API client (`frontend/src/lib/api.ts`).
- **Theme Restyling**:
  - Dark-teal / electric cyan palette from `docs/design-reference.png`.
  - Outfit geometric sans font installed via `@fontsource/outfit` (weights 400, 500, 600).
  - 20px card radius (`--radius: 20px;`).
  - Reusable `.card-spotlight` top radial gradient utility.
  - Crimson tokens eliminated; risk tokens mapped to red (quantum-vulnerable) and amber (classically weak).
- **Sidebar & Top Bar Restyling**:
  - `.sidebar-gradient` background with subtle borders.
  - Grouped navigation sections: `Overview`, `Analysis`, `Migration`, `System`.
  - Active navigation pill using `.glass-active` with glowing cyan underline.
  - Pill-shaped quick search opening `Ctrl+K`.
  - Neutral "Developer / Security Workspace" chip.
- **Dashboard Layout & Empty States**:
  - Removed duplicate page title.
  - StatCards formatted with Outfit font, sentence-case labels, and flat baseline placeholder.
  - 7 telemetry chart cards with individual "Run a scan to see data" empty states (no fake charts or sample data).

### Repo Intelligence (Phase 2)
- **Step 0 — Synthetic Test Corpus & Ground Truth**:
  - Created `sample_repos/python_crypto/` containing 6 synthetic test files.
  - Created `sample_repos/python_crypto/expected_findings.json` documenting all 32 expected findings.
  - Ground truth covers:
    - `cryptography` asymmetric (RSA, EC, DH, Ed25519, X25519 keygen/sign/exchange).
    - `cryptography` symmetric & hashes (AES-128, AES-256, ChaCha20, MD5, SHA-1, SHA-256).
    - `hashlib` (md5, sha1, sha256, sha3_256, alias `hl.md5`, and `usedforsecurity=False` trap).
    - `PyCryptodome` (`RSA.generate`, `AES.new`, `DES3.new`, and alias `pycrypto_rsa`).
    - `ssl` deprecated protocols (`PROTOCOL_TLSv1`, `PROTOCOL_SSLv23`).
    - `PyJWT` algorithms (`RS256`, `ES256`, `HS256`).
    - Import aliases (`asymmetric_rsa`, `cipher_algos`, `hl`, `pycrypto_rsa`).
    - NO-FINDING traps: algorithm keywords in comments, docstrings, variable names, and string literals (0 false positives).
  - All 32 expected findings validated against Pydantic `FindingBase` schema.
- **Step 1 — Deterministic Cryptographic Catalog (`backend/app/scanner/catalog.py`)**:
  - Deterministic lookup table mapping algorithms, key sizes, and elliptic curves to quantum risk classes and supported operations.
  - Zero AI, zero network calls, deterministic lookup.
  - Strict compliance: forbidden terms "safe" and "secure" strictly excluded from all rationales and comments.
  - Categorization:
    - `quantum_vulnerable`: RSA, DH, ECDH, ECDSA, ECC, DSA, Ed25519, X25519, Ed448, X448, RS256/384/512, ES256/384/512, elliptic curves (P-256, P-384, P-521, secp256k1, Brainpool).
    - `quantum_reduced_margin`: AES-128, AES-192, unspecified AES, SHA-256 in collision contexts.
    - `no_known_quantum_risk`: AES-256, ChaCha20, SHA-256 (preimage), SHA-384, SHA-512, SHA3-256/384/512, SHAKE128/256, HS256/384/512.
    - `classical_weak`: MD5, SHA-1, DES, 3DES, RC4, deprecated TLS protocols (TLSv1, TLSv1_1, SSLv23).
  - 55 unit tests in `tests/test_catalog.py` covering all entries, curves, key size overrides, aliases, operations, forbidden terminology checks, and alignment with all 32 expected findings.

- **Step 2 — Safe Directory Walker, Language Detection, & Adapter Registry**:
  - `backend/app/scanner/walker.py`: Safe directory walker with strict security controls:
    - Never follows or traverses symlinks (prevents circular loops and path traversal attacks).
    - Automatically ignores standard build/cache directories (`.git`, `node_modules`, `.venv`, `__pycache__`, `dist`, `build`, etc.).
    - Configurable limits: `max_files`, `max_file_size_bytes` (skips oversized files), `max_depth`.
  - `backend/app/scanner/language.py`: Extension-based detection for `python`, `java`, `javascript`, `typescript` per `Agents.md`.
  - `backend/app/scanner/base.py`:
    - Base `LanguageAdapter` abstract class (`detect_language`, `extract_crypto_operations`, `analyze_dependencies`).
    - `AdapterRegistry` to register, look up by language enum/string, find adapter by file, and list registered adapters.
  - Tests in `tests/test_walker.py`, `tests/test_language.py`, and `tests/test_adapter_registry.py` (36 unit tests) testing symlinks, oversized files, limits, ignored dirs, extension detection, and registry management.

- **Step 3 — Python AST Scanner Part 1: Import Resolution & Hashlib Detection (`backend/app/scanner/adapters/python_adapter.py`)**:
  - `PythonLanguageAdapter` using strictly Python standard library `ast` module (never imports or executes scanned code).
  - Import and alias resolution tracking module-level mappings (`import x as y`, `from x import y as z`, and `from hashlib import *`).
  - Cryptographic operation extraction for `hashlib` methods:
    - Direct methods: `md5`, `sha1`, `sha256`, `sha384`, `sha512`, `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512`, `shake_128`, `shake_256`.
    - Generic constructor: `hashlib.new("algo")` and `hashlib.new(name="algo")`.
    - Trap handling: `usedforsecurity=False` parameter sets confidence to `Confidence.POTENTIAL` with non-cryptographic context explanation.
    - Deterministic catalog mapping for `risk_class`, canonical names, and remediations.
    - Exact source line evidence extraction.
  - Fault tolerance: Syntax errors and file read errors are recorded cleanly as `ScanWarning`s without crashing.
  - Static dependency analysis for `requirements*.txt` and `pyproject.toml` without code execution.
  - Integrated into `default_registry` singleton.
  - 9 unit tests in `tests/test_python_adapter.py` validating 100% agreement with `expected_findings.json` for all hashlib rows, alias variations, error resilience, and NO-FINDING trap safety.

- **Step 4 — Python AST Scanner Part 2: `cryptography.hazmat` Operations (`backend/app/scanner/adapters/python_adapter.py`)**:
  - Extended `PythonASTVisitor` to detect `cryptography.hazmat` primitives:
    - Asymmetric operations:
      - RSA: `rsa.generate_private_key` (extracting `key_size`), `private_key.sign` with PSS/PKCS1v15 padding.
      - EC: `ec.generate_private_key` (extracting `curve`), `private_key.exchange` with ECDH, `private_key.sign` with ECDSA.
      - DH: `dh.generate_parameters` / `parameters.generate_private_key` (extracting `key_size`), `dh_private_key.exchange`.
      - Ed25519: `ed25519.Ed25519PrivateKey.generate` (extracting `curve`), `key.sign`.
      - X25519: `x25519.X25519PrivateKey.generate` (extracting `curve`), `key.exchange`.
    - Symmetric ciphers:
      - `Cipher(algorithms.AES(key), ...)` with key size context resolution (128 vs 256 bits).
      - `Cipher(algorithms.TripleDES(key), ...)` mapped to 3DES classical weak cipher.
      - `ChaCha20` 256-bit stream cipher (direct or via Cipher).
    - Hashes: `hashes.Hash(hashes.MD5/SHA1/SHA256/...)`.
  - Added `parameters: dict[str, Any]` to `FindingBase` schema and `FindingTable` ORM model.
  - Parameter extraction: `key_size` (e.g. 128, 256, 2048) and `curve` (e.g. `SECP256R1`, `Ed25519`, `X25519`).
  - Strict confidence rule: marked `confirmed` only when both API call and library import resolve to `cryptography`; otherwise marked `potential`.
  - Unit tests in `tests/test_python_adapter.py` validating 100% exact match across all 17 `cryptography` expected findings in `sample_repos/python_crypto/expected_findings.json`, parameter extraction, and import resolution confidence checks.

- **Step 5 — Python AST Scanner Part 3: PyCryptodome, SSL Configurations, & PyJWT Detection**:
  - Extended `PythonASTVisitor` to detect `PyCryptodome`, `ssl`, and `PyJWT` cryptographic operations:
    - PyCryptodome:
      - Asymmetric keygen: `RSA.generate` (extracting `key_size`), `ECC.generate`, `DSA.generate`.
      - Ciphers: `AES.new` (mapped to `quantum_reduced_margin`), `DES3.new` (mapped to `classical_weak`).
      - Legacy hash modules: `MD5.new`, `SHA1.new`.
    - `ssl` configuration:
      - Deprecated protocol constants: `PROTOCOL_TLSv1`, `PROTOCOL_TLSv1_1`, `PROTOCOL_SSLv23` in `ssl.SSLContext`.
      - Minimum TLS version assignment: `ctx.minimum_version = TLSVersion.TLSv1` / `TLSv1_1`.
      - Insecure certificate verification: `ctx.verify_mode = ssl.CERT_NONE`.
    - `PyJWT`:
      - Algorithm analysis in `jwt.encode` and `jwt.decode` (`RS256`, `ES256`, `PS256`, `EdDSA` mapped to `quantum_vulnerable`, `HS256` mapped to `no_known_quantum_risk`).
  - Added catalog entries for `PS256`, `EdDSA`, and `CERT_NONE`.
  - Golden file validation: 32 / 32 expected findings in `sample_repos/python_crypto/expected_findings.json` detected with 100% agreement on file, line, algorithm, operation, risk class, confidence, evidence, explanation, and remediation.
  - Zero false positives on `traps_no_findings.py`.
  - Documented honest scanner technical limitations in `docs/scanner-limitations.md`.
  - 19 unit tests in `tests/test_python_adapter.py` passing, 135 tests passing project-wide.

- **Step 7 — Python Dependency Analysis (`backend/app/scanner/dependencies.py`)**:
  - Implemented static dependency parser for Python project manifests (never executes or imports scanned code):
    - `requirements*.txt`: parses extras, version specifiers, environment markers (`;`), line continuations (`\`), `-r` includes (strictly bounded within project root; external `-r` ignored), and `#egg=` VCS specifiers. Skips comments and option flags.
    - `pyproject.toml`: uses standard library `tomllib` to inspect `project.dependencies`, `project.optional-dependencies`, `tool.poetry.dependencies`, and poetry groups.
    - `setup.py`: uses Python `ast` to parse literal lists/tuples in `install_requires` and literal dicts in `extras_require`. Dynamically computed requirements record a `ScanWarning` instead of guessing.
  - Package normalization per PEP 503 (`re.sub(r"[-_.]+", "-", name).lower()`).
  - Detection for 9 crypto-relevant packages: `cryptography`, `pycryptodome`, `pycryptodomex`, `pyopenssl`, `paramiko`, `pyjwt`, `rsa`, `ecdsa`, `pynacl`.
  - Added `Operation.DEPENDENCY = "dependency"` to `FindingBase` model schema.
  - Each match emits a `FindingBase` with `operation=Operation.DEPENDENCY`, `risk_class=RiskClass.UNKNOWN`, `confidence=Confidence.POTENTIAL`, exact line evidence, and non-alarmist explanation.
  - `PythonLanguageAdapter.analyze_dependencies` delegates cleanly to `backend/app/scanner/dependencies.py`.
  - Synthetic test fixtures in `sample_repos/python_deps/` with `expected_dependencies.json` (9/9 expected findings, 100% matched).
  - Traps tested: look-alikes (`cryptography-fake`, `rsa-tools`), comment lines, inline comments, outside `-r` includes, uppercase names, extras, and markers.
  - 8 new unit tests in `tests/test_dependencies.py`, 143 tests passing project-wide.

---

## Current Step
**Phase 2: Step 7 completed (Python Dependency Analysis with static manifest parsers, PEP 503 normalization, and synthetic fixtures)**

---

## Known Limitations
1. **Host Postgres / Docker Unverified**:
   - Docker Desktop is not installed on the developer host.
   - All automated unit/integration tests run against in-memory SQLite with `aiosqlite`.
   - Production PostgreSQL driver (`asyncpg`) and schema definitions are ready for Docker deployment once Docker is available.
2. **Scanner Engine Scope & Limitations**:
   - Python code adapter (`ast`) and dependency parser (`tomllib` / `ast` / static text parsing) are complete.
   - Dynamic requirements (e.g. `install_requires=parse_requirements()`) emit `ScanWarning` without guessing.
   - Detailed AST limitations documented in `docs/scanner-limitations.md`.
   - Additional language adapters (Java, JavaScript, TypeScript) deferred to subsequent Phase 2 milestones.
3. **AI & Sandbox Deferred**:
   - AI integrations (Ollama, LangGraph, ChromaDB) are Phase 4 scope.
   - Sandbox execution environments are Phase 5 scope.

---

## Next Step
**Phase 2: Repository Scanner Pipeline / Scanner Service**: Connect safe directory walker (`walker.py`), language detection (`language.py`), and registered language adapters (`AdapterRegistry` / `PythonLanguageAdapter`) into a unified scanning service with persistent scan execution (`POST /api/v1/projects/{id}/scans`).
