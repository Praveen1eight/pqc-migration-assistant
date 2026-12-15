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

- **Step 8 — Hardened Safe ZIP Extraction (`backend/app/scanner/safe_extract.py`)**:
  - Implemented defense-in-depth secure ZIP archive extraction before any repository upload endpoint (per `Agents.md` untrusted repo security rules):
    - Path traversal protection: rejects `../`, `./`, absolute paths (`/`), drive letters (`C:/`), and backslash tricks (`..\`).
    - Link & special file protection: rejects symlinks, hardlinks, FIFOs, sockets, and character/block device nodes via Unix external attribute mode inspection.
    - Collision protection: rejects duplicate entry names and case-colliding entries (`file.txt` vs `FILE.TXT`).
    - Reserved Windows device names: rejects `CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, `CONIN$`, `CONOUT$`.
    - Resource & zip bomb limits: enforces configurable limits on archive size, individual file size, total uncompressed size, entry count, and compression ratio.
    - In-flight streaming protection: enforces byte counting during streaming decompression to guard against forged header sizes.
    - Fresh temporary directory isolation: extracts exclusively to a fresh temp directory, completely removing the directory on any failure or context exit.
    - Zero execution: strictly static extraction, never executes any extracted file.
  - 17 unit tests in `tests/test_safe_extract.py` with in-memory generated malicious archives covering every single security rule.
  - 160 unit tests passing project-wide.

- **Step 9 — Scanner Execution Pipeline (`backend/app/scanner/service.py`)**:
  - Implemented `ScannerService` and `scan_project_archive` orchestrating the full analysis pipeline:
    - Verifies project existence in database.
    - Manages scan status lifecycle: `pending` -> `running` -> `completed` / `failed` with error messages and UTC timestamps.
    - Safe extraction of uploaded archives into isolated temporary directories (`safe_extract_zip`).
    - Safe directory traversal with depth, file size, and file count limits (`walk_directory`).
    - Language detection by file extension (`detect_language`).
    - AST analysis dispatch via registered language adapters (`PythonLanguageAdapter`).
    - Static dependency manifest analysis (`analyze_python_dependencies`).
    - Database persistence of `ScanTable` (status, scanner_version, languages, timestamps, error) and all `FindingTable` records (file_path, line_number, language, algorithm, api_or_library, operation, risk_class, explanation, evidence, remediation, confidence, parameters).
    - Guaranteed cleanup: deletes the temporary extraction directory at the end, even on errors.
    - Strictly static analysis: never executes or imports scanned repository code.
  - End-to-end benchmark in `tests/test_scanner_service.py` scanning `sample_repos/python_crypto`:
    - Expected Findings: 32
    - Extracted Findings: 32
    - Matched (True Positives): 32
    - Missed (False Negatives): 0
    - Extra (False Positives): 0
    - Precision: 1.0000 (100.0%)
    - Recall: 1.0000 (100.0%)
  - 164 unit/integration tests passing project-wide.

- **Step 10 — Scan Execution & Findings Query API Endpoints (`backend/app/api/v1/scans.py`, `backend/app/api/v1/findings.py`)**:
  - Created upload and scan execution endpoints:
    - `POST /api/v1/projects/{project_id}/scans`: accepts multipart ZIP upload via standard library `email.message_from_bytes(..., policy=default)` without extra dependencies (`python-multipart`).
    - Strict validation: verifies project existence (404), multipart content-type header (400), `.zip` extension (400), content integrity via `zipfile.is_zipfile` (400), empty archive (400), and max archive size limit of 50 MB (413 Payload Too Large).
    - Eager loading of findings (`selectinload(ScanTable.findings)`) to ensure greenlet-safe Pydantic model serialization.
    - `GET /api/v1/scans/{scan_id}`: retrieves scan details with eager-loaded findings list (404 if not found).
    - `GET /api/v1/projects/{project_id}/scans`: lists all scans belonging to a project ordered by `created_at` descending.
  - Created findings query endpoint:
    - `GET /api/v1/findings`: lists findings across scans with flexible filtering:
      - `project` / `project_id`: filters findings by project via scan join.
      - `scan` / `scan_id`: filters findings by specific scan ID.
      - `risk_class`: exact case-insensitive match on RiskClass enum values.
      - `confidence`: exact case-insensitive match on Confidence enum values.
      - `algorithm`: case-insensitive substring search.
      - `file`: case-insensitive file path substring search.
      - Pagination: `limit` (default 50, max 200) and `offset` (default 0).
      - Deterministic sorting by `file_path asc, line_number asc, created_at desc`.
  - Registered scan and finding routers in `backend/app/api/v1/router.py`.
  - 12 comprehensive integration tests in `tests/test_scans_and_findings_api.py` covering:
    - Multipart zip upload happy path and finding generation.
    - Get scan by ID and 404 handling.
    - List project scans and 404 handling.
    - Invalid file extension (.tar.gz) 400 rejection.
    - Corrupted/non-zip file content 400 rejection.
    - Empty file 400 rejection.
    - Archive size limit (50 MB / 413) rejection.
    - Non-multipart content type 400 rejection.
    - Unknown project upload 404 rejection.
    - Filter combinations: risk_class, confidence, algorithm, file, project, scan, and offset/limit pagination.
  - 176 unit/integration tests passing project-wide.

- **Step 11 — Stats Aggregates Extension (`backend/app/api/v1/stats.py`, `backend/app/models/stats.py`)**:
  - Extended `StatsResponse` and `GET /api/v1/stats` with real database aggregate queries (zeros and empty lists `[]` when empty; no fake stats):
    - `findings_by_risk_class`: finding counts grouped by `risk_class` (`RiskClassCount[]`).
    - `findings_by_language`: finding counts grouped by `language` (`LanguageCount[]`).
    - `findings_by_algorithm`: top 10 algorithms ordered by count descending then algorithm name ascending (`AlgorithmCount[]`).
    - `findings_per_scan`: per-scan counts ordered chronologically via `LEFT OUTER JOIN`, including scans with 0 findings (`ScanFindingCount[]`).
    - `findings_over_time`: daily UTC `YYYY-MM-DD` buckets ordered chronologically with SQLite/PostgreSQL dialect-aware date bucketing (`FindingsOverTimePoint[]`).
  - Exported aggregate models in `backend/app/models/__init__.py`.
  - Updated stats assertions in `tests/test_projects_api.py` and added 6 integration tests in `tests/test_stats_api.py` covering empty state, zero-finding scans, multi-dimension aggregates, top-10 algorithm cap + tie-breaking, cascade deletes, and live zip scan upload integration.
  - 182 unit/integration tests passing project-wide.

- **Step 12 — Repository Scanner Page (`frontend/src/pages/Scanner.tsx`, `frontend/src/lib/api.ts`)**:
  - Updated unified API client (`frontend/src/lib/api.ts`):
    - Handled `FormData` uploads in `request()` without injecting `Content-Type: application/json` so browser multipart boundaries are preserved.
    - Added strongly typed `Scan`, `Finding`, `ScanStatus`, `RiskClass`, `Confidence`, `Operation`, and `SupportedLanguage` definitions matching backend schemas.
    - Added `api.getProjectScans`, `api.getScan`, and `api.uploadProjectScan`.
  - Extended Tailwind theme mapping (`frontend/tailwind.config.js`) to expose existing `globals.css` CSS variables (`quantum-vulnerable`, `classical-weak`, `informational`) with zero hardcoded hex colors.
  - Added pure React shadcn/ui `Table` component (`frontend/src/components/ui/table.tsx`) without adding external dependencies.
  - Implemented [`ScannerPage`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/pages/Scanner.tsx):
    - Project selector backed by `GET /api/v1/projects`, with skeleton loading, retryable error banner, and empty state linking to `/projects`.
    - Drag-and-drop and file picker `.zip` uploader with client-side validation (`.zip` suffix, non-empty check, 50 MB size limit) and upload progress state.
    - Real-time scan status card, detected language badges, risk summary tiles (`Total Findings`, `Quantum Vulnerable`, `Classically Weak`, `Files Affected`), primitive breakdown pills, findings preview table (`Location`, `Algorithm`, `Operation`, `Risk Class`, `Confidence`, `Evidence`), and selectable scan history per project via `GET /api/v1/projects/{id}/scans`.
    - Zero fake data, zero `"safe"`/`"secure"` labels, theme tokens only, 0 TypeScript/Vite build errors, and 0 `oxlint` warnings on modified files.

- **Step 13 — Standalone CLI Demo Scanner Script (`scripts/demo_scan.py`)**:
  - Implemented standalone CLI scanner script [`scripts/demo_scan.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/scripts/demo_scan.py):
    - Takes a directory path argument (defaults to `sample_repos/python_crypto`).
    - Statically traverses directory files safely using `walk_directory`.
    - Detects Python source files and extracts cryptographic operations via `PythonLanguageAdapter` AST visitor without executing scanned code.
    - Statically parses repository dependency manifests via `analyze_dependencies`.
    - Formats findings in a clean ASCII grid table (`File`, `Line`, `Algorithm`, `Risk Class`, `Confidence`, `Evidence`).
    - Prints summary counts grouped by risk class and total findings.
  - Added run command instructions to [`README.md`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/README.md).
  - Lowered `ssl.PROTOCOL_SSLv23` to confidence `potential` with explanation `"deprecated alias of PROTOCOL_TLS, negotiates the best available version"`, aligning `expected_findings.json` and adapter tests.

- **Step 14 — Projects Page & Toast System (`frontend/src/pages/Projects.tsx`)**:
  - Implemented Projects page backed by real API endpoints (`GET /api/v1/projects`, `POST /api/v1/projects`, `DELETE /api/v1/projects/{id}`):
    - Sortable table with interactive column headers (`Name`, `Description`, `Created Date`) and visual sort direction indicators (`ArrowUpDown`, `ArrowUp`, `ArrowDown`).
    - "New Project" modal dialog with inline field validation (required name, 255 character limit, 2000 character description limit), submit progress spinner, and error handling.
    - Delete project confirmation dialog with explicit warning that associated scan history and findings will be deleted.
    - Built lightweight, zero-dependency Toast notification system ([`toast.tsx`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/components/ui/toast.tsx), [`use-toast.ts`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/components/ui/use-toast.ts)) with `success`, `destructive`, and `default` variants using theme tokens and Lucide icons.
    - Added standard shadcn-compatible [`Input`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/components/ui/input.tsx) and [`Textarea`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/components/ui/textarea.tsx) components.
    - Fully handled empty state (`EmptyState` with action), loading skeleton state, and error alert state with retry.
    - Verified strict compliance with theme tokens (zero hardcoded hex colors, zero fake data, no "safe"/"secure" labels).

- **Step 15 — Scanner Page Upload & Real API Result Summary (`frontend/src/pages/Scanner.tsx`)**:
  - Enhanced Scanner page with client-side validation and real API feedback:
    - Target project selection backed by `GET /api/v1/projects`.
    - Client-side archive validation rejecting non-`.zip` extensions, 0-byte archives, and files exceeding the 50 MB limit before transmission.
    - Archive upload via `POST /api/v1/projects/{id}/scans` with progress feedback.
    - Real API scan result summary displaying status badges, counts broken down across all risk classes (`quantum_vulnerable`, `classical_weak`, `quantum_reduced_margin`, `no_known_quantum_risk`), total findings, files affected, and primitive badges.
    - Integrated scan warning tracking across backend (`ScanTable`, `Scan` model, `ScannerService.execute_scan`) and frontend display for dependency warnings.
    - Clear rejection banners and toasts for client-side validation failures, HTTP upload rejections (400, 413, 404), and sandbox execution failures (path traversal, zip bombs).
    - Verified with `npm run build` (zero errors) and `pytest -q` (182 passed).

- **Step 16 — Crypto Inventory Page & Findings Query API (`frontend/src/pages/Inventory.tsx`, `backend/app/api/v1/findings.py`)**:
  - Upgraded findings API endpoint (`GET /api/v1/findings`):
    - Added support for `language` filtering and multi-field substring `search` (across `file_path`, `algorithm`, `explanation`, `api_or_library`, `evidence`).
    - Added server-side sorting (`sort_by`, `sort_order`).
    - Calculated total matching findings count and exposed via `X-Total-Count` header for seamless server-side pagination while preserving list schema compatibility.
  - Implemented full [`InventoryPage`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/pages/Inventory.tsx):
    - Real API server-side paginated findings table with selectable rows per page (10, 25, 50, 100), page navigation buttons, and item counter.
    - Server-side sortable table headers with directional arrows.
    - Comprehensive filter suite: Project, Scan, Risk Class, Confidence, Language, quick Algorithm filter, and free-text Search with active filter counter and clear filter button.
    - Risk badges adhering strictly to specification: Red for `quantum_vulnerable`, Amber for `classical_weak`, Teal/Secondary for `quantum_reduced_margin`, `no_known_quantum_risk`, and `unknown` (no "safe" or "secure" wording).
    - Interactive row-click Detail Panel dialog presenting Location, Code Evidence with Copy button, API/library, language, explanation, and NIST PQC remediation guidance.
    - Zero external table or code-viewer libraries added; built purely with theme tokens, shadcn components, and Lucide icons.
    - Verified with `npm run build` (zero errors) and `pytest -q` (182 passed).

- **Step 17 — Dashboard Chart Cards Connected to Real Stats API (`frontend/src/pages/Dashboard.tsx`, `frontend/src/lib/api.ts`)**:
  - Extended frontend `StatsResponse` model in `api.ts` with all real aggregate distributions matching backend schema (`findings_by_risk_class`, `findings_by_language`, `findings_by_algorithm`, `findings_per_scan`, `findings_over_time`).
  - Replaced placeholder chart slots in [`DashboardPage`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/pages/Dashboard.tsx) with live Recharts visualizations:
    - **Risk distribution (donut)**: `PieChart` with inner radius donut rendering, risk token coloring (Red for `quantum_vulnerable`, Amber for `classical_weak`, Teal for `reduced_margin`, Cyan for `no_known_quantum_risk`), and interactive legend badges.
    - **Findings per scan (bars)**: `BarChart` showing finding density per scan run with custom tooltip.
    - **Findings over time (area)**: `AreaChart` with cyan gradient fill mapping daily finding totals over time.
    - **Top algorithms (progress rows)**: Horizontal progress rows displaying top detected primitives and relative frequency.
    - **Languages (progress rows)**: Source code language distribution breakdown with finding counts and percentages.
  - Preserved individual empty states (`CardEmptyState`) on each card when data is absent (zero fake data or sample numbers).
  - Verified with `npm run build` (zero errors) and `pytest -q` (182 passed).

- **Step 18 — Repository Validation & Stratified Sampling Scripts (`scripts/validate_repos.py`, `scripts/sample_for_labeling.py`)**:
  - Added `results/` to [`.gitignore`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/.gitignore).
  - Implemented [`scripts/validate_repos.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/scripts/validate_repos.py):
    - Discovers and scans directories of cloned repositories (or single targets) statically without importing or executing any scanned code.
    - Path heuristic classification: categorizes paths as `production`, `test`, `example`, or `vendored`.
    - Generates `results/findings.csv` (`repo, file, line, algorithm, risk_class, confidence, evidence, path_kind`) and `results/summary.csv` (`repo, total_findings, quantum_vulnerable, classical_weak, ...`).
  - Implemented [`scripts/sample_for_labeling.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/scripts/sample_for_labeling.py):
    - Draws stratified random samples across `(risk_class, confidence)` strata with a configurable random seed.
    - Writes `results/labeling.csv` with empty columns `"true_positive"` and `"notes"` for manual validation.
  - Added unit test suite [`tests/test_validation_scripts.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/tests/test_validation_scripts.py) covering path classification, multi-repo validation, and stratified sampling (185 tests passing project-wide).

- **Step 19 — CycloneDX 1.6 Cryptography Bill of Materials (CBOM) Endpoint (`backend/app/scanner/cbom.py`, `backend/app/api/v1/scans.py`)**:
  - Implemented CBOM generator module [`backend/app/scanner/cbom.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/scanner/cbom.py) complying strictly with official CycloneDX 1.6 specification (`bom-1.6.schema.json`):
    - Root schema: `$schema: "http://cyclonedx.org/schema/bom-1.6.schema.json"`, `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `version: 1`, `serialNumber: "urn:uuid:..."`.
    - Tool & application component metadata with scanner engine version and timestamp.
    - Component generation with `type: "cryptographic-asset"`, unique `bom-ref`, and algorithm classification.
    - Operation mapping to official CycloneDX `cryptoProperties`:
      - `assetType: "protocol"` with `protocolProperties: {"type": "tls", "version": ...}` for TLS configurations.
      - `assetType: "algorithm"` with `algorithmProperties` defining `cryptoFunctions` (`keygen`, `sign`, `verify`, `encrypt`, `decrypt`, `digest`, `keyderive`), `primitive` (`signature`, `pke`, `block-cipher`, `stream-cipher`, `hash`, `key-agree`), `parameterSetIdentifier`, `curve`, and `mode`.
    - Code evidence preservation under `evidence.occurrences` array with `location`, 1-based `line`, `symbol`, and `bom-ref`.
    - Extended metadata properties recording risk class, confidence, operation, remediation, and explanation without prohibited terminology ("safe" or "secure").
    - Explicit `dependencies` tree linking project application root component to all cryptographic assets.
  - Added REST endpoint `GET /api/v1/scans/{scan_id}/cbom` in [`backend/app/api/v1/scans.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/api/v1/scans.py) with 404 validation for non-existent scans and eager-loaded project & findings relations.
  - Added test suite [`tests/test_cbom_endpoint.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/tests/test_cbom_endpoint.py) covering generator unit tests, 404 missing scans, empty scans (0 findings), and end-to-end integration with live crypto scans (190 passing tests).

### PQC Intelligence (Phase 3)
- **Step 1 — PQC Knowledge Base & Schema-Validated Loader (`backend/app/knowledge/pqc_kb.json`, `backend/app/knowledge/loader.py`)**:
  - Authored authoritative NIST PQC knowledge base in [`backend/app/knowledge/pqc_kb.json`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/knowledge/pqc_kb.json):
    - Standards entries:
      - **FIPS 203 (ML-KEM)**: Key encapsulation mechanism, replaces finite-field DH, ECDH (X25519/X448), and RSA key transport. Hybrid guidance with dual encapsulation. Three parameter sets (ML-KEM-512, ML-KEM-768, ML-KEM-1024). Hardness based on Module Learning With Errors (M-LWE).
      - **FIPS 204 (ML-DSA)**: Digital signature algorithm, replaces RSA, ECDSA, Ed25519, Ed448, and DSA. Composite/dual signature transition notes. Parameter sets (ML-DSA-44, ML-DSA-65, ML-DSA-87). Hardness based on M-LWE and M-SIS.
      - **FIPS 205 (SLH-DSA)**: Stateless hash-based signatures, conservative non-lattice fallback for RSA, ECDSA, and Ed25519. Diversity deployment notes. Parameter sets covering SHA-2/SHAKE and small/fast variants.
    - Every claim, purpose, operation mapping, and hybrid note is anchored by an authoritative source citation (`document`, `section`).
    - Libraries section covering `liboqs`, `liboqs-python`, `cryptography`, `bouncy-castle`, `oqs-provider`, and `pqclean`, with every entry defaulting to `"status": "unverified"` per Rule 10.
    - Strict compliance: zero occurrences of prohibited words "safe" and "secure".
  - Implemented schema-validated loader in [`backend/app/knowledge/loader.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/knowledge/loader.py):
    - Pydantic models with frozen immutability: `ClaimSource`, `Claim`, `PurposeClaim`, `OperationsClaim`, `HybridNotesClaim`, `StandardEntry`, `LibraryEntry`, `PqcKnowledgeBase`.
    - Strict validation enforcing non-empty `document` and `section` on all citations.
    - `LibraryEntry.status` defaults to `"unverified"`.
    - Convenience lookup methods: `get_standard(...)`, `get_library(...)`, and `all_claims()`.
  - Added unit test suite in [`tests/test_pqc_kb.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/tests/test_pqc_kb.py):
    - Default loader validation.
    - FIPS 203, 204, 205 presence and operations checks.
    - Verification that all factual claims provide non-empty source document and section citations.
    - Verification that all library entries default to `"status": "unverified"`.
    - Negative validation tests for missing or empty source fields.
    - Strict compliance test asserting absence of prohibited "safe" or "secure" terminology.
  - Test suite passes with 197 tests passing project-wide.

- **Step 2 — Deterministic Recommendation Engine & Ground Truth (`backend/app/recommend/engine.py`, `sample_repos/expected_recommendations.json`)**:
  - Enhanced [`backend/app/models/recommendation.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/models/recommendation.py) to support optional PQC, conservative alternative, and classical replacement fields.
  - Implemented deterministic recommendation engine [`backend/app/recommend/engine.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/recommend/engine.py):
    - **Operation-based mapping (never by name similarity)**:
      - Key exchange (`DH`, `ECDH`, `X25519`): maps to FIPS 203 ML-KEM (`ML-KEM-768`) with `hybrid=True` and protocol compatibility rationale.
      - RSA encryption / key transport: maps to FIPS 203 ML-KEM + `AES-256-GCM` with `hybrid=True` and explicit rationale explaining that post-quantum KEMs encapsulate a shared secret rather than directly encrypting arbitrary plaintext (not a direct API swap).
      - Signatures (`RSA`, `ECDSA`, `Ed25519`, `DSA`, JWT `RS256`, `ES256`): maps to FIPS 204 ML-DSA (`ML-DSA-65`) as primary, with FIPS 205 SLH-DSA (`SLH-DSA-128s`) as conservative alternative and `hybrid=True` for composite/dual verification.
      - Classical-weak findings (`MD5`, `SHA-1`, `3DES`, deprecated TLS): maps to classical replacements (`SHA-256`, `AES-256-GCM`, `TLS 1.3`), never PQC.
      - Symmetric margin (`AES-128`, unspecified `AES`): maps to classical `AES-256` to counter Grover's algorithm.
      - Adequate margin (`AES-256`, `ChaCha20`, `SHA-256` preimage, `HS256`): retains algorithm with no migration required.
    - `library_verified` is `False` everywhere per Rule 10.
    - Strict compliance: zero occurrences of prohibited terms "safe" and "secure".
  - Generated ground truth [`sample_repos/expected_recommendations.json`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/sample_repos/expected_recommendations.json) covering all 32 findings in the synthetic scan repo.
  - Added test suite in [`tests/test_recommend_engine.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/tests/test_recommend_engine.py) (9 comprehensive tests, 206 tests passing project-wide).

- **Step 3 — Deterministic Priority Scoring Matrix & Recommendations/Risk-Summary APIs (`backend/app/recommend/priority.py`, `backend/app/models/risk_summary.py`, `backend/app/api/v1/scans.py`)**:
  - Implemented path kind classification module in [`backend/app/scanner/path_kind.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/scanner/path_kind.py) (`production`, `test`, `example`, `vendored`).
  - Implemented deterministic priority scoring matrix in [`backend/app/recommend/priority.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/recommend/priority.py):
    - Evaluates 4 dimensions without invented numbers: `operation`, `risk_class`, `confidence`, and `path_kind`.
    - 4 documented tiers (`high`, `medium`, `low`, `review`) each with a one-line deterministic reason:
      - **High**: Confirmed production key exchange or encryption/key transport (harvest now decrypt later; noting the scanner cannot know data confidentiality lifetime), and confirmed active production 3DES/deprecated TLS.
      - **Medium**: Confirmed production signatures (high only for long-lived verification uses like certificates/firmware), confirmed production key generation (purpose determined from related operations), non-production quantum code, potential-confidence findings, weak hashes (`MD5`/`SHA-1`), and reduced-margin ciphers (`AES-128`).
      - **Low**: Primitives with adequate quantum margin (`no_known_quantum_risk`), and non-production classical weak or reduced-margin primitives.
      - **Review**: Unknown risk classification or unverified confidence ("needs review").
  - Enhanced [`Recommendation`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/models/recommendation.py) and created [`RiskSummary`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/models/risk_summary.py) schema.
  - Added REST API endpoints in [`backend/app/api/v1/scans.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/api/v1/scans.py):
    - `GET /api/v1/scans/{id}/recommendations`: Returns deterministic recommendations with attached priority tier, priority reason, and path kind.
    - `GET /api/v1/scans/{id}/risk-summary`: Aggregates risk metrics (`total_findings`, `by_risk_class`, `by_priority`, `by_operation`, `by_path_kind`, `hybrid_required`).
  - Added test suite in [`tests/test_priority_and_risk_api.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/tests/test_priority_and_risk_api.py).

- **Step 4 — Technical Refinement Batch (KB, Recommendations, Priority Tiers, Limitations)**:
  - **Knowledge Base Refinements** ([`backend/app/knowledge/pqc_kb.json`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/knowledge/pqc_kb.json), [`backend/app/knowledge/loader.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/knowledge/loader.py)):
    - Removed `encrypt` and `decrypt` from ML-KEM applicable operations, adopting `key establishment` and `encapsulation`.
    - Added `source_verified: false` to every source citation and reset unverified sections to `section: null`.
    - Gave hybrid migration notes dedicated document-level citation (`NIST SP 800-227`).
    - Removed Appendix A citation for M-LWE hardness in FIPS 203.
    - Updated FIPS 205 parameter set names to full formal names (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`).
  - **Recommendation Engine Alignment** ([`backend/app/recommend/engine.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/recommend/engine.py)):
    - Mapped RSA encryption/transport strictly to `"KEM plus symmetric encryption (hybrid public-key encryption), not a direct swap"`.
    - Removed `pqc_algorithm` and `fips_standard` assignment from `keygen` findings; rationale indicates purpose must be determined from related findings in the same file.
    - Labeled `ML-DSA-65` and `ML-KEM-768` as suggested defaults (Category 3), not derived from current key sizes.
    - Made hybrid reasons conditional without claiming NIST standardization of composite signatures.
    - Renamed library field to `candidate_libraries` (list) with `candidate_libraries_notice` and `library_verified = False`.
    - Aligned vulnerability wording: RSA via factoring; DH, ECDH, and ECDSA via discrete logarithms.
  - **Priority Scoring & Limitations** ([`backend/app/recommend/priority.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/backend/app/recommend/priority.py), [`docs/scanner-limitations.md`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/docs/scanner-limitations.md)):
    - Unknown/unclassified findings assigned `review` tier with reason `"needs review"`.
    - Confirmed production signatures and keygen default to `medium` tier.
    - Confirmed key exchange and encryption stay `high` tier.
    - Documented that "the scanner cannot know how long the data must stay confidential".
  - Updated ground truth [`sample_repos/expected_recommendations.json`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/sample_repos/expected_recommendations.json) and test suites with 218 tests passing project-wide.

- **Step 5 — Known False Negatives Evaluation & Documentation (`docs/scanner-limitations.md`, `tests/test_python_adapter.py`)**:
  - Evaluated Python AST adapter behavior against two edge cases:
    1. Key received as function parameter: `key.sign(data, pad, hashes.SHA256())`.
    2. Padding constructed in a separate variable: `pad = padding.PSS(...)` followed by `key.sign(data, pad, hashes.SHA256())`.
  - Confirmed the adapter emits **nothing** (0 findings) for both cases due to lack of inter-procedural type tracing and variable tracking in call argument string heuristics.
  - Adapter code intentionally preserved without modifications.
  - Added "Known False Negatives" section to [`docs/scanner-limitations.md`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/docs/scanner-limitations.md) documenting both scenarios and architectural causes.
  - Added unit tests `test_sign_with_key_parameter_known_false_negative` and `test_sign_with_separate_padding_variable_known_false_negative` in [`tests/test_python_adapter.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/tests/test_python_adapter.py), marked as `@pytest.mark.xfail(strict=True)`.
  - Test suite passes with 218 passed, 2 xfailed.

- **Step 6 — Scanner AST Padding Resolution & Key/Certificate Loading Detection (`python_adapter.py`, `models/finding.py`, `recommend/priority.py`, `recommend/engine.py`)**:
  - **AST Padding Resolution**:
    - Replaced argument substring check (`"PSS"`, `"PKCS1"`, `"padding"` in `arg_str`) with AST resolution in `backend/app/scanner/adapters/python_adapter.py`.
    - Added AST helpers `_is_cryptography_padding_node`, `_is_rsa_padding_arg`, and `_is_ecdsa_node`.
    - Tracked assignments in `visit_Assign` for variables resolving to cryptography padding (`padding.PSS`, `padding.PKCS1v15`, `padding.OAEP`) in the same scope.
    - Added trap tests verifying that a variable named `padding_bytes`, literal string `"PSS"`, and docstrings mentioning padding produce NO sign findings.
    - Updated test case with locally created key + padding variable + sign (`test_sign_with_separate_padding_variable_and_local_key`); verified it reports RSA sign confirmed and removed its xfail.
    - Kept `@pytest.mark.xfail(strict=True)` for the key-as-parameter case (`test_sign_with_key_parameter_known_false_negative`).
  - **Key and Certificate Loading Detection**:
    - Added `Operation.KEY_LOAD = "key-load"` to `Operation` enum in `backend/app/models/finding.py`.
    - Verified `FindingTable` persistence compatibility (`operation: Mapped[str] = mapped_column(String(50))`).
    - Added detection for 5 serialization loaders (`load_pem_private_key`, `load_der_private_key`, `load_ssh_private_key`, `load_pem_public_key`, `load_der_public_key`) and 2 x509 cert loaders (`load_pem_x509_certificate`, `load_der_x509_certificate`), including aliases and from-imports.
    - Reported findings: algorithm `"unknown (loaded key)"` or `"unknown (certificate)"`, operation `Operation.KEY_LOAD`, risk class `RiskClass.UNKNOWN`, confidence `Confidence.POTENTIAL`, explanation `"The key type (RSA, EC, Ed25519...) depends on the key file; inspect it. The algorithm cannot be determined statically."`
    - Mapped `Operation.KEY_LOAD` to priority tier `"review"` with reason `"needs review"` in `backend/app/recommend/priority.py`.
    - Added recommendation mapping in `backend/app/recommend/engine.py` with `candidate_libraries=["cryptography"]`, `library_verified=False`.
    - Added test suite with fixtures, golden entries, and trap test (`test_locally_defined_load_pem_private_key_trap`) verifying that local functions without cryptography imports do not match.
  - Updated [`docs/scanner-limitations.md`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/docs/scanner-limitations.md) and tests in `tests/test_python_adapter.py` and `tests/test_models.py`.
  - Full test suite passes: 223 passed, 1 xfailed.

- **Step 7 — Scanner Version `0.2.0`, SQLite Startup Init, & Risk Assessment UI (`RiskAssessment.tsx`, `Inventory.tsx`, `api.ts`)**:
  - Added single `SCANNER_VERSION = "0.2.0"` constant (`backend/app/scanner/version.py`), dev SQLite startup table creation (`backend/app/main.py`), and UI label alignment (`"No known quantum risk"`, `"Top primitives"` + `+N more`).
  - Implemented [`RiskAssessmentPage`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/pages/RiskAssessment.tsx) backed by real API endpoints (`GET /api/v1/projects`, `GET /api/v1/projects/{id}/scans`, `GET /api/v1/scans/{id}/risk-summary`, `GET /api/v1/scans/{id}/recommendations`):
    - Project and scan selectors with loading, error/retry, and empty states.
    - Priority tier `StatCard` counts (`High`, `Medium`, `Low`, and `Needs review` for `review`).
    - Breakdown cards for `By Risk Class`, `By Operation`, and `By Path Kind`.
    - Explicit static-analysis scope notice stating `"the scanner cannot know how long data must stay confidential"`.
    - Prioritized assessment table displaying priority badge (`needs review` for `review`), finding context, deterministic `priority_reason`, tier filter, and direct links to the Crypto Inventory entry (`/inventory?project=...&scan=...&finding=...`).
  - Extended [`InventoryPage`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/pages/Inventory.tsx) to honor `project`, `scan`, and `finding` query parameters so linked entries open directly in the detail panel.

- **Step 8 — PQC Recommendations Page (`frontend/src/pages/Recommendations.tsx`)**:
  - Implemented [`RecommendationsPage`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/frontend/src/pages/Recommendations.tsx) backed by real API calls (`GET /api/v1/projects`, `GET /api/v1/projects/{id}/scans`, `GET /api/v1/scans/{id}/recommendations`):
    - Scan selector + filters by priority tier (`high`, `needs review`, `medium`, `low`) and NIST standard (`FIPS-203`, `FIPS-204`, `FIPS-205`, or `No NIST standard`).
    - Displays NIST standard badge (`FIPS-203`/`FIPS-204`/`FIPS-205`), omitting any NIST standard badge for `keygen` and `key-load` with explicit text noting that key purpose or key type must be determined first.
    - Displays priority tier badge (`needs review` for `review`) with `priority_reason`, technical `rationale`, conservative hash-based option where applicable, and `"Hybrid may apply, see reason"` with `hybrid_reason` instead of a bare hybrid badge.
    - Shows `candidate_libraries` (hidden when empty) alongside `"candidate, unverified; check maturity and licensing before use"`.
    - Handles loading skeletons, error/retry alerts, empty states, and links directly to Crypto Inventory entries.

- **Step 9 — Validation Analysis Script (`scripts/analyze_validation.py`, `tests/test_analyze_validation.py`)**:
  - Added [`scripts/analyze_validation.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/scripts/analyze_validation.py) matching `docs/PLAYBOOK.md` section 10 (standard library only) for precision with 95% Wilson CIs and repository-level prevalence metrics.
  - Added [`tests/test_analyze_validation.py`](file:///c:/Users/Prave/Projects/pqc-migration-assistant/tests/test_analyze_validation.py) verifying precision counts, `"path_kind wrong"` exclusions, unlabeled row warnings, `wilson(0, 0)` / `wilson(5, 10)`, and repository-level prevalence ignoring dependency and non-production findings.

---

## Current Step
**Validation Study Prep: Step 9 completed (`scripts/analyze_validation.py`)**

---

## Known Limitations
1. **Host Postgres / Docker Unverified**:
   - Docker Desktop is not installed on the developer host.
   - All automated unit/integration tests run against in-memory SQLite with `aiosqlite`.
   - Production PostgreSQL driver (`asyncpg`) and schema definitions are ready for Docker deployment once Docker is available.
2. **Scanner Engine Scope & Limitations**:
   - Python code adapter (`ast`), dependency parser (`tomllib` / `ast` / static text parsing), safe ZIP extraction pipeline, ScannerService pipeline, Scan/Findings/Stats API endpoints, Repository Scanner UI page, and CLI demo scanner script are complete.
   - Dynamic requirements (e.g. `install_requires=parse_requirements()`) emit `ScanWarning` without guessing.
   - Detailed AST limitations documented in `docs/scanner-limitations.md`.
   - Additional language adapters (Java, JavaScript, TypeScript) deferred to subsequent Phase 2 milestones.
3. **AI & Sandbox Deferred**:
   - AI integrations (Ollama, LangGraph, ChromaDB) are Phase 4 scope.
   - Sandbox execution environments are Phase 5 scope.

---

## Next Step
**Phase 2: Step 17 — Risk Assessment & Migration Planner UI Integration**: Connect Risk Assessment page with real vulnerability summaries and NIST PQC migration pathways.
