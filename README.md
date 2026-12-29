# PQC Migration Assistant

A developer-focused security engineering web application that statically scans Python source code for classical cryptography, classifies quantum vs. conventional risk, recommends NIST Post-Quantum Cryptography (PQC) replacements (FIPS 203/204/205), and exports CycloneDX 1.6 CBOM and JSON/CSV/HTML reports.

> [!NOTE]
> This is a deterministic security engineering tool, not a chatbot or grep-style scanner. Source-code analysis uses Python's `ast` module and static dependency manifest parsing, never executes scanned code, and never uses AI to create, edit, or delete findings. No finding or class is ever labeled `"safe"` or `"secure"`.

**Authors:** Praveen Raja Vasamsetti, Pranav Ameta  
**Guide:** Dr R Sheeba

---

## Current Capabilities (Scanner `0.3.2`)

- **Deterministic Python Scanner (`scanner-v0.3.2`)**:
  - Static AST inspection (`backend/app/scanner/adapters/python_adapter.py`) covering `hashlib`, `hmac`, `cryptography`, `PyCryptodome`/`Crypto`, `ssl`, and `PyJWT`.
  - Tracks intra-file imports/aliases, local variable bindings, RSA padding variables, `Cipher(...).decryptor()` vs `.encryptor()`, key/certificate loading (`unknown (loaded key)` / `unknown (certificate)` with `key-load` operation), and narrow `Ed25519`/`Ed448` typing/`isinstance`/builder rules (`"Ed25519 or Ed448"` when the curve cannot be determined statically).
  - Static dependency manifest analysis (`requirements*.txt`, `pyproject.toml`, `setup.py`, lock/constraints files) separated from code-finding statistics.
  - Safe ZIP extraction (`backend/app/scanner/safe_extract.py`) with path-traversal, symlink, file-count, and zip-bomb ratio checks.
- **Quantum vs. Conventional Risk Taxonomy**:
  - `quantum_vulnerable`: Shor-broken asymmetric primitives (RSA, DH, ECDH, ECDSA, DSA, Ed25519, Ed448, X25519).
  - `classical_weak`: Conventionally broken primitives (MD5, SHA-1, 3DES, legacy TLS/SSLv2/SSLv3/TLSv1/TLSv1_1, `CERT_NONE`).
  - `quantum_reduced_margin`: Grover-affected symmetric primitives where margin is reduced (AES-128).
  - `no_known_quantum_risk`: AES-256, ChaCha20, SHA-256, SHA-384, SHA-512, SHA-3, SHAKE256, HS256 (Grover reduces preimage/key-search margin; not a "safe" guarantee).
  - `unknown`: Loaded keys/certificates with unknown algorithm, or `alg="none"` in JWT.
- **Rule-Based NIST PQC Recommendations (Phase 3)**:
  - Maps operations (`key-exchange` -> FIPS 203 `ML-KEM-768`; `sign`/`verify` -> FIPS 204 `ML-DSA-65` and FIPS 205 `SLH-DSA-SHA2-128s`; `classical_weak` -> classical upgrades such as SHA-256 or AES-256-GCM; `key-load`/`keygen` -> determine key type or purpose first).
  - **NIST section references in `backend/app/knowledge/pqc_kb.json` are still unverified.** NIST references are verified by the authors only where marked (`source_verified: true`).
  - **PQC library compatibility (`liboqs-python`) is marked `"unverified"` by design.**
- **Reporting & Export**:
  - CycloneDX 1.6 CBOM JSON export (`GET /api/v1/scans/{scan_id}/cbom`, validated offline against local CycloneDX 1.6 JSON schemas).
  - JSON, formula-guarded CSV, and printable HTML scan reports (`/api/v1/scans/{scan_id}/reports/{json,csv,html}`).
- **Web UI (React + TypeScript + Tailwind + shadcn/ui + Recharts)**:
  - 11 routed pages (`App.tsx`, route-level lazy loading): Overview Dashboard (real `/api/v1/stats` charts excluding dependency findings), Projects, Scanner (ZIP upload + summary), Crypto Inventory (filters + evidence), Risk Assessment, PQC Recommendations, Reports, plus placeholder/planned pages for Migration Planner, Code Changes, Validation Results, and Settings.
  - UI screenshots are captured locally by the authors (not bundled in the repository).

---

## Corpus Counts (`scanner-v0.3.2`, Counts Only)

Measured on a 13-repository open-source Python corpus (`2086` total files, `956` Python files, `2` parse warnings in `python-ecdsa/setup.py` line 50). Detailed aggregate tables are in [docs/validation/aggregate_tables.md](docs/validation/aggregate_tables.md).

| Scanner Version | Tag | Commit | Total Findings | Production Code | Test Code | Dependency | Diff vs Prior Version |
|---|---|---|---|---|---|---|---|
| `0.2.0` | `scanner-v0.2.0` | `66ee163` | 374 | 110 | 247 | 17 | Baseline |
| `0.3.0` | `scanner-v0.3.0` | `865713c` | 514 | 189 | 308 | 17 | +140 / -0 vs `0.2.0` |
| `0.3.1` | `scanner-v0.3.1` | `259b8c4` | 513 | 183 | 313 | 17 | +10 / -11 vs `0.3.0` |
| `0.3.2` | `scanner-v0.3.2` | `745fb97` | 517 | 186 | 314 | 17 | +13 / -10 vs `0.3.0` (+4 / -0 vs `0.3.1`) |

### `scanner-v0.3.2` Breakdown & Repository Prevalence (13 Repos)

- **Confidence (all 517 findings)**: `288` `confirmed`, `229` `potential`, `0` `unknown`.
- **Path kind (all 517 findings)**: `203` `production` (`186` code + `17` dependency), `314` `test`, `0` `example`, `0` `vendored`.
- **Production code findings (186, excluding dependencies and tests) by risk class & repository prevalence**:
  - `quantum_vulnerable`: `34` findings across `5/13` repos (`38.5%`, 95% CI `17.7% to 64.5%`) — `102` findings across all paths.
  - `classical_weak`: `29` findings across `8/13` repos (`61.5%`, 95% CI `35.5% to 82.3%`) — `52` findings across all paths.
  - `quantum_reduced_margin`: `8` findings across `2/13` repos (`15.4%`, 95% CI `4.3% to 42.2%`) — `8` findings across all paths.
  - `no_known_quantum_risk`: `78` findings across `10/13` repos (`76.9%`, 95% CI `49.7% to 91.8%`) — `277` findings across all paths.
  - `unknown`: `37` findings across `6/13` repos (`46.2%`, 95% CI `23.2% to 70.9%`) — `78` findings across all paths.

> [!IMPORTANT]
> **Accuracy is NOT yet measured.** Human labeling of production findings and version diffs is still pending, so precision and recall numbers are intentionally omitted.

---

## Honest Limitations

- **Python only**: Only the Python static AST adapter is implemented; Java and JavaScript/TypeScript adapters are not built.
- **Accuracy not yet measured**: Production findings and `v0.3.0`/`v0.3.2` diffs await manual human labeling before any precision or accuracy metric can be reported.
- **Same-corpus tuning & unverified AI triage**: Scanner fixes from `0.3.0` to `0.3.2` were tuned on the same 13-repository corpus and guided by unverified AI triage notes, creating a risk of overfitting to those repositories.
- **Hand-picked corpus**: The 13-repository corpus is a convenience sample of crypto-heavy Python libraries; repository prevalence numbers must not be generalized to all Python projects.
- **Postgres, Docker, and PQC library compatibility unverified**: All automated tests run against SQLite (`aiosqlite`). `docker-compose.yml` (PostgreSQL 16) and Alembic migrations against live PostgreSQL have not been verified with Docker. PQC candidate libraries (`liboqs-python`) are unverified.
- **Unverified NIST references**: Section references in `backend/app/knowledge/pqc_kb.json` remain unverified against the official FIPS 203/204/205 PDFs.
- **Windows ZIP compatibility**: Archives created with Windows `Compress-Archive` can be rejected by `safe_extract.py` due to backslash (`\`) entry paths. Create scan ZIPs with `git archive --format=zip -o demo.zip HEAD` or a forward-slash ZIP tool.
- **Static scanner boundaries**: Inter-procedural parameter tracking (e.g., an unannotated key passed into a function), dynamic digests in `hmac.new`/`pbkdf2_hmac`, custom pure-Python crypto math (`python-rsa`, `python-ecdsa` internals), and key algorithms after `key-load` remain out of scope (see [docs/scanner-limitations.md](docs/scanner-limitations.md)).
- **Not production-ready**: Migration planning, patch generation, approval/audit logs, sandboxed validation, authentication, and Phase 4 AI explanations are not yet implemented.

---

## Getting Started

### Prerequisites

- Python 3.13+
- Node.js 22+ and `npm` (for the frontend)

### Backend Setup & Tests

Always use a project-local virtual environment (never install packages globally):

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
cd ..
.\backend\.venv\Scripts\pytest.exe -q
```

Configure `.env` for local SQLite development (copy from `.env.example` and do not commit `.env`):

```ini
DATABASE_URL=sqlite+aiosqlite:///./dev.db
```

Start the FastAPI backend:

```powershell
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --port 8000
```

Interactive API docs: `http://127.0.0.1:8000/api/docs`.

### Frontend Setup

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. Production build check: `npm run build`.

### CLI Demo Scan & Corpus Validation

Scan the synthetic Python corpus (`sample_repos/python_crypto`) without starting the server:

```powershell
.\backend\.venv\Scripts\python.exe scripts\demo_scan.py sample_repos\python_crypto
```

Run static multi-repo validation on a local corpus directory:

```powershell
.\backend\.venv\Scripts\python.exe scripts\validate_repos.py <path-to-corpus> --out results\custom
```

---

## Documentation

- [docs/architecture.md](docs/architecture.md): System architecture, data flow, risk taxonomy, and verification status.
- [docs/scanner-limitations.md](docs/scanner-limitations.md): Static AST coverage, golden synthetic cases, and known false negatives.
- [docs/validation/aggregate_tables.md](docs/validation/aggregate_tables.md): Aggregate counts and repository prevalence across `v0.2.0`–`v0.3.2`.
