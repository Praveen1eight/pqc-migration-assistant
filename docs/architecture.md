# System Architecture (`scanner-v0.3.2`)

## Overview

The PQC Migration Assistant statically analyzes Python source repositories and dependency manifests, classifies cryptographic findings against quantum and classical threat models, maps findings to rule-based NIST PQC recommendations, and exports CycloneDX 1.6 CBOM and JSON/CSV/HTML reports.

```
┌─────────────────────────────────────────────────────────────────────────┐
│             Frontend (React 19 + Vite + TypeScript + shadcn/ui)         │
│  Lazy-loaded routes: Dashboard, Projects, Scanner, Inventory,           │
│  Risk Assessment, Recommendations, Reports (+ planned Phase 5 pages)    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ HTTP / JSON (/api/v1/*)
┌────────────────────────────────────▼────────────────────────────────────┐
│                          FastAPI Backend                                │
│  ┌──────────────────────┐  ┌─────────────────────────────────────────┐  │
│  │  API v1 Routers      │  │  Deterministic Core                     │  │
│  │  - /health, /stats   │  │  - safe_extract.py (ZIP validation)     │  │
│  │  - /projects         │  │  - PythonLanguageAdapter (stdlib ast)   │  │
│  │  - /projects/*/scans │  │  - dependencies.py (manifest/lock)      │  │
│  │  - /scans/*, /cbom   │  │  - catalog.py (risk classification)     │  │
│  │  - /reports/{json,   │  │  - recommend/engine.py & priority.py    │  │
│  │    csv,html}         │  │  - cbom.py (CycloneDX 1.6) & reports.py │  │
│  │  - /findings         │  └─────────────────────────────────────────┘  │
│  └──────────────────────┘                                               │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │               SQLAlchemy 2.0 Async ORM (app/db/tables.py)         │  │
│  └─────────────────┬───────────────────────────────┬─────────────────┘  │
└────────────────────┼───────────────────────────────┼────────────────────┘
                     │ Dev / Test (Verified)         │ Target (Unverified)
┌────────────────────▼───────────────┐ ┌─────────────▼────────────────────┐
│ SQLite (aiosqlite, dev.db/memory)  │ │ PostgreSQL 16 (docker-compose)   │
└────────────────────────────────────┘ └──────────────────────────────────┘
```

---

## 1. Scanner Architecture (`backend/app/scanner/`)

All language adapters implement the shared `LanguageAdapter` interface (`backend/app/scanner/adapters/base.py`):

- `detect_language(file_path)`
- `extract_crypto_operations(file_path, relative_to=None)`
- `analyze_dependencies(project_path)`

Currently, **only `PythonLanguageAdapter` (`backend/app/scanner/adapters/python_adapter.py`) is implemented** (`SCANNER_VERSION = "0.3.2"` in `backend/app/scanner/version.py`). Java and JavaScript/TypeScript adapters are not yet built.

### Python Static Pipeline

1. **Archive Safety (`safe_extract.py`)**: Rejects path traversal (`..`), absolute paths, backslash entry paths (including Windows `Compress-Archive` zips), symlinks, excessive file counts, and zip-bomb expansion ratios before scanning uploaded archives.
2. **Directory Walker & Path Classification (`walker.py`, `path_kind.py`)**: Skips hidden/build/venv directories and classifies files into `production`, `test` (including `tests/`, `dummyserver/`, `bench*/`, `speed.py`), `example`, or `vendored`.
3. **Python AST Analysis (`python_adapter.py`)**: Parses source statically with Python `ast` (never importing or executing target code). Detects `hashlib` calls and value references, `hmac.new` / KDF literals, `cryptography` symmetric ciphers (`.encryptor()` vs `.decryptor()`), RSA/ECDSA/DH/X25519 operations, narrow `Ed25519`/`Ed448` operations (bindings, parameter/variable annotations, `TypeAlias`, `isinstance` narrowing, cert/SSH builders signing with tracked Ed keys), `key-load` calls, `PyCryptodome`, `ssl` config, and `PyJWT`.
4. **Dependency Analysis (`dependencies.py`)**: Statically inspects `requirements*.txt`, `pyproject.toml`, `setup.py`, lock, and constraints files, recording `manifest_role` (`runtime`, `dev`, `build`, `lock`). Dependency findings are excluded from code-finding statistics, dashboard charts, and scan risk summaries.

---

## 2. Risk Taxonomy & Recommendation Engine

### Quantum Risk vs. Conventional Weakness (`catalog.py`)

| Risk Class | Primitives / Algorithms | Threat Model | Remediation Guidance |
|---|---|---|---|
| `quantum_vulnerable` | RSA, DH, ECDH, ECDSA, DSA, Ed25519, Ed448, `"Ed25519 or Ed448"`, X25519, RS256/ES256/PS256/EdDSA | Shor's algorithm breaks factoring and discrete logarithms in polynomial time. | FIPS 203 (`ML-KEM`) for key exchange; FIPS 204 (`ML-DSA`) or FIPS 205 (`SLH-DSA`) for signatures. |
| `classical_weak` | MD5, SHA-1, 3DES, SSLv2/SSLv3/TLSv1/TLSv1_1, `CERT_NONE` | Conventional cryptanalysis / protocol weakness (not a quantum break). | Classical upgrade (e.g., SHA-256, AES-256-GCM, TLS 1.2+/1.3, `CERT_REQUIRED`). |
| `quantum_reduced_margin` | AES-128 | Grover's algorithm roughly halves brute-force key-search margin. | Upgrade to AES-256. |
| `no_known_quantum_risk` | AES-256, ChaCha20, SHA-256, SHA-384, SHA-512, SHA-3, SHAKE256, HS256 | Not broken by Shor's algorithm; Grover roughly halves key-search or preimage margin. | Retain as is (not a guarantee of absolute security). |
| `unknown` | `unknown (loaded key)`, `unknown (certificate)`, JWT `none` | Static analysis cannot determine underlying key type or intent. | Inspect key/certificate file or verify JWT `alg="none"` handling. |

> [!CAUTION]
> The words `"safe"` and `"secure"` are never used as risk labels or verdicts anywhere in the backend models, recommendation engine, reports, or frontend UI.

### PQC Knowledge Base & Recommendations (`backend/app/knowledge/pqc_kb.json`, `backend/app/recommend/`)

- Deterministic rules (`engine.py`, `priority.py`) select recommendations by `(risk_class, operation, algorithm)` rather than name similarity:
  - Key exchange -> `ML-KEM-768` (`FIPS-203`), hybrid `may apply` conditionally.
  - Digital signatures -> `ML-DSA-65` (`FIPS-204`) with `SLH-DSA-SHA2-128s` (`FIPS-205`) conservative option.
  - RSA encryption -> KEM + symmetric encryption rather than a direct drop-in swap.
  - `key-load` / `keygen` -> `"Determine the key type or purpose first"` (no NIST badge).
  - `classical_weak` -> classical replacement (`"Not a quantum issue; no PQC algorithm applies"`).
- **Unverified Knowledge Claims**: `source_verified` in `backend/app/knowledge/pqc_kb.json` is currently `false` (NIST section references are not yet verified against the PDFs), and candidate library compatibility (`liboqs-python`) is `"unverified"`.

---

## 3. Data Persistence, APIs & Exports

- **Database (`app/db/tables.py`, `app/database.py`)**: `projects`, `scans`, and `findings` tables with `ondelete="CASCADE"` foreign keys. In SQLite development mode (`DATABASE_URL=sqlite+aiosqlite:///./dev.db`), tables are created at startup; automated tests run against in-memory SQLite.
- **API Endpoints (`/api/v1/`)**:
  - `GET /health`, `GET /stats` (dependency findings excluded from stats/charts)
  - `GET/POST /projects`, `GET/DELETE /projects/{project_id}`
  - `POST/GET /projects/{project_id}/scans`, `GET /scans/{scan_id}`
  - `GET /scans/{scan_id}/recommendations`, `GET /scans/{scan_id}/risk-summary`
  - `GET /scans/{scan_id}/cbom` (CycloneDX 1.6 JSON)
  - `GET /scans/{scan_id}/reports/{json,csv,html}` (code and dependency sections separated; CSV formula-guarded; HTML escaped)
  - `GET /findings`

---

## 4. Known Architecture Gaps & Unverified Components

1. **Docker & PostgreSQL (`docker-compose.yml`, Alembic)**: PostgreSQL 16 connectivity (`asyncpg`) and Alembic migrations are unverified against a live containerized database.
2. **Validation Status**: Corpus counts (`v0.2.0`–`v0.3.2`) are recorded in [docs/validation/aggregate_tables.md](validation/aggregate_tables.md), but human labeling (precision/recall) is still pending.
3. **Unimplemented Phases**: Migration planning, deterministic patch generation, approval/audit logs, sandboxed validation containers (Phase 5), authentication, and optional Phase 4 AI grounded explanations (`ollama`, `langgraph`, `chromadb`) are not yet implemented.
