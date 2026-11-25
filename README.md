# PQC Migration Assistant

A developer-focused security engineering tool that scans source code for classical cryptography, assesses quantum vulnerability against Shor's algorithm, recommends NIST Post-Quantum Cryptography (PQC) standards, proposes unified code diffs, and validates them in an isolated sandbox.

> [!NOTE]
> This is a security engineering tool, NOT a general chatbot or a grep-style scanner. Findings are determined deterministically using AST parsing and semantic analysis.

---

## Current Status: Phase 1 (Foundation)

- **Backend**: FastAPI with async SQLAlchemy 2.0 ORM and Pydantic v2 schemas.
- **Data Models**: `Finding`, `Project`, `Scan`, `Recommendation`, `Patch`, `MigrationPlan`, and `StatsResponse`.
- **Classification Engine**:
  - `QUANTUM_VULNERABLE`: Shor-broken asymmetric algorithms (RSA, DH, ECDH, ECDSA, ECC, DSA, Ed25519, X25519).
  - `CLASSICAL_WEAK`: Conventionally broken ciphers/hashes (MD5, SHA-1, 3DES).
  - `QUANTUM_REDUCED_MARGIN`: Symmetric primitives affected by Grover's search algorithm (AES-128).
  - `NO_KNOWN_QUANTUM_RISK`: Quantum-resistant symmetric primitives (AES-256, SHA-256, SHA-384, SHA-512).
  - `UNKNOWN`: Unclassified or unrecognized cryptography.
  - *No "safe" or "secure" labels are ever used.*
- **API Endpoints**:
  - `GET /api/v1/health`: Liveness probe.
  - `GET /api/v1/stats`: Real database counts (returns zeros when empty, no mock stats).
  - `GET /api/v1/projects`: List projects.
  - `POST /api/v1/projects`: Create project.
  - `GET /api/v1/projects/{project_id}`: Retrieve project details.
  - `DELETE /api/v1/projects/{project_id}`: Delete project (cascades to all associated scans and findings).
- **Test Suite**: 25 unit and API integration tests running against in-memory SQLite (`aiosqlite`).

---

## Getting Started

### Prerequisites

- Python 3.13+
- Virtual environment (`.venv`)

### Installation & Setup

1. Create and activate a local virtual environment:
   ```powershell
   cd backend
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. Install core dependencies with developer tools:
   ```powershell
   pip install -e ".[dev]"
   cd ..
   ```

3. Run the automated test suite:
   ```powershell
   .\backend\.venv\Scripts\pytest -v
   ```

### Running the Backend Server

```powershell
cd backend
.\.venv\Scripts\uvicorn app.main:app --reload --port 8000
```
Interactive API docs are available at `http://localhost:8000/api/docs`.

> [!NOTE]
> When running in development (using a SQLite `DATABASE_URL` or `DEBUG=true`), tables are automatically created at application startup via `Base.metadata.create_all` as a dev convenience. Production PostgreSQL deployments do not run `create_all` at startup; Alembic migrations are planned for PostgreSQL schema management.

### Running the CLI Demo Scanner

Run static analysis directly on any directory without starting the server:

```powershell
.\backend\.venv\Scripts\python scripts/demo_scan.py sample_repos/python_crypto
```

Or pass any folder path to scan:
```powershell
.\backend\.venv\Scripts\python scripts/demo_scan.py <path_to_folder>
```

---

## Known Limitations

- **Docker & PostgreSQL (Unverified)**: Docker Desktop is not installed on the development host. The `docker-compose.yml` service and live PostgreSQL connectivity via `asyncpg` are provided as configuration templates and remain **unverified** against a live containerized instance. The PostgreSQL container port is bound to localhost-only (`127.0.0.1:5432`), and `POSTGRES_PASSWORD` must be set in `.env`. All automated validation is executed against in-memory SQLite (`aiosqlite`).
- **Scanning Engine**: Repository code scanning adapters (AST / Tree-sitter) are scheduled for Phase 2.
- **AI Integrations**: Phase 4 AI modules (`ollama`, `langgraph`, `chromadb`, `sentence-transformers`) are optional dependencies and not installed by default.
- **Authentication**: User authentication and repository access controls are omitted in Phase 1.
