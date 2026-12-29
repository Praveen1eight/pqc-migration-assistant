# Architecture Decision Record (ADR) — Phase 1 Foundation

## Overview

The PQC Migration Assistant is designed to scan source repositories for classical cryptographic primitives, evaluate vulnerability against quantum computer cryptanalysis (specifically Shor's and Grover's algorithms), and formulate deterministic migration plans based strictly on finalized NIST Post-Quantum Cryptography standards.

```
┌────────────────────────────────────────────────────────┐
│               Frontend (React + Vite + shadcn)         │
└───────────────────────────┬────────────────────────────┘
                            │ HTTP JSON API
┌───────────────────────────▼────────────────────────────┐
│                    FastAPI Backend                     │
│  ┌───────────────────────┐   ┌───────────────────────┐ │
│  │   Health & Stats API  │   │     Projects CRUD     │ │
│  └───────────────────────┘   └───────────────────────┘ │
│  ┌───────────────────────────────────────────────────┐ │
│  │            Shared Pydantic v2 Models              │ │
│  └───────────────────────────────────────────────────┘ │
│  ┌───────────────────────────────────────────────────┐ │
│  │             SQLAlchemy 2.0 Async ORM              │ │
│  └──────────┬─────────────────────────────┬──────────┘ │
└─────────────┼─────────────────────────────┼────────────┘
              │ Production                  │ Testing
┌─────────────▼─────────────┐ ┌─────────────▼────────────┐
│ PostgreSQL 16 (Unverified)│ │ In-Memory SQLite (aiosql)│
└───────────────────────────┘ └──────────────────────────┘
```

---

## 1. Cryptographic Classification Taxonomy

In compliance with `Agents.md`, classical cryptographic weaknesses and quantum vulnerability are evaluated under distinct risk classes:

| Risk Class | Primitives / Algorithms | Theoretical Threat Model | NIST Remediation Target |
| :--- | :--- | :--- | :--- |
| `quantum_vulnerable` | RSA, DH, ECDH, ECDSA, ECC, DSA, Ed25519, X25519 | Shor's Algorithm breaks integer factorization and discrete logarithms in polynomial time. | FIPS 203 (ML-KEM) for key exchange; FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) for signatures. |
| `classical_weak` | MD5, SHA-1, 3DES | Collision attacks, small block size (Sweet32); conventional cryptanalysis. | Not a quantum issue: migrate to SHA-256 or AES-256. |
| `quantum_reduced_margin` | AES-128 | Grover's Algorithm reduces effective brute-force complexity from $2^{128}$ to $2^{64}$. | Recommend AES-256 (Grover halves key-search strength from $2^{256}$ to $2^{128}$). |
| `no_known_quantum_risk` | AES-256, SHA-256, SHA-384, SHA-512 | Not broken by Shor's algorithm; Grover roughly halves key-search and preimage strength (no known practical quantum attack at these parameters). | Retain as is (not a guarantee). |
| `unknown` | Unrecognized custom algorithms / ciphers | Indeterminate cryptographic posture. | Manual security audit. |

> [!CAUTION]
> The labels `"safe"` and `"secure"` are strictly prohibited throughout all models, APIs, and UI layers. Systems are either evaluated against specific threat models or classified as having no known quantum risk.

---

## 2. PQC Standard Mapping

Only finalized NIST Post-Quantum Cryptography standards are targeted:
- **FIPS 203 (ML-KEM)**: Module-Lattice-based Key-Encapsulation Mechanism (derived from CRYSTALS-Kyber). Replaces classical Diffie-Hellman, ECDH, X25519, and RSA key transport.
- **FIPS 204 (ML-DSA)**: Module-Lattice-based Digital Signature Algorithm (derived from CRYSTALS-Dilithium). Primary standard for authentication and signing.
- **FIPS 205 (SLH-DSA)**: Stateless Hash-based Digital Signature Algorithm (derived from SPHINCS+). Conservative fallback for applications requiring non-lattice mathematical foundations.

---

## 3. Database Architecture & Cascade Guarantees

The database schema comprises three core relational tables:
1. `projects`: High-level codebase repository or workspace entity.
2. `scans`: Individual scan executions tied to a project with metadata (`source_path`, `scanner_version`, `status`, `languages`).
3. `findings`: Granular cryptographic findings extracted from code with exact line numbers, code snippets (`evidence`), risk class, and remediation.

Foreign key relationships enforce `ondelete="CASCADE"`. Deleting a project cascades through all related scan executions and individual findings, verified via automated tests.

---

## 4. Known Limitations & Verification Status

1. **Docker & PostgreSQL (Unverified)**:
   - Docker Desktop is not installed on the developer machine.
   - `docker-compose.yml` (Postgres 16) and live connection handling via `asyncpg` have not been executed against a live Docker daemon. They are marked **unverified**.
   - All Phase 1 automated tests run in-memory using `aiosqlite` with `StaticPool` and SQLite foreign key enforcement enabled (`PRAGMA foreign_keys=ON;`).
2. **Scanner Engines**:
   - Source code analysis adapters (Python AST, Tree-sitter for Java/JavaScript/TypeScript) are scheduled for Phase 2.
3. **AI Pipeline**:
   - Ollama, LangGraph, and ChromaDB integrations are isolated in optional extras and not active in Phase 1.
