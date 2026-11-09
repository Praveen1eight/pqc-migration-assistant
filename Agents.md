# PQC Migration Assistant

## What this is
Developer-focused web app that scans source code for classical crypto, assesses quantum vulnerability, recommends NIST PQC replacements, proposes code patches, and validates them in a sandbox. It is a security engineering tool, NOT a chatbot or a grep-style scanner.

Philosophy: accuracy over language count, working features over visual polish, evidence over AI assumptions, developer approval over auto-changes, small incremental steps over big code dumps.

## Working rules (read first, every session)
1. Work ONLY on the current phase (see "Current status"). If something belongs to a later phase, stop and ask me.
2. Plan first. Propose files and design, then wait for my approval before writing code.
3. One small task at a time. Run tests and show the REAL output. Never claim tests passed without running them.
4. Ask before installing any new dependency. Keep Phase 4 AI deps (ollama, langgraph, chromadb, sentence-transformers) out of the core install (optional extra).
5. Never execute uploaded or sample repo code on the host. Docker sandbox only.
6. Source-code analysis is deterministic. AI never creates, edits or removes scanner findings.
7. AI must not declare an app "secure" and must not modify source directly. Patches are shown as diffs for approve/reject.
8. No dummy data or fake dashboard stats. Show empty states when there is no scan data.
9. Synthetic test repos only. Never put secrets or keys in code, commits or prompts.
10. Never claim PQC library compatibility without verifying it. If unsure, write "unverified".
11. Document limitations honestly.
12. Always use a virtual environment (.venv inside the project). Never install Python packages globally.
13. After every milestone report: what was implemented / files changed / commands to run / tests run / actual results / known limitations / next step.

## Tech stack
- Frontend: React + TypeScript, Tailwind, shadcn/ui, Recharts, Monaco Editor (dark-first, sidebar nav)
- Backend: Python + FastAPI + Pydantic, PostgreSQL
- Parsing: Tree-sitter, Python `ast`; Semgrep only if it installs cleanly and helps
- AI (Phase 4): Ollama, LangGraph, ChromaDB (RAG over NIST docs)
- Testing: pytest. Isolation: Docker. Free/open-source only.

## Architecture
Language adapters share one interface and output the same Finding schema:

```python
class LanguageAdapter:
    def detect_language(self, file_path): ...
    def extract_crypto_operations(self, file_path): ...
    def analyze_dependencies(self, project_path): ...
```

Finding fields: file_path, line_number, language, algorithm, api_or_library, operation (keygen/sign/verify/key-exchange/encrypt/decrypt/hash/tls-config), risk_class, explanation, evidence (code snippet), remediation, confidence (`confirmed` | `potential` | `unknown`).

Detect from actual imports, API calls and parameters (AST/Tree-sitter), not algorithm names in strings or comments.

Languages: Python, Java, JavaScript, TypeScript. Build the Python adapter first and prove it with tests before starting the others.

## Quantum risk vs conventional weakness (keep separate)
- Quantum-vulnerable (Shor): RSA, DH, ECDH, ECDSA, ECC, DSA, Ed25519, X25519
- Symmetric/hash: not broken by quantum, Grover reduces margin (prefer AES-256). Do NOT label AES or SHA-2 as quantum-vulnerable.
- Conventionally weak (not a quantum issue): MD5, SHA-1, 3DES

## PQC mapping (NIST only)
- FIPS 203 ML-KEM: key establishment (replaces DH/ECDH/X25519; RSA key transport becomes KEM + symmetric encryption)
- FIPS 204 ML-DSA: signatures (replaces RSA/ECDSA/Ed25519/DSA signing)
- FIPS 205 SLH-DSA: conservative hash-based signatures
- Suggest hybrid (classical + PQC) where protocol compatibility needs it.
- Never recommend by name similarity. Consider operation, architecture, protocol, library availability.

## Security (untrusted repos)
Safe ZIP extraction with path traversal protection, symlink handling, size limits, zip-bomb limits, file type validation, auth, audit logging, evidence preservation, scanner and knowledge-base version tracking. Every security-critical function needs tests.

## Pages
Overview Dashboard, Projects, Repository Scanner, Crypto Inventory, Risk Assessment, PQC Recommendations, Migration Planner, Code Changes, Validation Results, Reports, Settings.

## Phases
1 Foundation → 2 Repo Intelligence → 3 PQC Intelligence → 4 AI Integration → 5 Migration Workflow → 6 Testing, Reports, Docs

## Current status
Phase 1, not started. Fresh project, nothing built yet.

## Frontend design rules
- Stack: Vite + React + TypeScript + Tailwind + shadcn/ui. Follow the official shadcn setup docs.
- Style: minimal, dark-first, professional security tool. Lots of whitespace, one accent color, thin borders, no gradients, no heavy shadows, no emojis.
- All colors, radius, and fonts come from CSS variables (theme tokens) in ONE file. No hardcoded colors or hex values in components.
- Use shadcn components only (Button, Card, Table, Badge, Tabs, Sidebar). Do not hand-roll UI that shadcn already has.
- Shared layout: one AppLayout with a left sidebar and top bar. Pages are thin and reuse shared components (PageHeader, StatCard, EmptyState, DataTable).
- API calls go through one api client file. No fetch calls scattered in components.
- Empty states are real: no fake numbers or sample findings.
- Font: Inter (or system font). Mono font only for code and evidence.

Never open, read, print or commit .env or any file containing secrets. Use .env.example for templates only.

- Style: dark-first analytics dashboard. Near-black background, slightly lighter cards, thin dark borders, rounded corners (0.75rem), crimson primary accent. Stat cards are filled with a solid accent color and a soft corner circle; charts use crimson with gradient area fills; donut charts for distributions; sidebar with grouped section labels (Overview, Analysis, Migration, System) and a crimson active item. Colors come only from theme tokens.
- Color meaning: crimson = quantum-vulnerable, orange = classically weak, cyan = informational, green = completed/approved only. Never use "safe" or "secure" wording.
- Do not copy code or assets from any third-party template. Recreate the look with our own components.
- Charts show real API data only. When there's no data, show an empty state, never sample data.