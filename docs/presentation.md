# PQC Migration Assistant: Presentation Deck
## Finding Quantum-Vulnerable Cryptography in Source Code

---

### Slide 1: Title Slide
**Title:** PQC Migration Assistant  
**Subtitle:** Automated Discovery & Risk Assessment of Quantum-Vulnerable Cryptography in Source Code  
**Presenters:** V Praveen Raja , Pranav Ameta  
**Guide / Supervisor:** Dr R Sheeba  
**Department / Institution:** [Department of Computer Science & Engineering / Institution Name]  
**Date:** [Presentation Date]  

> **Speaker Notes:**  
> "Good morning / afternoon everyone. Today I will present the PQC Migration Assistant, a developer-centric security engineering system designed to automatically scan source code, discover classical cryptographic primitives, evaluate quantum vulnerability against Shor's algorithm, and prepare codebases for the NIST Post-Quantum Cryptography standards."

---

### Slide 2: The Problem: The Post-Quantum Threat
#### Why Classical Cryptography is at Risk

- **The Quantum Computing Threat (Shor's Algorithm)**:
  - Cryptographically Relevant Quantum Computers (CRQCs) will solve integer factorization and discrete logarithms in polynomial time.
  - Breaks foundational public-key cryptography: **RSA, Diffie-Hellman (DH), ECDH, ECDSA, ECC, DSA, Ed25519, X25519**.
- **"Harvest Now, Decrypt Later" (HNDL)**:
  - Adversaries are intercepting and storing encrypted sensitive data, financial records, and communications today.
  - Once quantum computers arrive, all harvested classical ciphertext will be decrypted retroactively.
- **NIST Post-Quantum Cryptography (PQC) Standards (August 2024)**:
  - **FIPS 203 (ML-KEM)**: Module-Lattice-Based Key-Encapsulation Mechanism (replaces DH / ECDH).
  - **FIPS 204 (ML-DSA)**: Module-Lattice-Based Digital Signature Algorithm (replaces RSA / ECDSA signatures).
  - **FIPS 205 (SLH-DSA)**: Stateless Hash-Based Digital Signature Algorithm (conservative alternative).
- **The Core Industry Pain Point**:
  - Organizations cannot migrate to PQC until they know **where** classical cryptography is used, **which** algorithms exist, and **how** they are instantiated across repositories.

> **Speaker Notes:**  
> "The quantum threat is not a distant future problem because of 'Harvest Now, Decrypt Later'. Encrypted data stolen today is vulnerable to future quantum decryption. NIST finalized FIPS 203, 204, and 205 in August 2024. However, migration is blocked by a lack of visibility: organizations do not have an automated, accurate way to pinpoint cryptographic primitives in their existing software."

---

### Slide 3: Project Objective & Scope
#### Transitioning from Classical to Post-Quantum Cryptography

- **Automated Source Code Scanning**:
  - Deterministically inspect multi-language codebases without requiring code execution or runtime setup.
- **Cryptographic Bill of Materials (CBOM)**:
  - Build an exhaustive inventory of every cryptographic call: algorithm, library, key size, curve, and operation type.
- **Quantum Risk Classification**:
  - Categorize findings into well-defined quantum risk tiers according to cryptographic theory.
- **Migration Roadmap**:
  - Direct developers toward NIST FIPS PQC replacements and hybrid (classical + post-quantum) pathways.
- **Engineering Tool, NOT a Chatbot**:
  - Accurate, reproducible AST analysis rather than speculative AI code reviews or noisy regex grepping.

> **Speaker Notes:**  
> "Our objective is to build a dedicated security engineering tool that generates a verified Cryptographic Bill of Materials. It scans the code, classifies quantum vulnerability based on deterministic rules, and guides developers through replacing vulnerable public-key algorithms with NIST PQC standards."

---

### Slide 4: System Architecture & Workflow
#### Decoupled, Extensible, and Isolated

- **Decoupled Architecture**:
  - **Frontend**: React + TypeScript + Tailwind CSS + shadcn/ui (dark-first security dashboard).
  - **Backend API**: Python + FastAPI + Async SQLAlchemy ORM.
  - **Database**: Relational SQL database (PostgreSQL in production / SQLite for rapid test validation).
  - **Language Adapters**: Pluggable language-specific parsers sharing a unified `Finding` schema.

#### End-to-End Analysis Workflow:
```
+------------------+      +-------------------+      +-------------------------+
| Repository .zip  | ---> | Safe Extraction & | ---> |  Language AST Adapters  |
|      Upload      |      | Directory Walker  |      |  (Python AST / Parsers) |
+------------------+      +-------------------+      +-------------------------+
                                                                  |
                                                                  v
+------------------+      +-------------------+      +-------------------------+
| PQC Migration    | <--- |   Deterministic   | <--- |   Cryptographic Usage   |
| Recommendations  |      |  Risk Assessment  |      |     Inventory (CBOM)    |
+------------------+      +-------------------+      +-------------------------+
```

- **Unified Finding Schema**:
  - `file_path`, `line_number`, `language`, `algorithm`, `api_or_library`, `operation`, `risk_class`, `confidence`, `evidence` (code snippet), and `parameters` (key size, curve).

> **Speaker Notes:**  
> "The architecture follows a strict pipeline: uploaded archives are safely uncompressed and walked. Pluggable language adapters parse the Abstract Syntax Tree to extract cryptographic calls into a standardized Finding format. These findings populate the Cryptographic Inventory, undergo deterministic risk assessment, and feed into migration recommendations."

---

### Slide 5: Core Design Principles & Security Philosophy
#### Built for Accuracy and Engineering Trust

1. **Deterministic Static Analysis**:
   - Zero execution of scanned or untrusted code on the host system.
   - Built on Abstract Syntax Tree (AST) inspection — inspects imports, API calls, and parameter arguments.
   - Avoids false positives from string literals, comments, docstrings, and variable naming traps.
2. **Concrete Evidence for Every Finding**:
   - Every finding records exact file path, 1-based line number, and the exact code snippet as evidence.
3. **Quantum Risk vs. Conventional Weakness (Strictly Separated)**:
   - **Quantum-Vulnerable**: RSA, DH, ECDH, ECDSA, Ed25519 (broken by Shor's algorithm).
   - **Conventionally Weak**: MD5, SHA-1, 3DES, DES (broken classically, not quantum-specific).
   - **Quantum Reduced Margin**: AES-128 (Grover's algorithm halves brute-force security to 64 bits).
   - **No Known Quantum Risk**: AES-256, SHA-256, SHA-384, SHA-512 (no known practical quantum attack at these parameters; Grover roughly halves key-search/preimage strength).
4. **No False Confidence**:
   - The words *"safe"* and *"secure"* are strictly forbidden across UI, code, and documentation.
5. **AI Role Boundaries**:
   - Deterministic AST rules generate findings. AI is planned exclusively for natural-language remediation guidance and diff explanations.

> **Speaker Notes:**  
> "Trust is paramount in security tooling. We enforce five non-negotiable principles: analysis is strictly static; every single finding must have verifiable source line evidence; quantum vulnerability is never conflated with classical hash collisions; we never label any code as 'safe' or 'secure'; and AI is never permitted to invent or filter scanner findings."

---

### Slide 6: Current Progress & Completed Milestones
#### What is Built, Committed, and Tested

- **Backend & Database Foundation**:
  - FastAPI REST service with health checks, project lifecycle CRUD, and live database telemetry (`/stats`).
  - Async SQLAlchemy ORM models with cascade deletion (`Project` → `Scan` → `Finding`).
- **Frontend Security UI Shell**:
  - Responsive dark-first dashboard (Outfit geometric typography, electric cyan accents, telemetry cards).
  - Multi-page navigation (Dashboard, Projects, Scanner, Inventory, Risk Assessment).
- **Scanner Engine Core Foundation**:
  - **Directory Walker**: Safe recursion skipping `.git`, `node_modules`, `.venv`, enforcing depth/size/file limits, and preventing symlink traversal.
  - **Language Detector**: Extension-based file classification.
  - **Cryptographic Catalog**: Deterministic lookup table mapping algorithms, key sizes, and curves to risk classes and operations.
- **Python AST Adapter**:
  - Statically analyzes 5 major cryptographic libraries:
    - `hashlib` (md5, sha1, sha256, sha3, and `usedforsecurity=False` trap handling).
    - `cryptography.hazmat` (RSA, EC, DH, Ed25519, X25519, AES, ChaCha20, 3DES).
    - `PyCryptodome` (`RSA.generate`, `ECC.generate`, `AES.new`, `DES3.new`).
    - `ssl` (deprecated `PROTOCOL_TLSv1`, `PROTOCOL_SSLv23`, `CERT_NONE`).
    - `PyJWT` (RS256, ES256, HS256).
- **Golden Test Corpus Verification**:
  - Synthetic test suite (`sample_repos/python_crypto`) with 32 expected findings across 6 source files.
  - **100% Precision and 100% Recall** (32 matched, 0 missed, 0 false positives).
  - **135+ automated unit and integration tests passing** in the committed baseline.

> **Speaker Notes:**  
> "As shown here, the entire Phase 1 foundation and Phase 2 Python adapter are complete, committed, and thoroughly tested. The Python adapter correctly extracts cryptographic primitives across five major libraries with 100% precision and recall against our golden test corpus, backed by over 135 automated unit tests."

---

### Slide 7: Live Demonstration
#### Hands-On Verification with Synthetic Repositories

- **CLI Static Scanner (`scripts/demo_scan.py`)**:
  - Standalone command-line scanning of any local codebase:
    ```bash
    python scripts/demo_scan.py sample_repos/python_crypto
    ```
- **Live Output Highlights**:
  - Rapid, serverless AST traversal (7 files scanned, 6 Python files analyzed).
  - Aligned tabular output displaying `File`, `Line`, `Algorithm`, `Risk Class`, `Confidence`, and `Evidence`.
- **Real-Time Classification Breakdown**:
  - **Quantum Vulnerable (15)**: RSA 2048/3072 keygen/sign, ECDH exchange, ECDSA sign, DH parameters/exchange, Ed25519, X25519, RS256, ES256.
  - **Classical Weak (9)**: MD5, SHA-1, 3DES, SSLv23, TLSv1.
  - **Quantum Reduced Margin (2)**: AES-128, PyCryptodome AES.
  - **No Known Quantum Risk (6)**: AES-256, ChaCha20, SHA-256, SHA3-256, HS256.
  - **Total**: 32 deterministic findings matching golden ground truth.

> **Speaker Notes:**  
> "Let us look at the live demonstration. When we execute the demo scanner against our synthetic Python corpus, the AST engine identifies all 32 cryptographic instances in milliseconds. Notice how ECDH and RSA are immediately flagged as quantum-vulnerable, MD5 is correctly classified as classical-weak, and AES-256 is categorized under no-known-quantum-risk."

---

### Slide 8: Limitations & Next Steps
#### Current Constraints and Roadmap

- **Known Limitations**:
  - Scanner currently focuses on Python source code; multi-language coverage is in progress.
  - Evaluated on synthetic test corpora; evaluation on large-scale production codebases is the next milestone.
  - Docker containerization unverified on local developer host (validated using in-memory SQLite).

- **Upcoming Roadmap (Next Steps)**:
  1. **Safe Archive Upload & Scanner UI Integration**:
     - Connect frontend Repository Scanner to backend multipart ZIP upload with safe decompression.
  2. **Additional Language Adapters**:
     - Tree-sitter adapters for **Java** (JCA/JCE primitives) and **JavaScript / TypeScript** (`crypto`, `node-forge`).
  3. **PQC Recommendation Engine (Phase 3)**:
     - Automated mapping: DH/ECDH/X25519 → **ML-KEM-768/1024**; RSA/ECDSA/Ed25519 → **ML-DSA-65/87**.
     - Hybrid scheme recommendations for protocol backward compatibility.
  4. **Migration Planner & Automated Code Patches (Phase 5)**:
     - Generate unified patch diffs for developer review; validate changes in Docker sandbox.
  5. **Validation on Real-World Open-Source Repositories**:
     - Benchmark against popular crypto-heavy Python repositories (e.g., Requests, Paramiko, Cryptography examples).

> **Speaker Notes:**  
> "To be transparent about limitations: our parsing engine is currently Python-focused and tested on synthetic repositories. Our immediate next steps are expanding to Java and JavaScript/TypeScript via Tree-sitter, building the PQC recommendation engine to map findings to ML-KEM and ML-DSA, and integrating automated code patch proposals."

---

### Slide 9: Conclusion & Q&A
#### Preparing Modern Software for the Quantum Era

- **Key Takeaways**:
  - The transition to Post-Quantum Cryptography is a critical software engineering challenge requiring accurate visibility.
  - PQC Migration Assistant delivers an automated, evidence-based, deterministic solution for discovering quantum vulnerabilities.
  - Eliminates guesswork by generating a verifiable Cryptographic Bill of Materials (CBOM).
- **Project Repository**: `https://github.com/Praveen1eight/pqc-migration-assistant`
- **Thank You!**  
  *Questions, feedback, and discussion are welcome.*

> **Speaker Notes:**  
> "In conclusion, quantum readiness starts with inventory and discovery. The PQC Migration Assistant provides the deterministic foundation developers need to identify quantum risk and migrate to NIST standards. Thank you for your time, and I am now happy to take any questions."
