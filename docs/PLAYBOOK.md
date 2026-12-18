# PQC Migration Assistant: Playbook

Save this file as `docs/PLAYBOOK.md` in the repo and commit it. It lets you keep working with Antigravity (or any coding agent) without asking Claude in chat.

**How to use it with the agent:** open a new agent chat and say

> Read docs/PLAYBOOK.md. Follow section 1 (Common rules). Then do exactly the task named below and nothing else: **<task name>**.

Each task below is a complete prompt. Do one task per chat message. After the agent finishes, run the checks in section 2 yourself and commit.

---

## 1. Common rules (the agent must follow these in every task)

1. Do exactly the named task, then STOP. Do not start the next task.
2. Test first: write or update tests that fail, make them pass, then show the real output of `pytest -q` (last 15 lines).
3. Open only the files the task needs. Do not re-read whole files you have already read in this session; search for the lines you need.
4. Never read, print or edit `.env`, `*.db` or `transcript.jsonl`. Tell me which variable to set instead.
5. Ask before adding any dependency. Prefer the standard library.
6. Never execute scanned or uploaded code. Analysis is static only (`ast`, text parsing). Never run `pip`, tests or scripts inside the repositories in `C:\Users\Prave\scan-corpus`.
7. No fake data and no sample numbers. Empty states instead.
8. Never label anything "safe" or "secure". The class `no_known_quantum_risk` is shown as "No known quantum risk".
9. Never claim PQC library compatibility. Library status stays "unverified".
10. Do not take screenshots or use browser tools. I will look myself.
11. At the end, update docs/STATUS.md in place (never PROGRESS.md; do not read PROGRESS.md) and list every file you changed, including unplanned ones.
13. Never run git add, git commit, git tag or git push. 
12. Do not change files outside the task. If something else looks wrong, report it and stop; do not fix it.
14.  If the same error persists after two attempts, stop and report the exact error. Do not keep trying and do not change unrelated files.
15. Read docs/STATUS.md first; it names the current task.
---

## 2. Checks you run after every agent task (2 minutes)

```powershell
cd C:\Users\Prave\Projects\pqc-migration-assistant
.\backend\.venv\Scripts\pytest -q
git status -u
git diff --stat
```

- Tests: all pass (currently 228 passed, 1 xfailed; the xfail is the known "key passed as a function parameter" gap).
- `git status -u`: only files the task needed. No `.env`, `*.db`, `demo.zip`, `results/`, stray scripts.
- `git diff --stat`: compare with the agent's list of changed files. **The agent has more than once changed files it did not report.** If a file is unexplained, ask the agent why before committing.
- Frontend tasks also: `cd frontend; npm run build; cd ..`

Then commit and push:

```powershell
git add -A
git commit -m "<short description of the task>"
git push
```

If the agent's report and your own output disagree, trust your output.

---

## 3. Daily runbook

**Start the backend** (from the project root, PowerShell):

```powershell
cd C:\Users\Prave\Projects\pqc-migration-assistant
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --port 8000
```

- `.env` must contain `DATABASE_URL=sqlite+aiosqlite:///./dev.db` (no trailing space). The Postgres line stays commented out until Docker works.
- Tables are created at startup for SQLite. To reset your local data: stop the backend, `Remove-Item dev.db`, start again.

**Start the frontend** (second window):

```powershell
cd C:\Users\Prave\Projects\pqc-migration-assistant\frontend
npm run dev
```

Open `http://localhost:5173`. Health check: `http://127.0.0.1:8000/api/v1/health`.

**Make a demo zip** (the synthetic project, 32 expected findings):

```powershell
cd C:\Users\Prave\Projects\pqc-migration-assistant
Compress-Archive -Path sample_repos\python_crypto\* -DestinationPath demo.zip -Force
```

Upload it on the Scanner page. `demo.zip`, `dev.db` and `results/` are gitignored.

---

## 4. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Dashboard: "Failed to connect to backend", status 502 | Backend not running | Start the backend (section 3) |
| "Internal Server Error" on `/api/v1/stats` but `/health` works | Backend fell back to PostgreSQL (no `.env` setting) or old DB file | Check `.env` `DATABASE_URL`; start from the project root; delete `dev.db` if the schema changed |
| `no such table: projects` | Empty SQLite file and tables not created | Current code creates tables at startup; if it still happens, `Remove-Item dev.db` and restart |
| `ModuleNotFoundError: greenlet` or `uvicorn` from `...\Python313\Scripts` | Wrong Python (global instead of `backend\.venv`) | Always run `.\backend\.venv\Scripts\python.exe -m uvicorn ...` |
| `error while attempting to bind on address ('127.0.0.1', 8000)` | Old server still running | `Get-Process python, node`; stop only your own old processes, or use another port and change the proxy in `frontend/vite.config.ts` |
| `$env:...` or `Select-String` not recognized | You are in CMD, not PowerShell | Type `powershell` |
| Pytest passes but UI shows old data | `dev.db` has old scans | Delete `dev.db`, restart, upload again |
| Scanner page says archive rejected | Safe-extract limits (size, ratio, file count, links) | Use a smaller zip made with `git archive` (no `.git`, no `.venv`) |
| Agent says it finished but UI unchanged | Agent changed other files or did not save | Run section 2; compare `git diff --stat` with its report |
| `git push` rejected or "not found" | Wrong remote or not signed in | `git remote -v`; sign in as Praveen1eight in the browser prompt; clear old `git:https://github.com` entry in Windows Credential Manager |
| LF/CRLF warnings | Windows line endings | Ignore |
| Agent says quota reached | Shared family quota | Wait for reset; use `docs/PLAYBOOK.md` to restart exactly where you stopped |

---

## 5. Current task: finish the validation study and release scanner v0.3.0

### 5.1 Where things stand (facts, so the agent does not need to rediscover them)

- Scanner tags: `scanner-baseline-v0`, `scanner-v1`, `scanner-v0.2.0` (current scanner version string `0.2.0`).
- Validation scripts: `scripts/validate_repos.py`, `scripts/sample_for_labeling.py` (commit `66ee163`).
- Corpus: 13 permissive-license Python repos cloned (depth 1) in `C:\Users\Prave\scan-corpus`: authlib, itsdangerous, oauthlib, pyjwt, pyopenssl, pyotp, python-ecdsa, python-jose, python-rsa, requests, sigstore-python, ssh-audit, urllib3. Each repo commit is recorded in `results/run_info.json`. Keep a copy of `results/` outside git (for example `C:\Users\Prave\scan-results\v0.2.0`), because it is evidence for the paper.
- First run (scanner 0.2.0): 374 findings. By risk class: 104 quantum_vulnerable, 19 classical_weak, 8 quantum_reduced_margin, 165 no_known_quantum_risk, 78 unknown. By path kind: 127 production, 247 test. Production findings by operation: key-load 38, hash 28, verify 15, sign 13, encrypt 8, keygen 5, key-exchange 2, tls-config 1, dependency 17.
- The 78 `unknown` findings are 54 key-load (36 keys, 18 certificates), 17 dependency, and 7 `sign`/`verify` with algorithm `none` (probably the JWT `none` algorithm; to be checked).
- Findings observed by reading code (false negatives and traps):
  - **FN-1** hash functions referenced as values, not called: python-rsa `rsa/pkcs1.py:56-61`; pyotp `hotp.py:34`, `totp.py:43`, `otp.py:28`, `__init__.py:98`.
  - **TRAP-1** `hashlib._Hash` as a type annotation (python-rsa `pkcs1.py:38`).
  - **TRAP-2** deny-lists in comparisons: `if digest in [hashlib.md5, hashlib.shake_128]` (pyotp `hotp.py:35`, `otp.py:36`, `totp.py:44`). These reject MD5, so must not be reported.
  - **TRAP-3** algorithm names in string comparisons (`algorithm != "sha1"`, `value == "SHA1"`).
  - **FN-2** `hmac.new(..., digest)` with a non-literal digest: 17 of the first 19 calls cannot be resolved statically. Only a few pass a literal (`hashlib.sha1` in authlib `oauth1/rfc5849/signature.py:279`, `hashlib.sha256` in oauthlib `common.py:95`).
  - **LIMIT** libraries that implement the algorithm themselves (python-rsa, most of python-ecdsa) cannot be found by a library-call scanner.
  - **LIMIT** SHA-1 inside HMAC is not equivalent to SHA-1 for signatures; the risk class is context-blind.
  - **PATH** `dummyserver/` (urllib3 test helper) and `speed.py` (python-ecdsa benchmark) are classified `production`. `example` and `vendored` never triggered on this corpus (`oauthlib/examples` produced no findings).
  - **PATH** `install/requirements.txt` (sigstore) is a pinned lock file; dev and build requirements are not runtime dependencies.
  - **CHECK** `urllib3/dummyserver/socketserver.py:182` (key-load) and `python-ecdsa/speed.py:63` (labelled DSA in an ECDSA library): read the lines and decide whether they are false positives.

### 5.2 Labeling procedure (manual, about 1.5 hours for two people)

1. Write your rules in `results/labeling-rules.md` first:
   - `usage_correct` = 1 only if the code at that line really uses or references the algorithm (not a comment, string, docstring, type annotation, or a deny-list check). Otherwise 0.
   - `class_reasonable` = 1 if the risk class makes sense in context. SHA-1 inside HMAC: 1 with the note `HMAC`. `unknown` for a key load: 1 (the scanner is honest about not knowing).
   - Rows in the wrong path class (`dummyserver`, `speed.py`): write `path_kind wrong` in the notes column.
   - Dependency findings are checked separately (is the package really declared?) and excluded from code precision.
2. Make the labeling file (production code findings only; all of them, so there is no sampling error):

```powershell
cd C:\Users\Prave\Projects\pqc-migration-assistant
Import-Csv results\findings.csv | Where-Object { $_.path_kind -eq 'production' -and $_.operation -ne 'dependency' } | Select-Object *, @{n='usage_correct';e={''}}, @{n='class_reasonable';e={''}}, @{n='notes';e={''}} | Export-Csv results\labeling_production.csv -NoTypeInformation
(Import-Csv results\labeling_production.csv).Count
```

3. Split the repos between you. **Both label the same 15 rows first** (for example the first rows of python-jose), compare, and fix your rules if you disagree on more than 2 or 3. Then label the rest separately. Keep the two files separate; merge them with a note on who labeled what.
4. For each row, open `C:\Users\Prave\scan-corpus\<repo>\<file>` at the line, and fill `usage_correct`, `class_reasonable` and `notes`.
5. Test-code findings: draw a small sample and label it, reported separately from production:

```powershell
.\backend\.venv\Scripts\python.exe scripts\sample_for_labeling.py --per-stratum 5
```

6. **Do not change the scanner while labeling.** Write every false positive and miss into `results\notes.md` (repo, file, line, what the scanner said, what the code does, your guess at why).

### 5.3 Recall check (finds misses without reading everything)

Lists files that import a crypto module but have no finding (outside test folders). Open 5 to 10 of them and look for crypto usage the scanner missed.

```powershell
$findings = Import-Csv results\findings.csv
$keys = $findings | ForEach-Object { ($_.repo + '|' + ($_.file -replace '/','\')).ToLower() } | Sort-Object -Unique
$root = 'C:\Users\Prave\scan-corpus\'
Get-ChildItem $root -Recurse -Filter *.py | Select-String -Pattern '^\s*(from|import)\s+(cryptography|Crypto|Cryptodome|hashlib|hmac|ssl|jwt|OpenSSL)\b' -List | ForEach-Object {
  $rel = $_.Path.Substring($root.Length)
  $repo = $rel.Split('\')[0]
  $file = $rel.Substring($repo.Length + 1)
  if ($keys -notcontains (($repo + '|' + $file).ToLower())) { $rel }
} | Where-Object { $_ -notmatch '\\test' }
```

If it lists a huge number of files, the `file` column is formatted differently from what this assumes; check with `Import-Csv results\findings.csv | Select-Object -First 3 repo, file` and adjust the path replacement.

### 5.4 Task: "analysis script" (give this to the agent once)

> Create `scripts/analyze_validation.py` with exactly the content in section 10 of docs/PLAYBOOK.md (standard library only). Add `tests/test_analyze_validation.py` that builds small CSVs in a temp directory and checks: precision counts, exclusion of rows whose notes contain "path_kind wrong", unlabeled rows being ignored with a warning, the Wilson interval for 0 of 0 and 5 of 10, and that prevalence counts repositories (not findings) and ignores dependency and non-production rows. Show `pytest -q` tail. STOP.

Then you run:

```powershell
.\backend\.venv\Scripts\python.exe scripts\analyze_validation.py precision results\labeling_production.csv
.\backend\.venv\Scripts\python.exe scripts\analyze_validation.py prevalence results\findings.csv results\summary.csv
```

The output is Markdown tables you can paste into the paper and the README. Quote precision only for labeled rows, and say when a group has fewer than 20 rows.

### 5.5 Task: "validation script output changes" (give this to the agent)

> Small change to `scripts/validate_repos.py`, no scanner changes.
> 1. Add an `--out <folder>` option (default `results`), creating the folder if needed, so runs can go to `results/v0.2.0`, `results/v0.3.0` without overwriting.
> 2. Write `warnings.csv` listing every file that could not be parsed or read (repo, file, error type, line).
> 3. Add to `run_info.json`: `project_dirty` (true if `git status --porcelain` in this project shows uncommitted changes), the input folder path, and the scanner git tag if the current commit has one (`git describe --tags --exact-match`, null if none).
> 4. Print a one-line warning if the working tree is dirty.
> Add tests. Show `pytest -q` tail. STOP.

Commit **before** running the corpus again so the recorded commit describes exactly the code that ran.

### 5.6 Task: "scanner v0.3.0" (give this to the agent after labeling)

Items 1 and 2 are already implemented in commit 4943c23. First review that code against the spec in items 1 and 2 (allowed contexts, comparison and annotation exclusions, HMAC literals only). Report any gaps, add the missing trap tests, and fix gaps test-first. Then implement items 3 to 9. Item 8 comes from my labeling notes in results/notes.md; read that file.

Before sending, add the false positives you found in labeling to item 8.

> Scanner v0.3.0, test-first. Do not change the risk catalog (risk classes stay as they are). Show a summary of every change and `pytest -q` tail, then STOP.
>
> **1. Hash functions referenced as values.** Detect `hashlib.md5/sha1/sha224/sha256/sha384/sha512/sha3_*/blake2*` and names imported with `from hashlib import sha1` (and aliases) when the reference is used as: a call argument, a default parameter value, the right side of an assignment, a dict value, a list/tuple/set element that is NOT part of a comparison. Do NOT count a reference as a use when it appears: inside a comparison (`in`, `not in`, `==`, `!=`, `is`), as a type annotation, in a string, comment or docstring, or when the name is defined locally (a local function or variable called `sha1`). Report as operation `hash`, confidence `potential`, explanation "Algorithm referenced, not called; how it is used depends on the surrounding code." Real cases to cover: python-rsa `rsa/pkcs1.py` dict of hash functions; pyotp `digest = hashlib.sha1` and `digest: Any = hashlib.sha1`.
> Trap tests that must produce NO finding: `HashType = hashlib._Hash`; the text "hashlib.md5" in a string or comment; `if digest in [hashlib.md5, hashlib.shake_128]:`; `algorithm != "sha1"`; `value == "SHA1"`; a locally defined function named `sha1`.
>
> **2. HMAC and key derivation literals.** Detect the hash passed to `hmac.new(..., digestmod)` (positional third argument or keyword) and to `hashlib.pbkdf2_hmac(...)` / `hashlib.scrypt` only when it is a literal name or a direct `hashlib` reference. Unresolved digests (variables, attributes) produce no finding and are documented as a known false-negative class. On HMAC findings, add to the explanation: "SHA-1 in HMAC is not affected by known collision attacks; check current NIST guidance."
>
> **3. Path classification.** Treat `dummyserver/`, `bench/`, `benchmark*/`, `benchmarks/`, and files named `speed.py` or `benchmark*.py` as non-production. Add unit tests for `classify_path_kind` covering `examples/`, `docs/`, `bench/`, `benchmarks/`, `dummyserver/`, `tools/`, `scripts/`, `vendor/`, `third_party/`, `_vendor/`, and a normal `src/package/module.py`. Tell me which classifications changed.
>
> **4. Dependency findings.** Record in each dependency finding whether the manifest is runtime, dev, build, or a pinned/lock file (file name and folder rules: `requirements-dev*`, `*dev*`, `*test*`, `build-requirements*`, `install/`, `*.lock`, `constraints*`), and put that in the explanation. Never count dependency findings in code-finding statistics (UI summaries, risk summary, reports). Add tests.
>
> **5. Key-load validity.** Read-only, then fix if wrong: look at `C:\Users\Prave\scan-corpus\urllib3\dummyserver\socketserver.py` around line 182 and `C:\Users\Prave\scan-corpus\python-ecdsa\speed.py` around line 63 and report what the scanner found and what the code actually does. Make sure key-load findings come only from real key-loading APIs (`serialization.load_pem_private_key`, `load_der_private_key`, `load_ssh_private_key`, `load_pem_public_key`, `load_der_public_key`, `x509.load_pem_x509_certificate`, `x509.load_der_x509_certificate`) and not from `ssl.SSLContext.load_cert_chain`, `load_verify_locations` or similarly named local functions. Add trap tests. If a rule was wrong, fix it test-first.
>
> **6. JWT "none".** Read-only first: list the findings with algorithm `none` in the last validation run (`results/findings.csv`) and say which repos and lines they come from. Do not change risk classes. Make the explanation say: "Unsigned token (alg none). This is a classical authentication concern, not a quantum issue; supporting it intentionally in a JWT library is common, accepting it in an application is a vulnerability." Tests.
>
> **7. Synthetic corpus.** Add every new positive and trap case to `sample_repos/python_crypto` with entries in `expected_findings.json`, and tell me how the synthetic counts change.
>
> **8. Fixes from labeling:** [paste the false-positive list here, one line each: repo, file, line, what the scanner said, what the code does].
>
> **9. Housekeeping.** Bump `SCANNER_VERSION` to `0.3.0`, update `docs/scanner-limitations.md` (dynamic HMAC digests, custom implementations such as python-rsa, context-blind classification, key type unknown after key-load), and update `PROGRESS.md`. Do not touch the frontend.

After it passes (section 2), tag and push:

```powershell
git add -A
git commit -m "Scanner v0.3.0"
git tag scanner-v0.3.0
git push
git push origin scanner-v0.3.0
```

### 5.7 Rerun the same corpus and compare

```powershell
cd C:\Users\Prave\Projects\pqc-migration-assistant
git status          # must be clean
.\backend\.venv\Scripts\python.exe scripts\validate_repos.py C:\Users\Prave\scan-corpus --out results\v0.3.0
```

If `--out` is not implemented yet: `Move-Item results results-v0.2.0`, then run the script (it writes to `results`), then `Move-Item results results-v0.3.0`.

Compare findings between versions:

```powershell
function Keys($p) { Import-Csv $p | ForEach-Object { "$($_.repo)|$($_.file)|$($_.line)|$($_.algorithm)|$($_.operation)" } }
$a = Keys results\v0.2.0\findings.csv     # or results-v0.2.0\findings.csv
$b = Keys results\v0.3.0\findings.csv
Compare-Object $a $b | Group-Object SideIndicator | Select-Object Count, Name   # => are only in new, <= only in old
Compare-Object $a $b | Where-Object SideIndicator -eq '<=' | Select-Object -First 30 InputObject   # findings removed by v0.3.0
Compare-Object $a $b | Where-Object SideIndicator -eq '=>' | Select-Object -First 30 InputObject   # findings added by v0.3.0
```

Read about 20 of the **added** findings by hand to check they are correct (the new rules are the risk), and about 20 **removed** ones to check the removals were false positives. Label them like in 5.2 and recompute with `analyze_validation.py`. **Report both versions** (v0.2.0 and v0.3.0) on the same corpus; the difference is your measured improvement.

### 5.8 What to record for the paper and README

- Corpus table (repo, URL, commit, license, Python file count) from `run_info.json` and `scan-corpus-manifest.csv`.
- Scanner version, tag and project commit for each run.
- Precision per risk class and per confidence level with 95% intervals, production and test reported separately, from `analyze_validation.py`.
- Prevalence per repository (not per finding) with the caveat that the corpus is a hand-picked sample.
- The false-negative list from the recall check and section 5.1, with counts.
- The limitations list (custom implementations, dynamic digests, key type unknown after load, context-blind risk class, path heuristics).
- Commit only aggregate files (summary tables, `run_info.json`, a labeling summary) to `docs/validation/`. Keep raw `findings.csv` with code snippets from third-party repos local.

---

## 6. Remaining product tasks (use the Common rules for every one)

### 6.1 Task: "dashboard charts"

> Connect the Dashboard chart cards to `GET /api/v1/stats`: findings by risk class (donut), findings per scan (bars), findings over time (area), top algorithms (progress rows), languages. Use Recharts (already installed). Keep each card's empty state when there is no data. Label `no_known_quantum_risk` as "No known quantum risk". Dependency findings must not be counted in these charts (if the stats endpoint counts them, change the endpoint test-first). Show `npm run build` output. STOP.

### 6.2 Task: "recommendation display fix"

> On the Recommendations page, for findings whose recommendation has `classical_replacement` set (MD5, SHA-1, 3DES, AES-128, legacy TLS), show "Classical replacement: <value>" with the rationale and the line "Not a quantum issue; no PQC algorithm applies". For key-load and keygen findings show no NIST badge and the text "Determine the key type or purpose first". Never show a bare "hybrid" badge; use "Hybrid may apply, see reason". Show `npm run build` output. STOP.

### 6.3 Task: "CBOM download and schema check"

> Add a "Download CBOM" button on the Scanner result and Reports pages using `GET /api/v1/scans/{id}/cbom`. Then ask me before adding a dependency to validate the CBOM JSON against the official CycloneDX 1.6 JSON schema; if I approve, add one test that validates the export (including key-load findings with algorithm "unknown"). Do not claim schema validity until that test passes. STOP.

### 6.4 Task: "lazy-load routes"

> The frontend bundle is about 870 kB. Add route-level lazy loading (`React.lazy` and `Suspense`) for every page, with a skeleton fallback, without adding dependencies. Show the new `npm run build` chunk sizes. STOP.

### 6.5 Task: "alembic migrations" (before Postgres)

> Ask me before adding Alembic. If approved: add Alembic with an initial migration generated from the current models, keep the SQLite startup `create_all` only for development, document `alembic upgrade head` in the README, and add a test that applies the migration to an empty SQLite file and compares the resulting tables with the models. Do not touch `.env`. STOP.

### 6.6 Task: "postgres verification" (needs Docker Desktop installed by you first)

You: install Docker Desktop (WSL2), restart, check `docker --version`, generate a random password (`python -c "import secrets; print(secrets.token_urlsafe(24))"`), put it in your own `.env` in **both** `POSTGRES_PASSWORD` and the `DATABASE_URL` line (they must match). Never paste it in chat or in the agent.

> Verify the backend against real PostgreSQL via docker-compose. The compose file requires `POSTGRES_PASSWORD` from `.env` (no default) and binds to 127.0.0.1. Add an opt-in test mode (an environment variable such as `TEST_DATABASE_URL`) that runs the API and scanner-service tests against Postgres; keep the default tests on SQLite. Report honestly which tests fail on Postgres and fix real incompatibilities (UUID, JSON, timezone handling). Update the README "limitations" section. Never read my `.env`. STOP.

### 6.7 Task: "knowledge base review"

You first: download FIPS 203, 204 and 205 into `docs/nist/` (gitignored) and check every section reference in `backend/app/knowledge/pqc_kb.json`. Set `"source_verified": true` only where you checked the section yourself, fix or set `"section": null` otherwise.

> Add a test that fails if any claim has `source_verified: true` without a non-null `section`. Add a README sentence: "NIST references are verified by the authors only where marked." STOP.

Also read `sample_repos/expected_recommendations.json` once yourself: it is a snapshot of the engine's output, not independent ground truth.

### 6.8 Task: "key type inference" (only after v0.3.0 results; optional)

> Prototype same-file inference for loaded keys, test-first, flagged `potential`: when a loaded key is later used with `isinstance(key, rsa.RSAPrivateKey / ec.EllipticCurvePrivateKey / ed25519.Ed25519PrivateKey)` or passed to a `sign` call whose padding is `PSS/PKCS1v15` (RSA) or `ec.ECDSA(...)` (EC), report the inferred algorithm with explanation "inferred from usage in the same file". If the type cannot be inferred, keep the current "unknown (loaded key)" finding. Add traps. Measure on the corpus how many key-load findings become resolved and report that number. STOP.

---

## 7. Phase 4: AI explanations (optional; only after validation and Postgres)

Principle: the deterministic scanner is the authority. AI never creates, edits or deletes findings, never says anything is secure, and every output must cite finding IDs and retrieved NIST text.

You first: install Ollama from its official site, run `ollama list`, pull one small model that fits your RAM.

### 7.1 Task: "ollama client"

> Add an optional `[ai]` extra if not present (do not install it). Create `backend/app/ai/llm.py`: a client wrapper for the local Ollama server (localhost only), with timeouts, a health check, temperature 0, and a fake client for tests. The app and all tests must work when Ollama and the `[ai]` extra are absent. Show `pytest -q` tail. STOP.

### 7.2 Task: "nist ingestion"

> Ask me before installing `chromadb` or an embedding model, and first check they install on Python 3.13; if not, tell me and propose a separate Python 3.12 environment. Then create `scripts/ingest_nist.py`: split the PDFs in `docs/nist/` by section, store text with metadata (document, section, page) in a local ChromaDB directory (gitignored). Tests use tiny fixture text, not the real PDFs. STOP.

### 7.3 Task: "grounded explainer"

> Create `backend/app/ai/explainer.py`: for one finding and its recommendation, retrieve NIST chunks and ask the LLM for JSON `{explanation, citations}`. A validator must reject any output that cites a chunk that was not retrieved, mentions a finding id that does not exist, or uses the words "safe" or "secure". If retrieval returns nothing, return "no source available" and no explanation. Tests with the fake client for every rejection path. STOP.

### 7.4 Task: "langgraph workflow"

> Ask before installing `langgraph`. Build a workflow with shared structured state: read-only findings and recommendations plus agent outputs (classification explanation, risk explanation, recommendation explanation, migration plan prose, report summary). Every output passes the validator from 7.3. Agents can never create, edit or delete findings. Tests with the fake client. STOP.

### 7.5 Task: "ai api and ui"

> Add `POST /api/v1/findings/{id}/explain` with a timeout and a clear response when Ollama is not running, and a UI panel on the Inventory detail view labelled "AI-generated, review before relying", listing its citations. Show `pytest -q` and `npm run build` tails. STOP.

---

## 8. Phase 5: migration workflow

### 8.1 Task: "migration plan"

> Create a deterministic migration plan generator: group recommendations by project and operation, order by priority tier, keep key exchange and signatures as separate items, one status per item. AI text is optional and only fills prose fields. Endpoints, tests, and the Migration Planner page with empty states. STOP.

### 8.2 Task: "patch proposals"

> Create deterministic patch proposals as unified diffs, stored as text and never applied to any file. Start only with cases that can be verified: classical-weak fixes (for example `md5` to `sha256` with a compatibility warning), `ssl` minimum-version fixes and certificate-verification fixes. For PQC replacements produce a plan note, not a code patch, marked unverified. Each patch lists risks and the tests to run. Tests on the synthetic repo. STOP.

### 8.3 Task: "approval and audit log"

> Add approve and reject endpoints for patches with an `audit_log` table (who, what, when, before and after status) and tests. Approving only marks the patch and offers a downloadable `.patch` file; the app never modifies source files. Build the Code Changes page with a diff view; ask before adding Monaco or any diff library. STOP.

### 8.4 Task: "sandbox design" (use Planning mode, requires Docker)

> Design the sandbox before writing code and show me the plan; wait for approval. Requirements: run validation of a patched copy inside a container with `--network none`, read-only root filesystem, non-root user, CPU, memory and time limits, no host mounts except a temporary copy, automatic cleanup. Tests must prove the container has no network and cannot write outside its temp directory. Document the threat model in `docs/`.

### 8.5 Task: "sandbox implementation"

> Implement the approved design and a validation runner that records results (passed, failed, logs, duration) per patch. Add the Validation Results API and page with empty states. STOP.

---

## 9. Phase 6 and release

### 9.1 Task: "reports"

> Add report endpoints: JSON and CSV for a scan, and an HTML report with findings (code findings and dependency findings in separate sections), recommendations and limitations that can be printed to PDF from the browser. Ask before adding any PDF library. Reports page with download buttons and empty states. Tests. STOP.

### 9.2 Task: "ci"

> Add `.github/workflows/ci.yml` running `pytest` and `npm run build` on every push, with pinned Python and Node versions and no secrets. Show the file. STOP. (Check the Actions tab on GitHub afterwards.)

### 9.3 Task: "end-to-end test"

> Add one end-to-end test: create a project, upload the synthetic zip, read findings, recommendations and the risk summary, generate a migration plan, generate a patch, approve it, and export a report. STOP.

### 9.4 Task: "authentication" (optional for the MVP)

> Ask me before choosing a library. Add simple local authentication with hashed passwords and protected endpoints, with tests; keep the dev workflow working; never log credentials. STOP.

### 9.5 Task: "docs and public readiness"

> Update `README.md` (what it does, how to run, honest limitations, screenshots taken by me, measured results with the corpus and scanner version), `docs/architecture.md` and `docs/scanner-limitations.md`. Add a `LICENSE` (ask me which). List anything that might contain secrets or private details (search the tree, not `.env`). STOP.

### 9.6 Before making the repository public (you)

```powershell
git log --all --oneline -S"Highjack"
git log --all --oneline -S"mGC9bm"
git log --all --oneline -S"pqc_dev_password"
git ls-files | Select-String -Pattern "\.env$|\.db$|design-reference|\.venv|node_modules|demo\.zip"
```

All four must print nothing. If anything prints, stop and rewrite history or start a new public repository from a clean copy. Also: README claims only what you measured; no "production-ready", no accuracy claim without the validation numbers; credit both authors; do not use template or design names from reference images.

### 9.7 More languages (after validation)

Repeat the Python pattern: golden synthetic repo with expected findings and trap files first, then the adapter (ask before adding Tree-sitter), then tests, then validation on 10 or more real repos with the same labeling procedure. Java first, then JavaScript/TypeScript.

---

## 10. Script: `scripts/analyze_validation.py`

Create this file exactly as shown (standard library only; tested on synthetic CSVs).

```python
"""Compute validation metrics from labeled scanner output (standard library only).

Usage:
  python scripts/analyze_validation.py precision results/labeling_production.csv
  python scripts/analyze_validation.py prevalence results/findings.csv results/summary.csv

precision  : needs columns risk_class, confidence, usage_correct, class_reasonable, notes.
             Rows whose notes contain "path_kind wrong" are excluded.
prevalence : counts repositories (not findings) with at least one production code finding.
             Dependency findings are never counted as code findings.
"""
import csv
import math
import sys
from collections import defaultdict


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - m) / d, (c + m) / d


def read_rows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def is_label(v):
    return (v or "").strip() in ("0", "1")


def pct(x):
    return f"{100 * x:.1f}%"


def table(title, groups):
    print(f"\n### {title}\n")
    print("| group | n | usage correct | precision | 95% CI | class reasonable |")
    print("|---|---|---|---|---|---|")
    for name in sorted(groups):
        g = groups[name]
        n = len(g)
        k = sum(1 for r in g if r["usage_correct"].strip() == "1")
        lo, hi = wilson(k, n)
        cr = [r for r in g if is_label(r.get("class_reasonable"))]
        crk = sum(1 for r in cr if r["class_reasonable"].strip() == "1")
        cr_txt = f"{crk}/{len(cr)}" if cr else "n/a"
        print(f"| {name} | {n} | {k} | {pct(k / n)} | {pct(lo)} to {pct(hi)} | {cr_txt} |")


def precision(path):
    rows = read_rows(path)
    labeled = [r for r in rows if is_label(r.get("usage_correct"))]
    unlabeled = len(rows) - len(labeled)
    kept = [r for r in labeled if "path_kind wrong" not in (r.get("notes") or "").lower()]
    print(f"Rows: {len(rows)}, labeled: {len(labeled)}, unlabeled: {unlabeled}, "
          f"excluded (path_kind wrong): {len(labeled) - len(kept)}, analysed: {len(kept)}")
    if unlabeled:
        print("WARNING: unlabeled rows are ignored; finish labeling before quoting numbers.")
    by_class, by_conf, by_op = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in kept:
        by_class[r["risk_class"]].append(r)
        by_conf[r["confidence"]].append(r)
        by_op[r["operation"]].append(r)
    table("Overall", {"all": kept})
    table("By risk class", by_class)
    table("By confidence", by_conf)
    table("By operation", by_op)
    print("\nNote: groups with n < 20 have wide intervals; say so when reporting.")
    print("Precision here = share of findings where usage_correct = 1.")


def prevalence(findings_path, summary_path=None):
    rows = read_rows(findings_path)
    code = [r for r in rows if r["path_kind"] == "production" and r["operation"] != "dependency"]
    repos_all = {r["repo"] for r in rows}
    if summary_path:
        repos_all |= {r["repo"] for r in read_rows(summary_path)}
    total = len(repos_all)
    by_class, by_algo = defaultdict(set), defaultdict(set)
    for r in code:
        by_class[r["risk_class"]].add(r["repo"])
        by_algo[r["algorithm"]].add(r["repo"])
    print(f"Repositories: {total}; production code findings: {len(code)} "
          f"(dependency and non-production findings excluded)")
    print("\n### Repositories with at least one production finding, by risk class\n")
    print("| risk class | repos | share | 95% CI |")
    print("|---|---|---|---|")
    for k in sorted(by_class):
        n = len(by_class[k])
        lo, hi = wilson(n, total)
        print(f"| {k} | {n}/{total} | {pct(n / total)} | {pct(lo)} to {pct(hi)} |")
    print("\n### Repositories by algorithm (top 15)\n")
    print("| algorithm | repos |")
    print("|---|---|")
    for k, v in sorted(by_algo.items(), key=lambda kv: -len(kv[1]))[:15]:
        print(f"| {k} | {len(v)}/{total} |")
    print("\nCaveat: the corpus is a hand-picked convenience sample of crypto-heavy libraries; "
          "do not generalise to all Python.")


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("precision", "prevalence"):
        print(__doc__)
        sys.exit(1)
    if sys.argv[1] == "precision":
        precision(sys.argv[2])
    else:
        prevalence(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)


if __name__ == "__main__":
    main()
```

---

## 11. Decisions log (so no one has to rediscover them)

- Risk classes: `quantum_vulnerable` (Shor: RSA, DH, ECDH, ECDSA, DSA, Ed25519, X25519), `classical_weak` (MD5, SHA-1, DES, 3DES), `quantum_reduced_margin` (AES-128), `no_known_quantum_risk` (AES-256, ChaCha20, SHA-3, ...), `unknown`. No class means "safe".
- Confidence: `confirmed` only when the call and its library import are both resolved; everything else `potential`; unparseable files give warnings, not findings.
- `key-load` findings (key or certificate loaded): algorithm "unknown (loaded key|certificate)", risk `unknown`, tier `review`. No PQC recommendation until the key type is known.
- Priority tiers: high (confirmed production key exchange or encryption/key transport), medium (signatures and JWT signing by default, key generation alone), low, review (unknown). The scanner cannot know how long data must stay confidential or how long-lived a signature is.
- Recommendations: by operation, never by name similarity. Key exchange to ML-KEM (FIPS 203); signatures to ML-DSA (FIPS 204) with SLH-DSA (FIPS 205) as the conservative option; RSA encryption means KEM plus symmetric encryption (not a direct swap); classical-weak items get classical replacements, not PQC; hybrid is conditional ("may apply"); library status always "unverified".
- Known gaps: key passed as a function parameter to `sign` (xfail test), hash references as values (fixed in v0.3.0), dynamic HMAC digests, custom implementations, key type after load.
- Scanner versions and tags: `scanner-baseline-v0`, `scanner-v1`, `scanner-v0.2.0`; next `scanner-v0.3.0`. Always record the scanner version and the project commit hash with every result.
- Test counts change over time; read the number from `pytest -q`.
- NIST section references in `pqc_kb.json` are unverified until you mark them verified.
- Paper: measurement study in IEEE format (`paper.tex`); every number must come from `analyze_validation.py` output and `run_info.json`; the corpus is a hand-picked convenience sample, so no claims about "all Python".