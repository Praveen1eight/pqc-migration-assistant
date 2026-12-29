# STATUS: PQC Migration Assistant (single source of truth)

Save as `docs/STATUS.md`. Keep it under 150 lines. Details and full task prompts live in `docs/PLAYBOOK.md`.
This file replaces `PROGRESS.md` as the thing the agent reads and updates. `PROGRESS.md` is an archive; do not read it.

Last updated: 2026-12-29
Team: Praveen Raja V, Pranav Ameta. Guide: Dr R Sheeba.

## 1. What this project is (honest summary, safe to show the guide)

A web app (React + FastAPI + SQL) that statically scans Python projects for cryptography, classifies each finding by quantum risk (quantum_vulnerable, classical_weak, quantum_reduced_margin, no_known_quantum_risk, unknown), shows evidence (file, line, snippet), and gives rule-based NIST PQC recommendations (FIPS 203/204/205). The scanner never executes scanned code. No AI is used for findings.
Measured so far: 13 real open-source repos scanned (`scanner-v0.2.0`: 374 findings; `scanner-v0.3.0`: 514 findings, 140 added, 0 removed; `scanner-v0.3.1`: 513 findings, 10 added, 11 removed vs v0.3.0; `scanner-v0.3.2`: 517 findings, 13 added, 10 removed vs v0.3.0 and 4 added, 0 removed vs v0.3.1); accuracy on real code is NOT yet measured (labeling pending). Python only. Postgres/Docker unverified (tests run on SQLite). Library compatibility for PQC is unverified by design.

## 2. Current state (update after every task)

- Scanner version string in code: 0.3.2. Released tags: `scanner-baseline-v0`, `scanner-v1`, `scanner-v0.2.0`, `scanner-v0.3.0`, `scanner-v0.3.1`, `scanner-v0.3.2`.
- Tests: 268 passed, 1 xfailed (xfail = key passed as function parameter to sign(); known gap).
- Last known commit: 745fb97 (tagged `scanner-v0.3.2`).
- Baseline results (scanner 0.2.0 on the corpus) must be kept in `C:\Users\Prave\scan-results\v0.2.0` (copy of `results/`). Check it exists.

## 3. Current task

> **S2: Labeling** (human only, PLAYBOOK section 5.2) — including `results/v0.3.0/diff_v0.2.0_to_v0.3.0.csv` (140 rows), `results/v0.3.2/diff_v0.3.0_to_v0.3.2.csv` (23 rows), and `results/v0.3.2/diff_v0.3.1_to_v0.3.2.csv` (4 rows) — then **S6: Aggregate tables** (run `analyze_validation.py precision` after S2 and update `docs/validation/`, PLAYBOOK section 5.8).

(Agent: when you finish, replace this block with the next task from section 5 and update section 4.)

## 4. Done

- Phase 1: backend skeleton, models, database, projects API, stats API, tables created at startup for SQLite, docker-compose (unverified), env example.
- Frontend: Vite + React + TS + Tailwind + shadcn, teal theme, layout, command palette, 11 pages. Built pages: Projects, Scanner (upload + summary), Inventory (filters, evidence), Risk Assessment, Recommendations (last two not yet verified in the browser by the human).
- Scanner: file walker, language detection, algorithm catalog, Python adapter (hashlib, cryptography, PyCryptodome, ssl, PyJWT), AST padding resolution, RSA verify, key and certificate load detection (unknown, review tier), dependency analysis, safe ZIP extraction with tests, scan service, scan API, stats API, CBOM export.
- Phase 3: knowledge base (NIST section references UNVERIFIED), recommendation engine, priority tiers, risk summary API.
- Validation tooling: `scripts/validate_repos.py`, `scripts/sample_for_labeling.py`, `scripts/analyze_validation.py`, `scripts/label_helper.py`, corpus of 13 repos in `C:\Users\Prave\scan-corpus`, first run results (scanner 0.2.0).
- S1: `scripts/validate_repos.py` updated with `--out`, `warnings.csv`, `project_dirty`/`input_folder`/`scanner_tag` in `run_info.json`, and dirty-tree warning (tests added).
- S7: Dashboard charts connected to `GET /api/v1/stats` (Recharts, empty states, "No known quantum risk") and dependency findings excluded from stats/charts (tests added).
- S8: Recommendations page updated to show "Classical replacement: <value>" with "Not a quantum issue; no PQC algorithm applies", "Determine the key type or purpose first" (no NIST badge) for key-load/keygen, and "Hybrid may apply, see reason".
- S9: Download CBOM buttons added on Scanner result and Reports pages; offline CycloneDX 1.6 JSON schema validation tests added using `jsonschema` (dev dependency) and local official schema fixtures.
- S10: Route-level `React.lazy` and `Suspense` with `Skeleton` fallback added for all 11 pages in `App.tsx` (main chunk 879.46 kB -> 353.93 kB).
- S14: GitHub Actions workflow added at `.github/workflows/ci.yml` (push + pull_request, pinned Python 3.13 pytest and Node 22 npm ci/lint/build, no secrets) with CI workflow/portability tests in `tests/test_ci_workflow.py`.
- S20: JSON, CSV (formula-guarded), and printable HTML scan reports (`/api/v1/scans/{id}/reports/{json,csv,html}`) with code/dependency separation, HTML escaping, scanner version, known limitations, Reports page buttons, and tests.
- Scanner wording/CBOM fixes: corrected SHA-256/SHA3-256/SHA-384/SHA-512/SHA3-384/SHA3-512/SHAKE128/SHAKE256/ChaCha20/AES Grover wording, per-family `no_known_quantum_risk` recommendations in `engine.py`, `priority.py` and UI/doc verdict wording, non-SHA-1 HMAC note, HS256 CBOM `"mac"` primitive, and property-based tests.
- S5 (rerun & diff): Reran 13-repo corpus with `scanner-v0.3.0` (`865713c`) into `results/v0.3.0/` (514 findings vs 374 in `v0.2.0`; 140 added, 0 removed) and wrote `results/v0.3.0/diff_v0.2.0_to_v0.3.0.csv` with empty `label` column (labeling pending).
- S3 (Scanner `0.3.1`): Added `dummyserver`/`bench`/`speed` test path rules, dependency `manifest_role` + lock/constraints parsing, risk-summary dep exclusion, tuple/set `hashlib` refs, `.decryptor()`, key-load shadowing check, JWT `alg="none"` explanation + `unknown` engine guard, `TLSv1_2`/`1_3` regex & `ed25519`/`ecdsa` triage fixes, synthetic corpus (42->45), limitations doc, tests.
- S4 (`scanner-v0.3.1` tag): Committed and tagged `scanner-v0.3.1` at `259b8c4`.
- v0.3.1 corpus rerun & aggregate counts: Reran 13-repo corpus with `scanner-v0.3.1` (`259b8c4`) into `results/v0.3.1/` (513 findings vs 514 in `v0.3.0`; 10 added, 11 removed, 1 `path_kind` prod->test), wrote `results/v0.3.1/diff_v0.3.0_to_v0.3.1.csv` with empty `label` column, and saved counts/prevalence tables in `docs/validation/` (S2 and S6 remain open pending human labels).
- Scanner `0.3.2`: Added narrow Ed25519/Ed448 rule (type annotations/TypeAlias, `isinstance` guards, cert/SSH builder signing with tracked Ed keys; `"Ed25519 or Ed448"` potential when ambiguous) preserving `candidate.verify`/CRL traps; bumped version to `0.3.2` (tagged `scanner-v0.3.2` at `745fb97`).
- v0.3.2 corpus rerun & aggregate counts: Reran 13-repo corpus with `scanner-v0.3.2` (`745fb97`) into `results/v0.3.2/` (517 findings: 13 added, 10 removed vs `v0.3.0`; 4 added, 0 removed vs `v0.3.1`), wrote `diff_v0.3.0_to_v0.3.2.csv` and `diff_v0.3.1_to_v0.3.2.csv` with empty `label` column, and updated `docs/validation/` counts (S2 and S6 remain open).
- S22 (docs & public readiness, partial): Updated `README.md`, `docs/architecture.md`, and `docs/scanner-limitations.md` for `scanner-v0.3.2` with counts from `docs/validation/` and honest caveats; audited tracked files/`docs/validation/` for secrets and local paths; `LICENSE` pending user choice.

## 5. Remaining steps (17 remaining; the minimum finish line is marked **MIN**)

Validation and scanner
- S2 **MIN** Label production findings by hand, both authors, 15 shared rows first [5.2], plus diff rows in `results/v0.3.0/diff_v0.2.0_to_v0.3.0.csv` and `results/v0.3.2/diff_v0.3.0_to_v0.3.2.csv` (human only)
- S6 **MIN** Run `analyze_validation.py` (precision pending S2; counts/prevalence saved), update aggregate tables in `docs/validation/` [5.8]

Polish current features
- S11 **MIN** Verify NIST section references in `pqc_kb.json` by hand against the PDFs [6.7] (human only)

Infrastructure
- S12 Alembic migrations [6.5]
- S13 Postgres verification with Docker [6.6] (human installs Docker first)

Migration workflow (Phase 5)
- S15 Migration plan [8.1]
- S16 Patch proposals (verifiable cases only) [8.2]
- S17 Approval and audit log, diff view [8.3]
- S18 Sandbox design (Planning mode) [8.4]
- S19 Sandbox implementation [8.5]

Reports and release (Phase 6)
- S21 End-to-end test [9.3]
- S22 **MIN** Docs, README with measured results, license (asked user which license), public-readiness checks [9.5, 9.6]

AI layer (Phase 4, optional)
- S23 Ollama client [7.1]
- S24 NIST ingestion [7.2]
- S25 Grounded explainer [7.3]
- S26 LangGraph workflow [7.4]
- S27 AI API and UI [7.5]

Optional later: key-type inference [6.8], authentication [9.4], Java and JS/TS adapters [9.7].
Paper (separate track, human writing): fill `paper.tex` with measured results after S5/S6, ask the guide for venue and page limit, never invent numbers.

**Minimum finish line = 13 steps** (S1 to S8, S11, S14, S20, S22, plus S2 labeling time). Full list = 27 steps plus the paper.
Rough estimate (not measured): each step about 30 to 45 minutes of your time including checks; labeling about 1.5 hours. Minimum about 10 to 12 hours, full about 25 hours, spread over your available days.

- Docs: PLAYBOOK, scanner-limitations, architecture, presentation deck (reviewed by guide), paper draft `paper.tex` (IEEE skeleton with TODO placeholders; keep a copy in the repo under `paper/`).

## 6. Known issues and open items

- NIST section references in `pqc_kb.json` are unverified (S11).
- `expected_recommendations.json` is a snapshot of engine output, not independent ground truth; read it once by hand.
- Known false negatives / unresolved gaps: key passed as parameter to `sign()`; `hmac` with non-literal digest; libraries that implement algorithms themselves (`python-rsa`, `python-ecdsa`); key type after key-load; dual-curve OKP curve selection (`Ed25519`/`Ed448`, `X25519`/`X448`).
- Path classification: `example` and `vendored` never triggered on the corpus (`dummyserver/`, `bench/`, `speed.py` now classify as `test`).
- Risk class is context-blind (SHA-1 inside HMAC is not like SHA-1 for signatures; `SHAKE128` stays `no_known_quantum_risk` in `0.3.1`, inconsistent with `AES-128`).
- Postgres and Docker unverified. Dev database is SQLite (`dev.db`, gitignored).
- Corpus is a hand-picked convenience sample; do not generalise to all Python.
- Leaked-in-chat dev passwords were never committed; use a fresh random password for Postgres in your own `.env` only.
- ZIPs made with Windows Compress-Archive can be rejected for backslash paths. Document in README (S22).

## 7. Protocol

### Agent (Antigravity)
1. At the start read ONLY this file and the PLAYBOOK section 1 plus the section named in "Current task". Do not read `PROGRESS.md`. Do not re-read files you already read.
2. Do exactly the current task, test first, then STOP.
3. Never read `.env`, `*.db` or `transcript.jsonl`. Never run anything inside `C:\Users\Prave\scan-corpus`.
4. **Do not commit, tag or push.** The human does that.
5. At the end update THIS file in place (do not append logs): move the task to Done (one line), set the next task in section 3, update section 2 (test count, version), update section 6 if you found new issues. Keep it under 150 lines.
6. Final report format (keep it short): files changed (all of them, including unplanned ones), `pytest -q` last 15 lines, what you did not do, anything suspicious.

### Human
1. Run PLAYBOOK section 2 checks. Compare `git diff --stat` with the agent's list.
2. Review the diff. In the Source Control panel stage only the task's files, read the generated message, commit, push.
3. Tag releases yourself (`git tag scanner-v0.3.0`; push the tag).
4. If a step fails twice, send the step number and the last 30 lines of the error to Claude.

## 8. Resume prompts (copy, paste, go)

**Antigravity (new chat):**
```
Read docs/STATUS.md and docs/PLAYBOOK.md section 1. Do exactly the task under "Current task" in STATUS.md, using its prompt in PLAYBOOK.md. Then update docs/STATUS.md as described in its Protocol section and STOP. Do not commit, tag or push.
```

**Claude (new chat, saves your usage limit):**
```
Project: PQC Migration Assistant. My status file is below. Please answer only this question: <one question>.
<paste docs/STATUS.md>
<paste only the last 20 to 30 lines of the relevant output>
```

**Tips to save Claude usage:** start a fresh chat for each problem; never paste full pytest output or tracebacks (use `| Select-Object -Last 20`); ask one question per message; use the agent plus PLAYBOOK for routine steps and Claude only for reviews and failures.
