# PROMPTS: remaining steps (save as docs/PROMPTS.md)

STATUS.md is still the source of truth. PLAYBOOK.md has the detailed spec for each section. If this file conflicts with either, they win: stop and say so.

## How to use
Start a NEW Antigravity chat for each step and paste only this (change S9):

```
Read docs/STATUS.md, docs/PLAYBOOK.md section 1, and in docs/PROMPTS.md the COMMON RULES and task S9 only. Do that task, then STOP.
```

## COMMON RULES (every task)
- Also read the PLAYBOOK section named in the task. Do not read PROGRESS.md.
- Do only this task. Write or update tests first where code changes.
- Never read .env, *.db or transcript.jsonl. Never run anything inside C:\Users\Prave\scan-corpus.
- Do not commit, tag or push. Do not invent results, numbers or NIST references.
- Ask before adding a dependency.
- Finish: run `pytest -q`; if frontend changed, run build and lint. Update docs/STATUS.md (under 150 lines).
- Report: all files changed, last 15 lines of pytest, what you did not do, anything suspicious.

## Order
S9, S10, S14, then (after your labeling) S3, S4, S5, S6, S11, S20, S22 = minimum done.
Then optional steps.

---

## S9: CBOM download and schema check (PLAYBOOK 6.3)
```
Add a CBOM download button to the frontend using the existing CBOM export. Validate the exported JSON against the official CycloneDX schema for the version the exporter declares. Tests must run offline. Add tests for: a scan with findings, an empty scan, and invalid output being caught. Handle loading and error states. If validation fails, fix the exporter, not the schema.
```
You check: click the button in the browser, open the JSON.

## S10: Lazy-load routes (6.4)
```
Lazy-load page routes with React.lazy and Suspense, with a simple loading fallback. No visual or behaviour changes. Report main chunk size before and after from the build output.
```
You check: open every page once.

## S14: CI workflow (9.2) [MIN]
```
Add a GitHub Actions workflow that runs on push and pull request: backend tests with pytest, and frontend install, lint and build. Use no secrets. Match the Python and Node versions used by the project. Tests must not depend on C:\ paths or the scan corpus.
```
You check: push, then confirm the run is green on GitHub.

## S2: Labeling [MIN] (you and Pranav only, no AI)
Label 15 shared rows first, compare, agree on the rules, then finish. Write notes in results/notes.md. See 5.2.

## S3: Scanner v0.3.0 (5.6) [MIN] (only after S2 notes exist)
```
Read results/notes.md. First review the existing hash value-ref/HMAC code (commit 4943c23, committed unreviewed) and list problems. Then make the path, dependency, key-load, "none" algorithm and labeling fixes from PLAYBOOK 5.6. Each fix needs a failing test first. Never execute scanned code. Keep the known xfail unless it is truly fixed.
```

## S4: Release [MIN] (you)
Review the diff, stage only task files, commit, push, `git tag scanner-v0.3.0`, push the tag.

## S5: Rerun corpus [MIN] (5.7)
```
Give me the exact PowerShell command to run scripts/validate_repos.py with output in results\v0.3.0, and how to compare it with results\v0.2.0. Do not run it.
```
You run it, then label the added and removed findings.

## S6: Aggregate tables [MIN] (5.8)
```
Run scripts/analyze_validation.py on the labeled results and save aggregate tables in docs/validation/. Report only what the data shows, including sample size and unlabeled rows.
```

## S11: NIST references [MIN] (you, 6.7)
Check every section reference in pqc_kb.json against the FIPS 203, 204 and 205 PDFs.

## S20: Reports (9.1) [MIN]
```
Add JSON, CSV and printable HTML reports for a scan. Escape all scanned content in HTML. Guard CSV against formula injection. Include scanner version and known limitations. Add tests for each.
```

## S22: Docs and release readiness (9.5, 9.6) [MIN]
```
Update README with setup, usage, limitations and only the measured results in docs/validation/. Say Python only. Check for secrets, personal paths and large files. Propose a license and wait for my choice.
```

---

## Optional steps
For each, paste: "Follow PLAYBOOK section X. Show a short plan and wait for my OK before coding."

| Step | Section | Note |
|---|---|---|
| S12 Alembic migrations | 6.5 | Don't drop existing data |
| S13 Postgres check | 6.6 | Install Docker first |
| S15 Migration plan | 8.1 | |
| S16 Patch proposals | 8.2 | Verifiable cases only |
| S17 Approval, audit log, diff | 8.3 | |
| S18 Sandbox design | 8.4 | Planning mode, no code |
| S19 Sandbox build | 8.5 | Review S18 first |
| S21 End-to-end test | 9.3 | |
| S23 Ollama client | 7.1 | |
| S24 NIST ingestion | 7.2 | |
| S25 Grounded explainer | 7.3 | Never changes findings |
| S26 LangGraph workflow | 7.4 | |
| S27 AI API and UI | 7.5 | |

## If a step fails twice
Send Claude the step number and the last 30 lines of the error.