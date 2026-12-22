# FINISH: how to get from here to done without Claude

Save as `docs/FINISH.md`. It works together with `docs/STATUS.md` (what is done and what is next) and `docs/PLAYBOOK.md` (the task prompts).

## A. Order of work (gates)

**Gate 1: now**
1. Finish S8 with the agent (recommendation display fix). Check, commit.
2. In parallel: label `results/labeling_production.csv` (S2). Both authors label the same 15 rows first, compare, then split. Copy the file to `C:\Users\Prave\scan-results\` after each session.

**Gate 2: after labeling is complete (S3 to S6)**
1. Write the false positives and misses into `results/notes.md`, one line each: repo, file, line, what the scanner said, what the code does.
2. In `docs/STATUS.md` set Current task to `S3: scanner v0.3.0 (PLAYBOOK 5.6)`. Run the agent prompt. Review the diff (reviewer prompt, section B). Commit.
3. Tag yourself: `git tag scanner-v0.3.0`, `git push`, `git push origin scanner-v0.3.0`.
4. Rerun the same corpus: `.\backend\.venv\Scripts\python.exe scripts\validate_repos.py C:\Users\Prave\scan-corpus --out results\v0.3.0` (working tree must be clean). Compare with `C:\Users\Prave\scan-results\v0.2.0` (PLAYBOOK 5.7). Label about 20 added and 20 removed findings.
5. Run `scripts\analyze_validation.py` (precision and prevalence) and save the aggregate tables in `docs/validation/`.
6. Update the numbers on your slides, README and paper (test count, findings, precision).

**Gate 3: minimum finish line**
- S11: verify NIST section references in `pqc_kb.json` against the PDFs in `docs/nist/` (human). Mark `source_verified: true` only where you checked.
- S14 CI, S20 reports, S22 docs and license and public-readiness checks (PLAYBOOK 9.2, 9.1, 9.5, 9.6).
- When these are done and the paper has real numbers, you have a complete, honestly measured Python product.

**Gate 4: optional extras** (in this order): S9 CBOM download, S10 lazy loading, S12 Alembic, S13 Postgres, S15 to S19 migration plan, patches and sandbox, S23 to S27 AI layer, then Java and JS/TS adapters.

To start any step: edit the "Current task" block in `docs/STATUS.md` to the step and its PLAYBOOK section, then paste the standard Antigravity prompt (STATUS section 8). Use Planning mode for S18 and anything touching `safe_extract` or uploads; Fast mode otherwise.

## B. Reviewer prompt (paste into any AI to review a diff when Claude is not available)

Generate the input:
```powershell
cd C:\Users\Prave\Projects\pqc-migration-assistant
git diff --stat
git diff -- backend scripts tests frontend/src docs > $env:TEMP\diff.txt
(Get-Content $env:TEMP\diff.txt | Measure-Object -Line).Lines
.\backend\.venv\Scripts\pytest -q 2>&1 | Select-Object -Last 15
```
If the diff is very long, review one folder at a time (backend first, then tests, then frontend).

Prompt:
```
You are a strict code reviewer for a static analysis tool that finds quantum-vulnerable cryptography in Python projects. I paste a git diff produced by a coding agent, plus the task it was given and the test output. Review it. Report only real problems, with file, line and severity (high, medium, low), then a final line "COMMIT: yes" or "COMMIT: no, because ...". Check:
1. Files changed that the task did not need (unplanned changes), including docs and tests.
2. Tests weakened or edited to make a failing test pass (removed assertions, loosened comparisons, changed expected values without a reason, new xfail or skip).
3. Any use of exec, eval, compile, __import__, importlib, subprocess, os.system, or running code from scanned repositories; any pip or test run inside scanned repositories.
4. New dependencies (pyproject, package.json) or network calls.
5. Changes to the risk catalog or risk classes when the task did not ask for it.
6. The words "safe" or "secure" used as a label for an algorithm or result; claims of PQC library compatibility; claims of accuracy not backed by a measurement.
7. Hardcoded secrets, passwords, tokens, or reads of .env.
8. Fake or sample data in the UI or API instead of real data and empty states.
9. Logic errors: off-by-one line numbers, findings reported for comments, strings, annotations or comparisons, dependency findings counted as code findings, unhandled parse errors.
10. Missing tests for new behaviour, especially traps (cases that must produce no finding).
Task given to the agent: <paste the task>
Diff: <paste>
Test output: <paste>
```
A second AI can miss things too, so keep your own checks (`pytest -q`, `git diff --stat`, run the app) as the final word.

## C. Paper filling map (`paper.tex`, compile on Overleaf)

| Placeholder or section | Where the real content comes from |
|---|---|
| Authors, affiliations, emails | Your own details; ask the guide whether she is an author |
| Venue, page limit, anonymization, AI-disclosure rules | Ask the guide; follow the venue's call for papers and template |
| Number of repositories, selection rule, commits, licenses | `scan-corpus-manifest.csv`, `run_info.json`, the license list; write the selection rule down |
| Precision and recall tables | `analyze_validation.py precision` output, production and test reported separately, with the intervals |
| Prevalence (RQ2) | `analyze_validation.py prevalence` output (repositories, not findings); say the corpus is a hand-picked sample |
| Migration burden (RQ3) | Findings by library and operation from `findings.csv`, production only |
| Synthetic validation table | `python scripts\demo_scan.py sample_repos\python_crypto` output; keep the wording that it is not evidence of accuracy |
| Test count, scanner version | `pytest -q` and `scanner_version` in `run_info.json` at the time of writing |
| False-negative analysis | Recall check list, `results/notes.md`, and `docs/scanner-limitations.md` |
| Related work | Read the sources yourselves (sonar-cryptography, CBOM spec, CrySL, CryptoGuard, the static discovery paper); search for Python-specific work |
| NIST deadlines, FIPS references | nist.gov primary documents, not summaries |
| Bibliography | Verify every entry against the original; the draft marks uncertain ones |

Rules: every number comes from a file you can point to; no claim beyond the measurements; write the text yourselves; do not mention the project name of any template or design reference; both authors must be able to defend every sentence.

## D. When stuck

- A step fails twice: stop. Open a new chat with Claude (or another AI), paste `docs/STATUS.md`, the step number and the last 20 lines of the error. Do not keep re-running the agent.
- The agent edited a test to make it pass: ask "show the assertion that failed, what you changed, and why the test (not the code) was wrong." If the answer is weak, revert that file (`git checkout -- <file>`) and retry the task.
- The agent's report and `git diff --stat` disagree: do not commit until every extra file is explained.
- Quota reached: stop and resume from `docs/STATUS.md` the next day.
- Something looks wrong in the browser: check the backend window for the traceback, then the troubleshooting table in the PLAYBOOK (section 4).
- Unsure whether to commit: tests pass, `git diff --stat` matches the report, no unplanned files, app still runs. If all four are true, commit.

## E. What "done" means

- `pytest -q` green, CI green on GitHub, frontend builds.
- README states what the tool does, how to run it, the measured results (corpus, scanner version, precision with intervals) and the limitations.
- `docs/` contains architecture, scanner limitations, validation tables, STATUS and PLAYBOOK.
- Demo works from a clean database (`Remove-Item dev.db`, start, upload `demo.zip`).
- NIST references verified or marked unverified.
- License added; history checked for secrets (PLAYBOOK 9.6) before making the repository public.
- Slides and paper use the final numbers.