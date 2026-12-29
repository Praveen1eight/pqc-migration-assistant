# Corpus Validation Aggregate Tables (Counts Only)

> [!IMPORTANT]
> **Precision and accuracy metrics are NOT reported in this document.** Human labeling (S2) is pending. `results/ai_triage` is excluded. No labels have been filled or numbers invented.

This document records aggregate counts and repository-level prevalence from static scans of the 13-repository Python corpus (`C:\Users\Prave\scan-corpus`) using `scripts/validate_repos.py` and `scripts/analyze_validation.py prevalence`. Raw `findings.csv` and diff CSVs containing third-party code snippets remain local under `results/`.

---

## 1. Scanner Runs

| Version | Git Tag | Project Commit | Dirty | Run Date (UTC) | Total Findings | Code Findings (Prod) | Code Findings (Test) | Dependency Findings | Parse Warnings |
|---|---|---|---|---|---|---|---|---|---|
| `0.2.0` | *(not recorded in `run_info.json`)* | `66ee16328bc40d8b5895e711b0b36e7ef83b79df` | n/a | `2026-12-12T11:04:40+00:00` | 374 | 110 | 247 | 17 | 2 |
| `0.3.0` | `scanner-v0.3.0` | `865713cb7ae9a58659b214e025ed8303741144fb` | `false` | `2026-12-29T05:10:25+00:00` | 514 | 189 | 308 | 17 | 2 |
| `0.3.1` | `scanner-v0.3.1` | `259b8c4e5e9a3cee2d62ca3a1a6805c0e0768d11` | `false` | `2026-12-29T11:51:27+00:00` | 513 | 183 | 313 | 17 | 2 |
| `0.3.2` | `scanner-v0.3.2` | `745fb97416879333a62aecb518a67802463bd6bf` | `false` | `2026-12-29T15:58:20+00:00` | 517 | 186 | 314 | 17 | 2 |

Notes:
- `v0.3.0` -> `v0.3.1` diff (`results/v0.3.1/diff_v0.3.0_to_v0.3.1.csv`, `label` column empty): 10 added findings, 11 removed findings (21 diff rows), plus 1 matching finding whose `path_kind` changed from `production` to `test` (`urllib3`, `dummyserver/socketserver.py`, line 182).
- `v0.3.0` -> `v0.3.2` diff (`results/v0.3.2/diff_v0.3.0_to_v0.3.2.csv`, `label` column empty): 13 added findings, 10 removed findings (23 diff rows), plus the same `path_kind` change (`production` -> `test`) on `urllib3` `dummyserver/socketserver.py` line 182.
- `v0.3.1` -> `v0.3.2` diff (`results/v0.3.2/diff_v0.3.1_to_v0.3.2.csv`, `label` column empty): 4 added findings, 0 removed findings (4 diff rows), 0 attribute changes on matching rows.

---

## 2. Corpus Summary (`scanner-v0.3.2`)

Source: `results/v0.3.2/run_info.json` and `results/v0.3.2/summary.csv`. (`scan-corpus-manifest.csv` is not present in the workspace, so repository URL and license columns are omitted.)

| Repo | Commit | Total Files | Python Files | Findings (All) | Production | Test | Parse Warnings |
|---|---|---|---|---|---|---|---|
| `authlib` | `9490bf5ba645b374d739799adde0ec0b132a33d0` | 665 | 391 | 80 | 49 | 31 | 0 |
| `itsdangerous` | `672971d66a2ef9f85151e53283113f33d642dabd` | 50 | 15 | 10 | 1 | 9 | 0 |
| `oauthlib` | `179287a5f9067aac7b1c0d71c4c5e083ccbf58f2` | 265 | 157 | 25 | 20 | 5 | 0 |
| `pyjwt` | `0d231bfe088fc9af9a102ad04533daa50cbb2ac5` | 94 | 26 | 145 | 20 | 125 | 0 |
| `pyopenssl` | `edd41a01e7853958afe578df97198400fc13c80f` | 56 | 18 | 13 | 4 | 9 | 0 |
| `pyotp` | `802e6618bdb3ef2dc04bff20dd299d90204e9561` | 28 | 11 | 21 | 7 | 14 | 0 |
| `python-ecdsa` | `71e3fc7240cf31584fb0e10bd58e2830f2fc5afc` | 81 | 34 | 79 | 19 | 60 | 2 |
| `python-jose` | `018b310ddb8b50dcfd09a0c152117835a21dd656` | 66 | 38 | 39 | 30 | 9 | 0 |
| `python-rsa` | `42b0e14ffbeeb9d99d1037e6440a2cc61780e4ea` | 61 | 30 | 8 | 8 | 0 | 0 |
| `requests` | `76dfda3dbbe33933fa68700320ad889a3b97aa6a` | 130 | 37 | 5 | 5 | 0 | 0 |
| `sigstore-python` | `c98a5c4fa74492c9ba2db96f8c47c12adb8a9d05` | 215 | 66 | 80 | 36 | 44 | 0 |
| `ssh-audit` | `391bade118d433e9090e73453c19c1c6a5c1e628` | 185 | 50 | 3 | 2 | 1 | 0 |
| `urllib3` | `90afd7d87cb348c16094cc24493971324be928a0` | 190 | 83 | 9 | 2 | 7 | 0 |
| **Total** | **13 repos** | **2086** | **956** | **517** | **203** | **314** | **2** |

Note: In `summary.csv`, `production` (203) includes the 17 `dependency` findings alongside the 186 production code findings. `example` = 0 and `vendored` = 0 across all 13 repos.

---

## 3. Aggregate Finding Counts Across Versions

### By Risk Class (All Findings)

| Risk Class | `v0.2.0` | `v0.3.0` | `v0.3.1` | `v0.3.2` |
|---|---|---|---|---|
| `quantum_vulnerable` | 104 | 104 | 98 | 102 |
| `classical_weak` | 19 | 52 | 52 | 52 |
| `quantum_reduced_margin` | 8 | 8 | 8 | 8 |
| `no_known_quantum_risk` | 165 | 272 | 277 | 277 |
| `unknown` | 78 | 78 | 78 | 78 |
| **Total** | **374** | **514** | **513** | **517** |

### By Risk Class (Production Code Only, Excluding Dependencies)

| Risk Class | `v0.2.0` | `v0.3.0` | `v0.3.1` | `v0.3.2` |
|---|---|---|---|---|
| `quantum_vulnerable` | 35 | 35 | 31 | 34 |
| `classical_weak` | 9 | 30 | 29 | 29 |
| `quantum_reduced_margin` | 8 | 8 | 8 | 8 |
| `no_known_quantum_risk` | 20 | 78 | 78 | 78 |
| `unknown` | 38 | 38 | 37 | 37 |
| **Total** | **110** | **189** | **183** | **186** |

### By Confidence (All Findings)

| Confidence | `v0.2.0` | `v0.3.0` | `v0.3.1` | `v0.3.2` |
|---|---|---|---|---|
| `confirmed` | 284 | 292 | 286 | 288 |
| `potential` | 90 | 222 | 227 | 229 |
| `unknown` | 0 | 0 | 0 | 0 |

### By Path Kind (All Findings)

| Path Kind | `v0.2.0` | `v0.3.0` | `v0.3.1` | `v0.3.2` |
|---|---|---|---|---|
| `production` | 127 | 206 | 200 | 203 |
| `test` | 247 | 308 | 313 | 314 |
| `example` | 0 | 0 | 0 | 0 |
| `vendored` | 0 | 0 | 0 | 0 |

### By Operation (All Findings / Production Code Only)

| Operation | `v0.2.0` (All / Prod Code) | `v0.3.0` (All / Prod Code) | `v0.3.1` (All / Prod Code) | `v0.3.2` (All / Prod Code) |
|---|---|---|---|---|
| `hash` | 62 / 28 | 202 / 107 | 208 / 107 | 208 / 107 |
| `verify` | 120 / 15 | 120 / 15 | 118 / 13 | 120 / 15 |
| `key-load` | 54 / 38 | 54 / 38 | 54 / 37 | 54 / 37 |
| `sign` | 56 / 13 | 56 / 13 | 53 / 12 | 55 / 13 |
| `keygen` | 49 / 5 | 49 / 5 | 48 / 4 | 48 / 4 |
| `dependency` | 17 / — | 17 / — | 17 / — | 17 / — |
| `tls-config` | 6 / 1 | 6 / 1 | 5 / 0 | 5 / 0 |
| `encrypt` | 8 / 8 | 8 / 8 | 4 / 4 | 4 / 4 |
| `decrypt` | 0 / 0 | 0 / 0 | 4 / 4 | 4 / 4 |
| `key-exchange` | 2 / 2 | 2 / 2 | 2 / 2 | 2 / 2 |

---

## 4. Repository Prevalence (`analyze_validation.py prevalence`)

### `scanner-v0.3.2`

Command: `.\backend\.venv\Scripts\python.exe scripts\analyze_validation.py prevalence results\v0.3.2\findings.csv results\v0.3.2\summary.csv`

Repositories: 13; production code findings: 186 (dependency and non-production findings excluded)

#### Repositories with at least one production finding, by risk class

| risk class | repos | share | 95% CI |
|---|---|---|---|
| classical_weak | 8/13 | 61.5% | 35.5% to 82.3% |
| no_known_quantum_risk | 10/13 | 76.9% | 49.7% to 91.8% |
| quantum_reduced_margin | 2/13 | 15.4% | 4.3% to 42.2% |
| quantum_vulnerable | 5/13 | 38.5% | 17.7% to 64.5% |
| unknown | 6/13 | 46.2% | 23.2% to 70.9% |

#### Repositories by algorithm (top 15)

| algorithm | repos |
|---|---|
| SHA-256 | 10/13 |
| SHA-512 | 9/13 |
| SHA-1 | 7/13 |
| unknown (loaded key) | 6/13 |
| unknown (certificate) | 5/13 |
| SHA-384 | 5/13 |
| ECDSA | 4/13 |
| RSA | 4/13 |
| MD5 | 3/13 |
| ECDSA/ECDH | 2/13 |
| AES | 2/13 |
| ECDH | 1/13 |
| X25519 | 1/13 |
| RS256 | 1/13 |
| Ed25519 or Ed448 | 1/13 |

Caveat: the corpus is a hand-picked convenience sample of crypto-heavy libraries; do not generalise to all Python.

### `scanner-v0.3.1`

Command: `.\backend\.venv\Scripts\python.exe scripts\analyze_validation.py prevalence results\v0.3.1\findings.csv results\v0.3.1\summary.csv`

Repositories: 13; production code findings: 183 (dependency and non-production findings excluded)

#### Repositories with at least one production finding, by risk class

| risk class | repos | share | 95% CI |
|---|---|---|---|
| classical_weak | 8/13 | 61.5% | 35.5% to 82.3% |
| no_known_quantum_risk | 10/13 | 76.9% | 49.7% to 91.8% |
| quantum_reduced_margin | 2/13 | 15.4% | 4.3% to 42.2% |
| quantum_vulnerable | 5/13 | 38.5% | 17.7% to 64.5% |
| unknown | 6/13 | 46.2% | 23.2% to 70.9% |

#### Repositories by algorithm (top 15)

| algorithm | repos |
|---|---|
| SHA-256 | 10/13 |
| SHA-512 | 9/13 |
| SHA-1 | 7/13 |
| unknown (loaded key) | 6/13 |
| unknown (certificate) | 5/13 |
| SHA-384 | 5/13 |
| ECDSA | 4/13 |
| RSA | 4/13 |
| MD5 | 3/13 |
| ECDSA/ECDH | 2/13 |
| AES | 2/13 |
| ECDH | 1/13 |
| X25519 | 1/13 |
| RS256 | 1/13 |
| SHAKE256 | 1/13 |

Caveat: the corpus is a hand-picked convenience sample of crypto-heavy libraries; do not generalise to all Python.

### `scanner-v0.3.0`

Command: `.\backend\.venv\Scripts\python.exe scripts\analyze_validation.py prevalence results\v0.3.0\findings.csv results\v0.3.0\summary.csv`

Repositories: 13; production code findings: 189 (dependency and non-production findings excluded)

#### Repositories with at least one production finding, by risk class

| risk class | repos | share | 95% CI |
|---|---|---|---|
| classical_weak | 9/13 | 69.2% | 42.4% to 87.3% |
| no_known_quantum_risk | 10/13 | 76.9% | 49.7% to 91.8% |
| quantum_reduced_margin | 2/13 | 15.4% | 4.3% to 42.2% |
| quantum_vulnerable | 6/13 | 46.2% | 23.2% to 70.9% |
| unknown | 6/13 | 46.2% | 23.2% to 70.9% |

#### Repositories by algorithm (top 15)

| algorithm | repos |
|---|---|
| SHA-256 | 10/13 |
| SHA-512 | 9/13 |
| SHA-1 | 7/13 |
| unknown (loaded key) | 6/13 |
| unknown (certificate) | 5/13 |
| SHA-384 | 5/13 |
| ECDSA | 4/13 |
| RSA | 4/13 |
| MD5 | 3/13 |
| ECDSA/ECDH | 2/13 |
| AES | 2/13 |
| Ed25519 | 2/13 |
| ECDH | 1/13 |
| X25519 | 1/13 |
| RS256 | 1/13 |

### `scanner-v0.2.0`

Command: `.\backend\.venv\Scripts\python.exe scripts\analyze_validation.py prevalence results\findings.csv results\summary.csv`

Repositories: 13; production code findings: 110 (dependency and non-production findings excluded)

#### Repositories with at least one production finding, by risk class

| risk class | repos | share | 95% CI |
|---|---|---|---|
| classical_weak | 7/13 | 53.8% | 29.1% to 76.8% |
| no_known_quantum_risk | 6/13 | 46.2% | 23.2% to 70.9% |
| quantum_reduced_margin | 2/13 | 15.4% | 4.3% to 42.2% |
| quantum_vulnerable | 6/13 | 46.2% | 23.2% to 70.9% |
| unknown | 6/13 | 46.2% | 23.2% to 70.9% |

---

## 5. Precision & Accuracy Status

- **Status**: Pending human labeling (**S2**).
- `scripts/analyze_validation.py precision` has not been run because human labels (`usage_correct`, `class_reasonable`) are incomplete/pending across `results/labeling_production.csv`, `results/v0.3.0/diff_v0.2.0_to_v0.3.0.csv`, `results/v0.3.1/diff_v0.3.0_to_v0.3.1.csv`, `results/v0.3.2/diff_v0.3.0_to_v0.3.2.csv`, and `results/v0.3.2/diff_v0.3.1_to_v0.3.2.csv`.

---

## 6. Known Limitations Summary

See [docs/scanner-limitations.md](../scanner-limitations.md) for full details:
- Custom or pure-Python cryptographic implementations (`python-rsa`, pure-Python `ecdsa` primitives) are not detected at the arithmetic level.
- Dynamic `hmac.new` / `pbkdf2_hmac` / `scrypt` digests passed via variables or parameters are not statically resolved.
- Key/certificate loading (`key-load`) cannot determine the underlying algorithm statically (`unknown (loaded key)` / `unknown (certificate)`).
- Risk classification is context-blind (e.g., SHA-1 inside HMAC vs SHA-1 for digital signatures).
- Path classification (`production` vs `test`) relies on path heuristics (`example` and `vendored` never triggered on this corpus).
- Key passed as a function parameter to `.sign()` remains an unresolved false negative (`xfail`).
