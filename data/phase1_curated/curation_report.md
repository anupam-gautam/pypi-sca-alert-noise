# Phase 1 Dataset Curation Report

This report documents the reproducible curation, filtering, verification, and freezing of two input datasets for an empirical Software Composition Analysis (SCA) study on alert noise in the Python (PyPI) ecosystem.

## 1. Collection Metadata & Artifacts

| Dataset | Source | Collection Timestamp (UTC) | Output Files |
| :--- | :--- | :--- | :--- |
| **Repositories** (`n = 40`) | GitHub REST API v3 (`/search/repositories`, `/search/code`, `/repos/*/contents`, `/repos/*/commits/*`, pinned raw lock files) | `2026-12-23T13:47:29Z` | `repos_manifest.json`, `repos_manifest.csv`, `backup_scripts_and_logs/repos_funnel.json` |
| **PyPI Advisories** (`n = 25`) | OSV PyPI bulk archive (`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`, cached at `data/cache/osv_pypi_all.zip`, `39,026,893` bytes) | `2026-12-23T13:49:03Z` | `cves_manifest.json`, `cves_manifest.csv`, `backup_scripts_and_logs/cves_funnel.json` |
| **Validation** | Local automated verifier (`backup_scripts_and_logs/validate_datasets.py`) | `2026-12-23` | `backup_scripts_and_logs/validation_summary.json` |

---

## 2. Repository Corpus (`n = 40`)

### 2.1 Filter Funnel

All repositories were screened programmatically by `curate_repos.py` with hard inclusion criteria: public, non-fork, non-template, non-archived, primary language `Python`, root-level deterministic lock file (`poetry.lock`, `uv.lock`, or `pdm.lock`), ≥ 15 resolved packages, ≥ 100 GitHub stars, pushed within the last 18 months (cutoff: `2025-06-23T13:47:29Z`), identifiable SPDX open-source license, and at most 1 repository per GitHub owner/organization.

| Funnel Stage | Count | Notes |
| :--- | ---: | :--- |
| Unique repositories returned by search | 854 | Combined Repository Search + `pdm.lock` Code Search fallback |
| Excluded — duplicate owner/org | 15 | Enforced max 1 repo per owner |
| Excluded — repo flags or non-Python primary language | 22 | Fork, template, archived, private, or non-Python |
| Excluded — fewer than 100 stars | 2 | Below quality threshold |
| Excluded — stale push (> 18 months) | 13 | Last push before `2025-06-23T13:47:29Z` |
| Excluded — missing/unidentifiable SPDX license | 114 | Empty, `NOASSERTION`, `NONE`, or `OTHER` |
| Candidates inspected for root lock file | 688 | Root directory checked via GitHub Contents API |
| Excluded — no supported root lock file | 444 | No root `poetry.lock`, `uv.lock`, or `pdm.lock` |
| Excluded — ecosystem quota already full | 203 | Quota met for the detected lock-file type |
| Excluded — missing/invalid 40-char commit SHA | 0 | All surviving repos pinned to exact `HEAD` SHA |
| Excluded — unparseable/missing lock file | 0 | Downloaded directly at pinned `commit_sha` |
| Excluded — fewer than 15 locked packages | 1 | Below dependency-graph threshold |
| **Kept (final corpus)** | **40** | All pinned to exact 40-char default-branch `HEAD` SHA |

### 2.2 Lock-File Distribution

| Lock-File Ecosystem | Count | Share |
| :--- | ---: | ---: |
| `poetry.lock` | 14 | 35.0% |
| `uv.lock` | 14 | 35.0% |
| `pdm.lock` | 12 | 30.0% |
| **Total** | **40** | **100.0%** |

### 2.3 Application Domain & Engineering Quality Signals

| Domain Category | Count | Share |
| :--- | ---: | ---: |
| `library_framework` | 13 | 32.5% |
| `web_backend_api` | 11 | 27.5% |
| `data_ml` | 7 | 17.5% |
| `cli_tool` | 5 | 12.5% |
| `devops_security` | 4 | 10.0% |

| Quality Signal | Count | Share |
| :--- | ---: | ---: |
| Has CI workflow (`.github/workflows/*.yml\|yaml`) | 35 / 40 | 87.5% |
| Has test suite (`tests/` or `test/`) | 36 / 40 | 90.0% |
| Has both CI and tests | 31 / 40 | 77.5% |

---

## 3. PyPI Advisory Corpus (`n = 25`)

### 3.1 Filter Funnel

All advisories were filtered locally from `data/cache/osv_pypi_all.zip` by `curate_cves.py`, strictly excluding `MAL-*` malicious/typosquatting records and withdrawn advisories, requiring a `CVE-*` alias and a PyPI `affected` entry, keeping Critical/High severity advisories (CVSS v3.x ≥ 7.0 or GHSA severity `CRITICAL`/`HIGH`), and filtering to OSV `published` dates in 2022–2026.

| Funnel Stage | Count | Notes |
| :--- | ---: | :--- |
| Total JSON records in OSV PyPI archive | 27,437 | Official bulk dump (`all.zip`) |
| Excluded — `MAL-*` prefix | 12,283 | Malicious/typosquatting packages excluded |
| Excluded — withdrawn advisory | 631 | `withdrawn` field populated |
| Excluded — no `CVE-*` alias | 336 | Non-CVE records |
| Excluded — no PyPI `affected` entry | 0 | Archive already scoped to PyPI |
| Excluded — non-Critical/High severity | 8,593 | Below CVSS v3.x 7.0 / not `CRITICAL` or `HIGH` |
| Excluded — OSV `published` outside 2022–2026 | 441 | Pre-2022 publication date |
| **Eligible High/Critical CVE pool (deduplicated by `cve_id`)** | **3,175** | Candidate pool for two-part sampling |
| **Selected (final manifest)** | **25** | 25 unique CVEs across 25 unique PyPI packages |

### 3.2 Sampling Breakdown, Severity & Metadata Completeness

| Metric | Value |
| :--- | :--- |
| Sampling group — `cwe_top25` | 15 (60.0%) |
| Sampling group — `both` (high-impact package **and** 2024 CWE Top 25) | 7 (28.0%) |
| Sampling group — `top_package` | 3 (12.0%) |
| Severity — `CRITICAL` | 18 (72.0%) |
| Severity — `HIGH` | 7 (28.0%) |
| Patch commit URL present (`has_patch_commit_url = true`) | 21 / 25 (84.0%) |
| Patch commit URL missing (`has_patch_commit_url = false`) | 4 / 25 (16.0%) |

*(Note on metadata completeness: advisories lacking a patch commit URL—`CVE-2026-41283`, `CVE-2026-55209`, `CVE-2021-36711`, and `CVE-2026-48818`—are retained deliberately because missing remediation metadata is an empirical metric of the study. Additionally, `CVE-2026-97689`, `CVE-2026-69244`, and `CVE-2026-44364` carry GHSA severity labels without a CVSS v3 vector in OSV, so `cvss_score` is recorded as `null`.)*

*(Note on CVE year vs. OSV `published_date`: all 25 advisories have OSV `published_date` timestamps in 2022–2026; two records are backfilled advisories for earlier CVE identifiers: `CVE-2012-2374` (`tornado`, OSV published `2022-05-17`) and `CVE-2021-36711` (`octobot`, OSV published `2022-07-17`).)*

### 3.3 2024 CWE Top 25 Coverage Table

All **25 / 25** weaknesses from the official 2024 CWE Top 25 are represented across the 25 curated advisories. Counts can exceed 2 because individual multi-CWE advisories map to more than one Top 25 entry.

| 2024 CWE Top 25 ID | Advisories Covering CWE | Mapped CVE IDs |
| :--- | ---: | :--- |
| `CWE-79` | 2 | `CVE-2023-5688`, `CVE-2026-56260` |
| `CWE-787` | 2 | `CVE-2026-96639`, `CVE-2026-54334` |
| `CWE-89` | 2 | `CVE-2024-12909`, `CVE-2026-132092` |
| `CWE-352` | 2 | `CVE-2024-22416`, `CVE-2026-44364` |
| `CWE-22` | 1 | `CVE-2026-56260` |
| `CWE-125` | 3 | `CVE-2026-96639`, `CVE-2026-55209`, `CVE-2026-69244` |
| `CWE-78` | 1 | `CVE-2026-114107` |
| `CWE-416` | 1 | `CVE-2026-69244` |
| `CWE-862` | 1 | `CVE-2026-77244` |
| `CWE-434` | 1 | `CVE-2021-36711` |
| `CWE-94` | 2 | `CVE-2026-114107`, `CVE-2026-56260` |
| `CWE-20` | 1 | `CVE-2012-2374` |
| `CWE-77` | 1 | `CVE-2026-114107` |
| `CWE-287` | 1 | `CVE-2026-77244` |
| `CWE-269` | 1 | `CVE-2026-114612` |
| `CWE-502` | 1 | `CVE-2026-25632` |
| `CWE-200` | 1 | `CVE-2026-53998` |
| `CWE-863` | 1 | `CVE-2026-41283` |
| `CWE-918` | 3 | `CVE-2026-114107`, `CVE-2026-56260`, `CVE-2026-48818` |
| `CWE-119` | 1 | `CVE-2026-39892` |
| `CWE-476` | 1 | `CVE-2026-55209` |
| `CWE-798` | 1 | `CVE-2026-56260` |
| `CWE-190` | 1 | `CVE-2025-30405` |
| `CWE-400` | 2 | `CVE-2024-49767`, `CVE-2026-69244` |
| `CWE-306` | 1 | `CVE-2026-56260` |

---

## 4. Package Overlap Between Curated Repositories and Advisories (Visibility Only)

Repositories were **not** filtered to force matches against `cves_manifest.json` (avoiding selection bias). After freezing both datasets independently, `validate_datasets.py` checked normalized PEP 503 package-name overlap between each repository's pinned lock file and the 25 packages in `cves_manifest.json`:

- **Repositories referencing ≥ 1 curated advisory package:** **39 / 40 (97.5%)**
- **Curated advisory packages appearing in ≥ 1 lock file:** **10 / 25** (`aiohttp`, `cryptography`, `django`, `flask`, `jinja2`, `pillow`, `starlette`, `tornado`, `urllib3`, `werkzeug`)

*(Note: package-name overlap does not imply version vulnerability or reachability; version-range matching and reachability analysis belong to subsequent phases.)*

---

## 5. Automated Sanity Validation

Running `python data/phase1_curated/backup_scripts_and_logs/validate_datasets.py` returned exit code `0` (`ALL VALIDATION CHECKS PASSED.`):

- Exact counts within target ranges: **40** repos (target: 30–50) and **25** CVEs (target: 20–30).
- Zero duplicate repositories, zero duplicate GitHub owners, and zero duplicate `CVE-*` or `OSV` IDs.
- All 40 repositories contain valid 40-character hexadecimal `commit_sha` values, root-level lock-file paths matching `lockfile_type`, ≥ 100 stars, ≥ 15 resolved packages, and identifiable SPDX licenses.
- All 25 advisories verified directly against `data/cache/osv_pypi_all.zip`, confirming PyPI ecosystem membership, zero `MAL-*` entries, and zero withdrawn records.

---

## 6. Reproducibility

To regenerate or verify the frozen datasets from the repository root:

```powershell
# 1. Re-curate PyPI advisories (uses cached data/cache/osv_pypi_all.zip if present)
python data/phase1_curated/backup_scripts_and_logs/curate_cves.py

# 2. Re-curate GitHub repositories (requires GITHUB_TOKEN in environment)
python data/phase1_curated/backup_scripts_and_logs/curate_repos.py

# 3. Run automated validation checks
python data/phase1_curated/backup_scripts_and_logs/validate_datasets.py
```
