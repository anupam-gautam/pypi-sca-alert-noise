# Fast-Track Empirical Results: Python (PyPI) SCA Alert Noise Study

**Preprint / Workshop Paper Quantitative Summary (4-Page arXiv / Workshop Target)**
- **Generated (UTC):** `2026-12-31`
- **Frozen Dataset Baseline:** 40 curated Python GitHub repositories pinned to exact 40-char `commit_sha` (`14 poetry.lock`, `14 uv.lock`, `12 pdm.lock`); 40/40 deterministic CycloneDX 1.5 SBOMs (`28` via `Trivy v0.77.0`, `12` `pdm.lock` via `pdm_to_cyclonedx.py` because Trivy v0.77.0 returned 0 components on all 12 `pdm.lock` repositories).
- **Baseline Alerts:** **1,070** normalized Critical/High alerts across **31 / 40** repositories (**336** unique canonical OSV IDs, **55** unique PyPI packages; **104** Critical, **966** High).
- **Execution Environment:** AST static import scan executed offline (`--network=none`) inside the sandboxed Docker container (`sca-phase2-sandbox:latest`, 2 CPUs, 4 GB RAM, 120s timeout) across **4,078** Python source files (`12` syntax errors, primarily Jinja2 cookiecutter template `.py` files).

---

## Executive Summary (Paper Abstract / Headline Numbers)

| Dimension | Key Empirical Finding | Research Question |
| :--- | :--- | :---: |
| **Scanner Disagreement** | **10.7%** (`114 / 1,070`) of alerts disagree between `OSV-Scanner v2.8.1` and `Trivy v0.77.0` on identical SBOMs (`32` OSV-only, `82` Trivy-only); additionally, `Trivy v0.77.0` silently yields **0 components** on 12/12 `pdm.lock` repos. | **RQ1** |
| **Module-Import Reachability ($C_{\text{mod}}$)** | Only **30.8%** (`330 / 1,070`) of Critical/High alerts are directly imported anywhere in the repo (**24.8%** in production code, **6.1%** in tests only); **69.2%** (`740 / 1,070`) are never directly imported. | **RQ1** |
| **Direct vs. Transitive Split** | **64.4%** (`689 / 1,070`) of alerts originate in transitive dependencies (2–4 hops), versus **35.6%** (`381 / 1,070`) in direct dependencies (`32.7%` runtime direct, `2.9%` dev/optional direct). | **RQ2** |
| **Hop-Depth Attenuation** | Direct-import reachability ($C_{\text{mod}}$) drops monotonically with hop depth: **69.0%** (1-hop) $\rightarrow$ **12.4%** (2-hop) $\rightarrow$ **1.6%** (3-hop) $\rightarrow$ **0.0%** (4-hop). | **RQ2** |
| **Dead Direct & Phantom Transitive Deps** | **11.0%** (`118 / 1,070`) are **dead direct dependencies** (declared in `pyproject.toml`, never imported); **6.3%** (`67 / 1,070`) are **phantom transitive imports** (imported directly without being declared in `pyproject.toml`). | **RQ2** |
| **Advisory Metadata Gaps** | **100.0%** (`336 / 336`) of PyPI OSV records lack explicit machine-readable vulnerable function/symbol fields; **20.5%** (`69 / 336`) lack patch commit URLs; **37.8%** (`127 / 336`) lack CVSS v3 vectors (`125` are CVSS v4-only); **56.6%** (`190 / 336`) miss at least one core field. | **RQ3** |
| **Native C/C++/Rust Boundary Opacity** | **33.6%** (`360 / 1,070`) of alerts occur in 12 native-backed PyPI packages (e.g., `pillow`, `cryptography`, `lxml`, `pyarrow`, `torch`, `orjson`, `protobuf`), where Python-only static call graphs cannot trace across the FFI/wheel boundary. | **RQ3** |

---

## RQ1: Baseline Alert Volume, Scanner Disagreement, and $C_{\text{mod}}$ Reduction

### Table 1: Baseline Scanner Agreement & Disagreement (Phase 2 Frozen Baseline)

| Detection Category | Alert Count | Share (%) |
| :--- | ---: | ---: |
| Both `OSV-Scanner` and `Trivy` | 956 | 89.3% |
| `OSV-Scanner` only | 32 | 3.0% |
| `Trivy` only | 82 | 7.7% |
| **Total Disagreement** | **114** | **10.7%** |
| **Total Normalized Critical/High Alerts** | **1,070** | **100.0%** |

### Table 2: Package-Level Alerts vs. Module-Import Reachability ($C_{\text{mod}}$)

Static AST analysis (`ast.Import`, `ast.ImportFrom`, plus string-literal `importlib.import_module` / `__import__`) was run across all **31 alerted repositories** (**4,078** `.py` files) using a manually verified 55-package PyPI-distribution-to-import-module mapping (e.g., `pillow` $\rightarrow$ `PIL`, `dnspython` $\rightarrow$ `dns`, `pyjwt` $\rightarrow$ `jwt`, `pyopenssl` $\rightarrow$ `OpenSSL`, `gitpython` $\rightarrow$ `git`, `protobuf` $\rightarrow$ `google.protobuf`, `jaraco-context` $\rightarrow$ `jaraco.context`, `python-multipart` $\rightarrow$ `multipart`/`python_multipart`).

| Reachability Tier | Alert Count | Share (%) | Alerts Pruned (%) |
| :--- | ---: | ---: | ---: |
| Package-level baseline (OSV-Scanner $\cup$ Trivy) | 1,070 | 100.0% | 0.0% |
| Directly imported anywhere in repo ($C_{\text{mod}}$) | 330 | 30.8% | **69.2%** |
| Directly imported in production code only ($C_{\text{mod}}^{\text{prod}}$) | 265 | 24.8% | **75.2%** |
| Imported in tests only (`tests/`, `test_*.py`, `conftest.py`) | 65 | 6.1% | — |
| Never directly imported anywhere | 740 | 69.2% | — |

**By Severity:**
- **CRITICAL (`n = 104`):** `36` directly imported (**34.6%**), `68` never directly imported (**65.4%**).
- **HIGH (`n = 966`):** `294` directly imported (**30.4%**), `672` never directly imported (**69.6%**).

---

## RQ2: Structural Drivers of Alert Attenuation (Hop Depth & Package Concentration)

Exact shortest-path dependency hop depths were computed via BFS over each repository's pinned lock file (`poetry.lock`, `uv.lock`, `pdm.lock`) rooted at direct dependencies declared in the repository's pinned `pyproject.toml` (and `uv.lock` virtual/editable root). **1,070 / 1,070 (100.0%)** alerts resolved cleanly with **0 unresolved** and **0 fallback** cases.

### Table 3: Direct (1-Hop) vs. Transitive (2–4 Hops) Alert Distribution & $C_{\text{mod}}$ Attenuation Curve

| Hop Depth | Dependency Class | Total Alerts | Share of Alerts (%) | Directly Imported ($C_{\text{mod}}$) | Never Directly Imported | $C_{\text{mod}}$ Reachability (%) | Pruned (%) |
| :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | Direct (1-hop) | 381 | 35.6% | 263 | 118 | **69.0%** | 31.0% |
| **2** | Transitive (2-hop) | 526 | 49.2% | 65 | 461 | **12.4%** | 87.6% |
| **3** | Transitive (3-hop) | 129 | 12.1% | 2 | 127 | **1.6%** | 98.4% |
| **4** | Transitive (4-hop) | 34 | 3.2% | 0 | 34 | **0.0%** | 100.0% |
| **5+** | Transitive (5+ hops) | 0 | 0.0% | 0 | 0 | — | — |
| **All** | **Total** | **1,070** | **100.0%** | **330** | **740** | **30.8%** | **69.2%** |

*Direct-dependency scope breakdown:* Of the 381 direct (1-hop) alerts, **350** (`32.7%` of all alerts) are runtime direct dependencies (`[project].dependencies` / `[tool.poetry.dependencies]`) and **31** (`2.9%` of all alerts) are dev or optional direct dependencies.

*By lock-file ecosystem:*
- `poetry.lock` (`n = 516`): `172` direct (`33.3%`), `344` transitive (`66.7%`).
- `pdm.lock` (`n = 461`): `164` direct (`35.6%`), `297` transitive (`64.4%`).
- `uv.lock` (`n = 93`): `45` direct (`48.4%`), `48` transitive (`51.6%`).

### Table 4: Cross-Classification of Alert Attenuation Categories

| Attenuation Category | Alert Count | Share (%) | Interpretation |
| :--- | ---: | ---: | :--- |
| **Transitive-only (never directly imported)** | 622 | 58.1% | Pulled in at 2–4 hops; app never imports it directly (only reachable if an intermediate library invokes the vulnerable path). |
| **Imported direct dependency** | 263 | 24.6% | Declared in `pyproject.toml` and directly imported by application/test code (primary triage target). |
| **Dead direct dependency** | 118 | 11.0% | Declared in `pyproject.toml` at 1-hop, yet never imported in any `.py` file (e.g., CLI tools, extras, unused pins). |
| **Phantom transitive import** | 67 | 6.3% | Not declared in `pyproject.toml` (2–3 hops), yet directly imported by the repository's own `.py` code. |

### Table 5: Top 15 Alerted PyPI Packages & Direct-Import Rates

| Package | Total Alerts | Directly Imported ($C_{\text{mod}}$) | Never Directly Imported | $C_{\text{mod}}$ Rate (%) | Native C/C++/Rust? |
| :--- | ---: | ---: | ---: | ---: | :---: |
| `pillow` | 277 | 200 | 77 | 72.2% | Yes (C) |
| `aiohttp` | 123 | 31 | 92 | 25.2% | Optional C |
| `virtualenv` | 105 | 15 | 90 | 14.3% | No |
| `urllib3` | 97 | 5 | 92 | 5.2% | No |
| `cryptography` | 37 | 11 | 26 | 29.7% | Yes (Rust/OpenSSL) |
| `certifi` | 33 | 0 | 33 | 0.0% | No |
| `gitpython` | 29 | 0 | 29 | 0.0% | No |
| `pypdf` | 29 | 1 | 28 | 3.4% | No |
| `pyjwt` | 28 | 7 | 21 | 25.0% | No |
| `transformers` | 28 | 0 | 28 | 0.0% | No |
| `jinja2` | 27 | 6 | 21 | 22.2% | No |
| `pyasn1` | 24 | 0 | 24 | 0.0% | No |
| `tornado` | 19 | 0 | 19 | 0.0% | No |
| `soupsieve` | 16 | 0 | 16 | 0.0% | No |
| `starlette` | 15 | 6 | 9 | 40.0% | No |

*Observation:* Just **4 packages** (`pillow`, `aiohttp`, `virtualenv`, `urllib3`) account for **56.3%** (`602 / 1,070`) of all Critical/High alerts. Transitive infrastructure libraries (`urllib3`, `certifi`, `pyasn1`, `soupsieve`) have near-0% direct application imports, whereas `pillow` exhibits high alert volume (277) due to bundled C image codecs.

---

## RQ3: Barriers to Automated Reachability in Python (Advisory Metadata & Native Code)

All **336 / 336 (100.0%)** unique canonical OSV IDs from `baseline_alerts.json` were matched in the frozen OSV PyPI bulk dump (`data/cache/osv_pypi_all.zip`, 27,437 records).

### Table 6: OSV Advisory Metadata Completeness (Canonical OSV IDs & Alert-Weighted Impact)

| Metadata Field | Missing OSV IDs (`n = 336`) | Missing OSV (%) | Missing Alerts (`n = 1,070`) | Missing Alerts (%) | Missing After Alias Merge (`n = 336`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Explicit vulnerable function / symbol** (`ecosystem_specific`) | **336** | **100.0%** | **1,070** | **100.0%** | 336 (100.0%) |
| **Reference tagged `type: "FIX"`** | 330 | 98.2% | 1,063 | 99.4% | — |
| **CVSS v3 vector** (`severity[].type == CVSS_V3`) | **127** | **37.8%** | **588** | **55.0%** | 85 (25.3%) |
| **Patch commit URL** (GitHub/GitLab/git commit regex) | **69** | **20.5%** | **153** | **14.3%** | 66 (19.6%) |
| **CWE ID** (`database_specific.cwe_ids`) | **17** | **5.1%** | **28** | **2.6%** | 17 (5.1%) |
| **Fixed version** (`affected[].ranges[].events[].fixed`) | **16** | **4.8%** | **32** | **3.0%** | 15 (4.5%) |
| **Missing $\ge 1$ of the 4 core fields** (Commit, CWE, CVSS v3, Fixed) | **190** | **56.6%** | **705** | **65.9%** | — |

**Key RQ3 Insights for the Paper:**
1. **Zero Machine-Readable Vulnerable Functions (100% Gap):** Unlike ecosystems such as Go (where OSV populates `ecosystem_specific.imports` with vulnerable symbols), **0 / 336** PyPI advisories declare machine-readable vulnerable function names. Automated function-level reachability ($C_{\text{vuln\_func}}$) must therefore scrape patch commits—yet **20.5%** (`69 / 336`) of canonical advisories (and **19.6%** even after merging PYSEC/GHSA aliases) lack any direct patch commit URL, creating an immediate ceiling on automated CVE-to-function mapping (aligning with *VFArchē*).
2. **CVSS v3 $\rightarrow$ v4 Schema Transition Gap:** While **37.8%** (`127 / 336`, affecting **55.0%** of alerts) lack a CVSS v3 vector, **125 / 127** actually carry a **CVSS v4** vector instead (only `2 / 336` advisories / `12` alerts lack *both* CVSS v3 and v4). Legacy SCA triage pipelines expecting CVSS v3 scores silently lose numeric prioritization on over half of alert volume unless updated for CVSS v4.
3. **Top Vulnerability Classes (CWEs):** `CWE-400` Uncontrolled Resource Consumption (`66`), `CWE-770` Allocation Without Limits (`46`), `CWE-407` Inefficient Algorithmic Complexity (`25`), `CWE-22` Path Traversal (`18`), `CWE-78` OS Command Injection (`17`).
4. **Native C/C++/Rust Boundary Opacity:** **360 / 1,070 (33.6%)** alerts affect 12 native-backed PyPI packages (`pillow`, `cryptography`, `lxml`, `pyarrow`, `torch`, `orjson`, `ujson`, `brotli`, `msgpack`, `pyopenssl`, `granian`, `protobuf`), where Python-only static call graphs cannot trace execution inside vendored native binaries/extensions.

---

## Threats to Validity (For Paper Discussion Section)

- **Direct Import vs. Transitive Execution ($C_{\text{mod}}$ vs. $C_{\text{vuln\_func}}$):** Static AST scanning of repository source code measures *direct application-level module imports* ($C_{\text{mod}}$). A transitive package never directly imported by the app (58.1% of alerts) may still be imported and invoked *indirectly* by a direct dependency (e.g., `requests` $\rightarrow$ `urllib3` $\rightarrow$ `certifi`). Thus, $C_{\text{mod}}$ provides a fast upper-bound noise indicator for direct-code exposure and motivates full inter-procedural call-graph reachability ($C_{\text{vuln\_func}}$) and manual ground-truth auditing in the extended journal/conference version.
- **Dynamic Imports & Plugin Loading:** Python supports dynamic imports (`importlib.import_module(var)`, entry-point plugins, CLI subprocess invocations). Our AST scanner captures static string-literal `importlib.import_module("...")` and `__import__("...")`, but non-literal dynamic expressions or CLI-only tool invocations (e.g., invoking `black` or `virtualenv` via shell/CI) are not counted as Python module imports.
- **Windows NTFS Checkout Edge Case:** One repository (`yihong0618/gitblog`) contained a non-Python backup markdown file with a colon (`:`) in its filename (`BACKUP/253_feat:.store.backup.in.another.branch.md`). It was checked out at its exact pinned `commit_sha` using Git sparse-checkout excluding `/BACKUP/`, preserving 100% of `.py`, `pyproject.toml`, and `pdm.lock` files.

---

## Reproducibility & File Index (`preprint_fasttrack/`)

All fast-track preprint scripts and outputs are self-contained in `preprint_fasttrack/`:
- `task1_advisory_metadata.py` $\rightarrow$ `task1_advisory_metadata.{json,csv}`, `task1_summary.json`
- `clone_alerted_repos.py` $\rightarrow$ `clone_status.json` (clones 31 alerted repos into git-ignored `repos/` at exact `commit_sha`)
- `task2_hop_depth.py` $\rightarrow$ `task2_hop_depth.{json,csv}`, `task2_summary.json`
- `task3_ast_reachability.py` $\rightarrow$ `task3_cmod_reachability.{json,csv}`, `task3_summary.json` (run via `.\docker\run_sandbox.ps1 -Offline`)
- `fasttrack_results.md` — this report.
