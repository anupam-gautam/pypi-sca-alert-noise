# Research Study Roadmap: 13-Week Execution Plan

Follow these 10 ordered steps across 13 weeks to take your Python (PyPI) SCA alert-noise study from initial setup to a finished paper, public GitHub repository, and grad school outreach.

---

## Phase 1: Scope & Dataset Curation

### 1. Lock your scope and read the 3 baseline methodologies
*Week 1 • Phase 1*

- Commit in writing to Python (PyPI) only, your 2–3 research questions (keep RQ1–RQ2 if aiming for a 4-page workshop paper, or RQ1–RQ3 for 6 pages / arXiv), and two hard boundaries:
  - You are measuring **static reachability** (does a code path exist to the vulnerable function?), not runtime exploitability.
  - You will use **zero proprietary or employer code**—strictly public open-source data.
- Read the methodology sections of your three anchor papers in order: *A Reality Check on SBOM-based Vulnerability Management*, *A Ground-Truth-Based Evaluation*, and *VulTracer*. (Skim *VFArchē* and *Cross-Ecosystem Python Analysis* for Python edge cases.)
- **Deliverable:** A 1-page study protocol document with your locked RQs and scope rules.

### 2. Curate your 30–50 Python repositories and 20–30 OSV CVEs
*Week 2 • Phase 1*

- Build two clean, frozen input lists before running any scanners:
  - **Repositories (30–50 public GitHub projects):** Only pick Python repos that use strict lock files (`poetry.lock`, `uv.lock`, or `pdm.lock`). Skip loose `requirements.txt` files so exact dependency versions stay reproducible, and prefer repos with existing CI/test suites. Record the exact Git commit hash for every repo.
  - **CVEs (20–30 PyPI advisories from `osv.dev`):** Mirror *VulTracer*'s two-part sampling rule by mixing (1) heavily downloaded Python libraries (e.g., `urllib3`, `requests`, `cryptography`, `jinja2`, `pillow`, `pyyaml`, `django`, `flask`) and (2) vulnerability variety across the 2024 CWE Top 25.
- Rate-limit any GitHub, PyPI, or OSV API calls—or download OSV's bulk data dumps instead of hammering public endpoints.
- **Deliverable:** Frozen repository manifest (URLs + pinned commit hashes) and CVE list.

---

## Phase 2: Sandboxed Scanning & Baseline Alerts

### 3. Set up a Dockerized workspace and generate lock-file SBOMs
*Week 3 • Phase 2*

- Create a sandboxed Docker environment with strict CPU, memory (e.g., 4 GB), and timeout (e.g., 120 seconds) limits so untrusted third-party packages stay isolated and large dependency trees cannot crash your machine.
- Start with a quick win on 5 familiar repos to verify your scripts work smoothly, then generate deterministic SBOMs strictly from each repo's lock file across all 30–50 projects (Stage 1 of the two-stage SBOM workflow).
- **Deliverable:** Reproducible Docker setup and clean lock-file SBOMs for 100% of your target repos.

### 4. Run baseline package-level scans and normalize alerts to OSV
*Week 4 • Phase 2 (Checkpoint 1)*

- Run both `OSV-Scanner` and `Trivy` on every repo's lock file / SBOM to collect your raw package-level Critical and High alerts.
- Because scanners format vulnerability records and version ranges differently, map every finding to its canonical OSV ID. Log every case where `OSV-Scanner` and `Trivy` disagree on the exact same lock file—that scanner-disagreement metric feeds directly into **RQ1**.
- **Deliverable:** A single normalized JSON/CSV baseline table of package-level CVEs per repository.

---

## Phase 3: Static Reachability Analysis

### 5. Map each flagged CVE to its exact vulnerable Python function(s)
*Week 5 • Phase 3*

- For each CVE flagged in your baseline dataset, inspect the OSV/GHSA advisory and linked GitHub patch commit to identify the specific vulnerable function name(s) (`Vul_func`).
- Keep a dedicated **Missing Metadata log** for every CVE where the vulnerable function is unlisted or does not appear directly in the patched code (*VFArchē* found this occurs in > 26% of cases). Do not treat missing entries as errors—they are a core empirical finding for **RQ3**.
- **Deliverable:** Verified CVE-to-function mapping table plus your Missing Metadata log.

### 6. Build and test an MVP reachability script on 5–15 repos
*Week 6 • Phase 3*

- Reuse off-the-shelf static analysis tools (CodeQL and/or Semgrep, plus Python call-graph tooling if needed) rather than writing a custom analysis engine from scratch.
- Test your end-to-end script on 5–15 repos and 10–20 CVEs first. For each alert, output two clear reachability tiers:
  - **Module-import level ($C_{\text{mod}}$):** Does the application actually import the flagged package anywhere?
  - **Vulnerable-function level ($C_{\text{vuln\_func}}$):** Does a static call path exist from an app entry point to the specific vulnerable function?
- **Deliverable:** A working end-to-end MVP reachability script verified on a small batch.

### 7. Scale reachability across all 30–50 repos and track hop depth
*Weeks 7–8 • Phase 3 (Checkpoint 2)*

- Run your pipeline across all 30–50 repositories. To avoid out-of-memory failures on deep dependency trees, cache per-package analysis results ("analyze once, reuse many times") and enforce your 120s / 4 GB limits.
- Extend the output with two extra columns:
  - **Dependency hop distance (1–4 hops):** Mark whether the vulnerable package is a direct dependency (1 hop) or transitive (2, 3, or 4+ hops) to measure attenuation along the chain (**RQ2**).
  - **Native C/C++ boundary flag:** Flag packages that bundle pre-compiled C/C++ libraries inside Python wheels (such as OpenSSL in `cryptography`) where Python-only static call graphs cannot trace further (**RQ3**).
- **Deliverable:** Complete reachability matrix (`Reachable`, `Unreachable`, or `Missing Metadata`) with hop-distance data.

---

## Phase 4: Attenuation Analysis & Manual Audit

### 8. Classify why alerts disappeared (Attenuation Analysis)
*Week 9 • Phase 4*

- Analyze your reachability matrix in Python (`pandas`) to explain where the alert noise comes from:
  - Split pruned alerts into **dead dependencies** (listed in the lock file, never imported) versus **safe-API usage** (imported, but only non-vulnerable functions are called).
  - Group packages into **broad-API libraries** (large, multi-purpose packages) versus **narrow-API libraries** (small, single-purpose packages) and compare their reachability rates.
  - Plot the percentage of reachable alerts from 1 hop through 4 hops.
  - *(Optional)* Run existing unit tests on a subset of repos to see whether test suites actually reach the statically flagged call sites (inspired by *FIKA*).
- **Deliverable:** Categorized false-positive breakdown tables and attenuation charts for **RQ1** and **RQ2**.

### 9. Manually audit 50–100 alerts to verify tool accuracy
*Week 10 • Phase 4 (Checkpoint 3)*

- Select a stratified sample of 50–100 alerts (covering reachable, unreachable, direct, and transitive cases) and trace the source code by hand.
- Use your manual ground truth to calculate verified precision, recall, and false-positive reduction. Categorize every case where the static tool failed or gave an uncertain result—such as dynamic Python calls (`obj[var]()`), callbacks, missing advisory metadata, or vendored C/C++ binaries. This becomes your **RQ3** failure-mode taxonomy and anchors your *Threats to Validity* section.
- **Deliverable:** Audited ground-truth spreadsheet, verified accuracy metrics, and failure-mode taxonomy.

---

## Phase 5: Writing, Replication Package & Outreach

### 10. Write the paper, publish your GitHub repo, and email professors
*Weeks 11–13 • Phase 5 (Final Milestone)*

- Finish in three focused weekly sprints:
  - **Week 11 (Draft):** Write a 4–6 page paper (*Introduction*, *Methodology*, *Results* organized by RQ1–RQ3, *Failure Analysis / Threats to Validity*) in LaTeX or Markdown for MSR, SCORED (ACM CCS), or an arXiv preprint.
  - **Week 12 (Package):** Publish a clean, public GitHub replication package containing your Dockerfiles, analysis scripts, pinned repo/CVE manifests, and result CSVs with a clear `README`. Confirm zero proprietary data is present.
  - **Week 13 (Submit & Outreach):** Submit the workshop paper or post the arXiv preprint, then email 5–10 professors in software security or program analysis with your draft PDF and GitHub repo attached.
- **Deliverable:** Public GitHub replication repo, submitted paper/preprint, and faculty outreach emails sent.

---

## Key Checkpoints & Safety Guardrails

| Checkpoint | Target Week | Sign-Off Criteria Before Moving On |
| :--- | :--- | :--- |
| **Protocol Freeze** | End of Week 2 | 30–50 lock-file Python repos pinned by commit hash + 20–30 OSV CVEs selected |
| **Checkpoint 1** | End of Week 4 | 100% of repos have lock-file SBOMs and normalized `OSV-Scanner` + `Trivy` alert counts |
| **Checkpoint 2** | End of Week 8 | Full reachability matrix ($C_{\text{mod}}$ and $C_{\text{vuln\_func}}$) + 1–4 hop distances generated |
| **Checkpoint 3** | End of Week 10 | 50–100 alerts manually audited with verified precision/recall and failure modes |
| **Final Milestone** | End of Week 13 | Public GitHub replication repo live + paper submitted/posted + 5–10 faculty emails sent |

- **Sandbox rule:** Never run untrusted open-source packages or test suites outside your Docker container.
- **Scaling rule:** If a repository's call graph hangs or exceeds 4 GB RAM / 120 seconds, log it as a timeout and move on—timeouts themselves are valid empirical data on static analysis scalability.

---

## Progress Checklist

- [x] **Step 1 (Week 1):** Lock scope, RQs, and read the 3 baseline methodologies
- [x] **Step 2 (Week 2):** Curate 30–50 Python repos (`40` done) & 20–30 OSV CVEs (`25` done)
- [x] **Step 3 (Week 3):** Set up Dockerized workspace and generate lock-file SBOMs *(40/40 populated: 28 via `trivy`, 12 `pdm.lock` via `pdm_to_cyclonedx`)*
- [x] **Step 4 (Week 4):** Run `OSV-Scanner` + `Trivy` baseline scans and normalize alerts to OSV *(Checkpoint 1 — 40/40 scanned, 0 errors, 1,070 Critical/High alerts, 10.7% scanner disagreement)*
- [x] **Fast-Track Preprint Sprint (`preprint_fasttrack/`):** Completed 4-page arXiv/workshop empirical sprint in dedicated root folder `preprint_fasttrack/` *(336/336 OSV advisory metadata audit: 100% missing explicit vuln functions, 20.5% missing patch commits, 37.8% missing CVSS v3; 1,070/1,070 hop-depth BFS: 35.6% direct vs 64.4% transitive; offline Docker AST $C_{\text{mod}}$ across 31 repos / 4,078 `.py` files: 30.8% directly imported, 69.2% never directly imported, attenuation 69.0% → 12.4% → 1.6% → 0.0% across hops 1–4; see `preprint_fasttrack/fasttrack_results.md`)*
- [ ] **Step 5 (Week 5 — Extended Study):** Map flagged CVEs to vulnerable Python functions + Missing Metadata log
- [ ] **Step 6 (Week 6 — Extended Study):** Build and test MVP function-level reachability script ($C_{\text{vuln\_func}}$) on 5–15 repos
- [ ] **Step 7 (Weeks 7–8 — Extended Study):** Scale $C_{\text{vuln\_func}}$ across all 40 repos with 1–4 hop depth & C/C++ flags *(Checkpoint 2)*
- [ ] **Step 8 (Week 9 — Extended Study):** Classify pruned alerts (dead vs. safe-API, broad vs. narrow, hop curve)
- [ ] **Step 9 (Week 10 — Extended Study):** Manually audit 50–100 alerts for precision/recall & failure-mode taxonomy *(Checkpoint 3)*
- [ ] **Step 10 (Weeks 11–13):** Draft paper, publish GitHub replication package, submit, and email professors *(Final Milestone)*
