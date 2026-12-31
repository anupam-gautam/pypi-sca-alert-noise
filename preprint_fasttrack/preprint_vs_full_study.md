# Preprint Fast-Track vs. Full 13-Week Research Study

This document tracks the exact scope boundary between the **4-page arXiv preprint / workshop paper** (`preprint_fasttrack/`) and the **full extended research study** (`phases.md` Steps 5–10).

---

## Side-by-Side Comparison

| Dimension | Fast-Track Preprint (`preprint_fasttrack/`) — **Completed** | Full Research Study (`phases.md` Steps 5–10) — **Extended Paper** |
| :--- | :--- | :--- |
| **Target Format** | 4-page arXiv preprint / workshop paper (for upcoming PhD applications) | 8–12 page full conference/journal paper (e.g., MSR, SCORED / ACM CCS, ICSE, FSE) |
| **Reachability Granularity (RQ1)** | **Module-import level ($C_{\text{mod}}$):** Static AST scan verifying whether the repository's `.py` code directly imports the alerted package (`import`, `from ... import`, string-literal `importlib.import_module` / `__import__`), split into production vs. test-only imports. | **+ Vulnerable-function level ($C_{\text{vuln\_func}}$):** Inter-procedural static call graphs (CodeQL / Semgrep / PyCG) tracing from application entry points to the specific vulnerable function inside the dependency. |
| **Transitive Indirect Calls (RQ2)** | Separates **direct (1-hop)** vs. **transitive (2–4 hops)** via exact `pyproject.toml` + lock-file BFS, measuring direct-import attenuation (`69.0%` → `12.4%` → `1.6%` → `0.0%`), **dead direct dependencies** (`11.0%`), **transitive-only non-imported alerts** (`58.1%`), and **phantom transitive imports** (`6.3%`). | Traces **through** intermediate libraries (e.g., `app → requests → urllib3 → vulnerable_func()`) to distinguish truly unreachable transitive code from indirectly invoked vulnerable paths; splits pruned alerts into **dead dependencies vs. safe-API usage** and compares **broad-API vs. narrow-API** libraries. |
| **CVE-to-Function Mapping (RQ3)** | **Automated OSV metadata audit** across all 336 unique canonical OSV IDs (`100.0%` missing machine-readable vulnerable function fields, `20.5%` missing patch commit URLs, `37.8%` missing CVSS v3 vectors / `37.2%` CVSS v4-only) + quantitative share of **native C/C++/Rust-backed alerts** (`33.6%`). | **Manual CVE-to-function ground truth:** Inspecting GitHub patch commits to extract exact `Vul_func` identifiers for each CVE + a formal **Missing Metadata log** documenting cases where patch diffs still do not yield a clean Python function target. |
| **Accuracy Validation (RQ3)** | Deterministic Python 3.12 `ast.parse()` across 4,078 `.py` files with a manually verified 55-package PyPI-distribution-to-import-module mapping (exact for $C_{\text{mod}}$, without human ground-truth audit of inter-procedural call graphs). | **Manual audit of 50–100 stratified alerts** (covering reachable, unreachable, direct, and transitive cases) to compute verified **precision, recall, and false-positive reduction**, plus a categorized **Python failure-mode taxonomy** (dynamic dispatch `obj[var]()`, callbacks, reflection, vendored C/C++ boundaries). |
| **Dynamic / Test-Suite Check** | Static analysis only. | Optional unit-test execution (*FIKA*-style) inside the Docker sandbox on a subset of repos to measure whether test suites reach statically flagged call sites. |

---

## How to Frame This in the Preprint (PhD Application Strategy)

- **Strengths Already Locked In:** The preprint rests on a 100% reproducible, commit-pinned dataset (`40` repos, `1,070` Critical/High alerts, `336` canonical OSV IDs, `4,078` `.py` files) with concrete empirical findings across RQ1, RQ2, and RQ3:
  - **RQ1:** `10.7%` scanner disagreement between `OSV-Scanner` and `Trivy` + `Trivy v0.77.0` returning 0 components on `12/12` `pdm.lock` repos; `69.2%` of alerts are never directly imported (`75.2%` never directly imported in production code).
  - **RQ2:** `64.4%` of alerts are transitive (2–4 hops); direct-import reachability drops monotonically (`69.0%` → `12.4%` → `1.6%` → `0.0%`); `11.0%` are dead direct dependencies and `6.3%` are phantom transitive imports.
  - **RQ3:** `100.0%` of PyPI OSV advisories lack machine-readable vulnerable function metadata; `20.5%` lack patch commit URLs; `37.8%` lack CVSS v3 vectors (`125/127` migrated to CVSS v4 only, affecting `55.0%` of alert volume); `33.6%` of alerts cross into native C/C++/Rust extensions.
- **Framing the Extension:** Position the preprint's $C_{\text{mod}}$ analysis explicitly as **Stage 1 (import-level reachability and structural attenuation)** and state in *Threats to Validity / Future Work* that **Stage 2 ($C_{\text{vuln\_func}}$ inter-procedural call-graph reachability + 50–100 alert manual ground-truth audit)** is ongoing work for the full conference paper.
