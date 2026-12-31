# Research Pipeline & Call Flow Diagram (Phases 1–2 Completed)

This diagram visualizes everything built and executed so far across **Phase 1** and **Phase 2**, showing how external data sources, Python scripts, the Docker sandbox, and output files connect together.

---

## 1. End-to-End Pipeline Overview

```mermaid
flowchart TD
    subgraph P1A["Phase 1A: Repository Curation (Done)"]
        GH["GitHub REST API"] -->|"curate_repos.py (854 scanned)"| RF["Filter: Python, >=100 stars, SPDX, >=15 pkgs, lockfile"]
        RF --> RM["repos_manifest.json / .csv (40 pinned repos)"]
        RF --> RP["data/cache/repo_packages.json"]
    end

    subgraph P1B["Phase 1B: Advisory Curation (Done)"]
        OSV["OSV PyPI Bulk Dump (all.zip)"] -->|"27,437 JSON files"| CACHE["data/cache/osv_pypi_all.zip"]
        CACHE -->|"curate_cves.py (exclude MAL-*, withdrawn, <High)"| CF["3,175 eligible High/Critical CVEs (2022-2026)"]
        CF --> CM["cves_manifest.json / .csv (25 CVEs, 25/25 CWE Top 25)"]
    end

    RM --> VAL["validate_datasets.py (ALL CHECKS PASSED)"]
    CM --> VAL
    RP --> VAL

    subgraph P2A["Phase 2 — Step 3: Deterministic SBOMs (Done)"]
        RM -->|"generate_sboms.py"| DL["Download only pinned lockfiles at commit_sha"]
        DL -->|"28 poetry.lock / uv.lock"| TRIVY_SBOM["Docker Sandbox: trivy fs --format cyclonedx"]
        DL -->|"12 pdm.lock (Trivy blind spot)"| PDM_SBOM["Docker Sandbox: pdm_to_cyclonedx.py"]
        TRIVY_SBOM --> SBOMS["data/phase2_sboms/sboms/*.cdx.json (40/40 populated)"]
        PDM_SBOM --> SBOMS
    end

    subgraph P2B["Phase 2 — Step 4: Baseline Scans & Checkpoint 1 (Done)"]
        SBOMS -->|"run_baseline_scans.py"| SCAN_OSV["Docker Sandbox: osv-scanner v2.8.1"]
        SBOMS -->|"run_baseline_scans.py"| SCAN_TRIVY["Docker Sandbox: trivy sbom v0.77.0 (offline DB)"]
        SCAN_OSV --> RAW_O["raw_osv/*.json"]
        SCAN_TRIVY --> RAW_T["raw_trivy/*.json"]
        RAW_O --> NORM["Normalize to canonical OSV ID + Critical/High filter"]
        RAW_T --> NORM
        CACHE -->|"Alias map (CVE/GHSA/PYSEC)"| NORM
        NORM --> BASE["baseline_alerts.json / .csv (1,070 alerts across 31/40 repos)"]
        NORM --> COMP["scanner_comparison_report.md (10.7% disagreement)"]
    end

    subgraph P3["Phase 3: Reachability & Metadata Analysis (Next)"]
        BASE --> NEXT["Direct vs. Transitive Hops + AST Import Scan (C_mod) + Missing Metadata"]
    end
```

---

## 2. How Your Windows Scripts Call the Docker Sandbox

Every scan in Phase 2 follows this exact call flow so untrusted inputs stay isolated inside Linux with strict limits (**2 CPUs**, **4 GB RAM**, **120s timeout**):

```mermaid
sequenceDiagram
    actor User as You (PowerShell)
    participant Py as Python Orchestrator<br/>(generate_sboms.py / run_baseline_scans.py)
    participant PS as docker/run_sandbox.ps1
    participant DK as Docker Container<br/>(sca-phase2-sandbox:latest)
    participant Disk as Windows Folder<br/>(d:\Research Paper <-> /workspace)

    User->>Py: python data/phase2_scans/run_baseline_scans.py
    Py->>Disk: Read repos_manifest.json & osv_pypi_all.zip
    loop For each of 40 repos
        Py->>PS: Invoke run_sandbox.ps1 (2 CPUs, 4GB RAM, 120s)
        PS->>DK: docker run --rm ... sca-phase2-sandbox:latest
        DK->>Disk: Read /workspace/data/phase2_sboms/sboms/<repo>.cdx.json
        DK->>DK: Run osv-scanner / trivy sbom (inside timeout 120s)
        DK->>Disk: Write raw JSON to /workspace/data/phase2_scans/
        DK-->>PS: Exit & auto-delete container (--rm)
        PS-->>Py: Return exit code
    end
    Py->>Disk: Normalize IDs & write baseline_alerts.csv + scanner_comparison_report.md
    Py-->>User: Print final summary (1,070 alerts, 10.7% disagreement)
```

---

## 3. Quick Numbers Summary (Where You Are Now)

| Stage | Status | Key Output | Headline Numbers |
| :--- | :--- | :--- | :--- |
| **Phase 1 — Repos** | Done | `data/phase1_curated/repos_manifest.csv` | `40` repos (`14` poetry, `14` uv, `12` pdm) |
| **Phase 1 — CVEs** | Done | `data/phase1_curated/cves_manifest.csv` | `25` CVEs covering `25 / 25` of 2024 CWE Top 25 |
| **Phase 2 — SBOMs** | Done | `data/phase2_sboms/sboms/*.cdx.json` | `40 / 40` populated CycloneDX SBOMs |
| **Phase 2 — Baseline Scans** | Done | `data/phase2_scans/baseline_alerts.csv` | `1,070` Critical/High alerts (`336` unique OSV IDs, `55` pkgs, `10.7%` disagreement) |
| **Phase 3 — Reachability** | Next | `data/phase3_fasttrack/` | Metadata gaps + 1-hop vs. transitive + AST import reachability ($C_{\text{mod}}$) |
