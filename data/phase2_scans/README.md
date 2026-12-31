# Phase 2 (Step 4 — Checkpoint 1): Baseline Vulnerability Scans

`run_baseline_scans.py` runs both **`OSV-Scanner`** (`v2.8.1`) and **`Trivy`** (`v0.77.0`) inside your Docker sandbox across your 40 CycloneDX SBOMs, normalizes every **Critical** and **High** alert to its canonical OSV ID (using `data/cache/osv_pypi_all.zip`), and measures scanner agreement vs. disagreement for **RQ1**.

## How to Run

Make sure **Docker Desktop** is running, then run from the repository root:

```powershell
# 1. Quick test on the first 5 repos
python data/phase2_scans/run_baseline_scans.py --limit 5

# 2. Full Checkpoint 1 run across all 40 repos
python data/phase2_scans/run_baseline_scans.py
```

*(Note: On the first run, Trivy downloads its vulnerability DB once into `data/cache/trivy_cache/`—which is git-ignored—and reuses it offline for all 40 repos.)*

## Outputs

- `data/phase2_scans/baseline_alerts.csv` & `baseline_alerts.json` — normalized Critical/High alerts per repo
- `data/phase2_scans/scanner_comparison_report.md` & `scanner_comparison_summary.json` — agreement/disagreement metrics for **RQ1**
- `data/phase2_scans/raw_osv/` & `raw_trivy/` — raw JSON scanner outputs per repo
