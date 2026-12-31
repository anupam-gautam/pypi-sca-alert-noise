# Phase 2 (Step 4 — Checkpoint 1): Baseline Scanner Comparison Report

- **Scanned at (UTC):** `2026-12-30T16:42:25Z`
- **Repositories scanned:** `40` (using deterministic CycloneDX SBOMs)
- **Repositories with ≥ 1 Critical/High alert:** `31 / 40`
- **Total normalized Critical/High alerts:** `1070` (`336` unique OSV IDs across `55` unique PyPI packages)
- **Scanner errors/timeouts:** `0`

## Scanner Agreement & Disagreement (RQ1)

| Detection Category | Alert Count | Share |
| :--- | ---: | ---: |
| Both `OSV-Scanner` and `Trivy` | 956 | 89.3% |
| `OSV-Scanner` only | 32 | 3.0% |
| `Trivy` only | 82 | 7.7% |
| **Total disagreement (`osv_only + trivy_only`)** | **114** | **10.7%** |

## Severity Distribution

| Severity | Count |
| :--- | ---: |
| `CRITICAL` | 104 |
| `HIGH` | 966 |
