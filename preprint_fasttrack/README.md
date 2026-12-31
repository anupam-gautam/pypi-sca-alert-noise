# Preprint Fast-Track Analysis (`preprint_fasttrack/`)

Dedicated workspace for the 4-page arXiv preprint / workshop paper fast-track sprint, kept cleanly separated from the full 13-week study artifacts in `data/`.

## Contents
- `fasttrack_results.md` — Paper-ready summary report with tables and metrics for RQ1, RQ2, and RQ3.
- `preprint_vs_full_study.md` — Side-by-side comparison of what this fast-track preprint covers vs. the full 13-week study (`phases.md` Steps 5–10).
- `task1_advisory_metadata.py` + `task1_advisory_metadata.{json,csv}` + `task1_summary.json` — OSV advisory metadata completeness across all 336 unique canonical OSV IDs (RQ3).
- `clone_alerted_repos.py` + `clone_status.json` — Shallow-clones the 31 alerted repositories at their exact pinned `commit_sha` into git-ignored `repos/`.
- `task2_hop_depth.py` + `task2_hop_depth.{json,csv}` + `task2_summary.json` — Direct (1-hop) vs. transitive (2–4 hops) BFS classification for all 1,070 alerts (RQ2).
- `task3_ast_reachability.py` + `task3_cmod_reachability.{json,csv}` + `task3_summary.json` — Offline Docker-sandboxed Python AST module-import reachability ($C_{\text{mod}}$) scan across all 31 alerted repos / 4,078 `.py` files (RQ1 & RQ2).

## Reproduce All Results
```powershell
# 1. Advisory metadata completeness (offline, reads data/cache/osv_pypi_all.zip)
python .\preprint_fasttrack\task1_advisory_metadata.py

# 2. Shallow-clone 31 alerted repos at exact pinned commit_sha into repos/
python .\preprint_fasttrack\clone_alerted_repos.py

# 3. Direct vs. transitive hop-depth BFS (offline)
python .\preprint_fasttrack\task2_hop_depth.py

# 4. Module-import reachability (C_mod) inside offline Docker sandbox
.\docker\run_sandbox.ps1 -Offline -Command "python3 /workspace/preprint_fasttrack/task3_ast_reachability.py"
```
