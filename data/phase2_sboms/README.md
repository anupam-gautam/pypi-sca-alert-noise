# Phase 2 (Stage 1): Deterministic Lock-File SBOM Generation

`generate_sboms.py` automates **Stage 1 of Phase 2**. For each repo in `data/phase1_curated/repos_manifest.json`, it:

1. Downloads **only** the exact pinned lock file (`poetry.lock`, `uv.lock`, or `pdm.lock`) at the repo's recorded `commit_sha` into `data/phase2_sboms/lockfiles/` (cached locally).
2. Runs inside your offline Docker sandbox (`2` CPUs, `4 GB` RAM, `120s` timeout, `--network=none`):
   - `trivy fs --format cyclonedx` for `poetry.lock` and `uv.lock` repos (28 repos).
   - `pdm_to_cyclonedx.py` (Python 3.12 stdlib `tomllib`) for `pdm.lock` repos (12 repos), since Trivy v0.77.0 does not natively parse `pdm.lock`.
3. Saves one deterministic CycloneDX SBOM per repo and writes a summary report.

## How to Execute

Once **Docker Desktop** is running, execute these three steps in order from the repository root:

```powershell
# 1. Build the Docker sandbox image (one-time)
.\docker\run_sandbox.ps1 -Build

# 2. Quick win: test on the first 5 repos
python data/phase2_sboms/generate_sboms.py --limit 5

# 3. Full run: generate deterministic CycloneDX SBOMs for all 40 repos
python data/phase2_sboms/generate_sboms.py
```

## Outputs

- **SBOMs:** `data/phase2_sboms/sboms/<owner>__<repo>.cdx.json`
- **Summary:** `data/phase2_sboms/sbom_generation_summary.json`
