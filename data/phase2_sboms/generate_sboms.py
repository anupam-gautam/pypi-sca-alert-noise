#!/usr/bin/env python3
"""Stage 1 of Phase 2: Generate deterministic CycloneDX SBOMs strictly from pinned lock files.

Reads data/phase1_curated/repos_manifest.json, downloads each repo's exact pinned
lock file at its recorded commit_sha into data/phase2_sboms/lockfiles/, and
invokes Trivy inside the sandboxed Docker container (or locally if already inside
the container) to generate a CycloneDX SBOM per repository.

Usage:
  # Quick win on first 5 repos:
  python data/phase2_sboms/generate_sboms.py --limit 5

  # Full run across all 40 repos:
  python data/phase2_sboms/generate_sboms.py
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_JSON = REPO_ROOT / "data" / "phase1_curated" / "repos_manifest.json"
OUT_DIR = Path(__file__).resolve().parent
LOCKFILES_DIR = OUT_DIR / "lockfiles"
SBOMS_DIR = OUT_DIR / "sboms"
SUMMARY_JSON = OUT_DIR / "sbom_generation_summary.json"
SANDBOX_SCRIPT = REPO_ROOT / "docker" / "run_sandbox.ps1"


def download_pinned_lockfile(repo: dict) -> Path:
    slug = repo["repo_full_name"].replace("/", "__")
    dest_dir = LOCKFILES_DIR / slug
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_file = dest_dir / repo["lockfile_type"]

    if dest_file.exists() and dest_file.stat().st_size > 0:
        return dest_file

    url = (
        f"https://raw.githubusercontent.com/{repo['repo_full_name']}/"
        f"{repo['commit_sha']}/{repo['lockfile_path']}"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "sca-phase2-sbom/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        dest_file.write_bytes(resp.read())
    return dest_file


def generate_sbom_in_docker(slug: str, full_name: str, lockfile_type: str, timeout_s: int) -> tuple[bool, str, str]:
    container_lock_dir = f"/workspace/data/phase2_sboms/lockfiles/{slug}"
    container_sbom_out = f"/workspace/data/phase2_sboms/sboms/{slug}.cdx.json"

    if lockfile_type == "pdm.lock":
        generator = "pdm_to_cyclonedx"
        cmd = (
            f"python /workspace/data/phase2_sboms/pdm_to_cyclonedx.py "
            f"{container_lock_dir}/pdm.lock {container_sbom_out} {full_name}"
        )
    else:
        generator = "trivy"
        cmd = f"trivy fs --quiet --format cyclonedx --output {container_sbom_out} {container_lock_dir}"

    proc = subprocess.run(
        [
            "powershell",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(SANDBOX_SCRIPT),
            "-Offline",
            "-TimeoutSeconds",
            str(timeout_s),
            "-Command",
            cmd,
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return False, generator, err[:300]
    return True, generator, "ok"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic lock-file SBOMs via Docker.")
    parser.add_argument("--limit", type=int, default=0, help="Only process first N repos (e.g. 5 for quick test)")
    parser.add_argument("--timeout", type=int, default=120, help="Per-repo timeout in seconds (default: 120)")
    args = parser.parse_args()

    repos = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    if args.limit > 0:
        repos = repos[: args.limit]

    LOCKFILES_DIR.mkdir(parents=True, exist_ok=True)
    SBOMS_DIR.mkdir(parents=True, exist_ok=True)

    results = []
    ok_count = 0

    for idx, repo in enumerate(repos, start=1):
        full_name = repo["repo_full_name"]
        slug = full_name.replace("/", "__")
        sbom_path = SBOMS_DIR / f"{slug}.cdx.json"

        print(f"[{idx:02d}/{len(repos):02d}] {full_name} ({repo['lockfile_type']}) ...", end=" ", flush=True)
        try:
            download_pinned_lockfile(repo)
        except Exception as exc:
            print(f"DOWNLOAD FAILED: {exc}")
            results.append({"repo": full_name, "status": "download_failed", "error": str(exc)})
            continue

        ok, generator, msg = generate_sbom_in_docker(slug, full_name, repo["lockfile_type"], args.timeout)
        if not ok or not sbom_path.exists():
            print(f"FAILED: {msg}")
            results.append({"repo": full_name, "status": "sbom_failed", "sbom_generator": generator, "error": msg})
            continue

        sbom_data = json.loads(sbom_path.read_text(encoding="utf-8"))
        comp_count = len(sbom_data.get("components") or [])
        ok_count += 1
        print(f"OK ({comp_count} components via {generator})")
        results.append(
            {
                "repo": full_name,
                "lockfile_type": repo["lockfile_type"],
                "commit_sha": repo["commit_sha"],
                "sbom_generator": generator,
                "sbom_path": str(sbom_path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "component_count": comp_count,
                "status": "ok",
            }
        )

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_attempted": len(repos),
        "succeeded": ok_count,
        "failed": len(repos) - ok_count,
        "results": results,
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\nDone: {ok_count}/{len(repos)} SBOMs generated -> {SUMMARY_JSON}")
    return 0 if ok_count == len(repos) else 1


if __name__ == "__main__":
    raise SystemExit(main())
