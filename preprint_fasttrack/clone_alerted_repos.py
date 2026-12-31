#!/usr/bin/env python3
"""Shallow-clone the 31 alerted repositories at their exact pinned commit_sha into repos/."""

from __future__ import annotations

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALERTS_PATH = ROOT / "data" / "phase2_scans" / "baseline_alerts.json"
MANIFEST_PATH = ROOT / "data" / "phase1_curated" / "repos_manifest.json"
REPOS_DIR = ROOT / "repos"
OUT_DIR = ROOT / "preprint_fasttrack"


def run_git(args: list[str], cwd: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def clone_one(repo_full_name: str, html_url: str, commit_sha: str) -> dict:
    slug = repo_full_name.replace("/", "__")
    dest = REPOS_DIR / slug
    dest.mkdir(parents=True, exist_ok=True)

    # Check if already checked out at exact commit_sha
    if (dest / ".git").exists():
        head = run_git(["rev-parse", "HEAD"], cwd=dest)
        if head.returncode == 0 and head.stdout.strip().lower() == commit_sha.lower():
            return {"repo": repo_full_name, "status": "already_present", "commit_sha": commit_sha}

    url = html_url.rstrip("/") + ".git"
    try:
        if not (dest / ".git").exists():
            r = run_git(["init", "-q"], cwd=dest)
            if r.returncode != 0:
                return {"repo": repo_full_name, "status": "error", "error": r.stderr.strip()}
            run_git(["remote", "add", "origin", url], cwd=dest)
        else:
            run_git(["remote", "set-url", "origin", url], cwd=dest)

        # Fetch exact commit shallowly
        r = run_git(["fetch", "--depth", "1", "origin", commit_sha], cwd=dest, timeout=180)
        if r.returncode != 0:
            return {"repo": repo_full_name, "status": "fetch_failed", "error": r.stderr.strip()}

        r = run_git(["checkout", "--quiet", "--force", "FETCH_HEAD"], cwd=dest, timeout=60)
        if r.returncode != 0:
            return {"repo": repo_full_name, "status": "checkout_failed", "error": r.stderr.strip()}

        head = run_git(["rev-parse", "HEAD"], cwd=dest)
        actual_sha = head.stdout.strip()
        if actual_sha.lower() != commit_sha.lower():
            return {
                "repo": repo_full_name,
                "status": "sha_mismatch",
                "expected": commit_sha,
                "actual": actual_sha,
            }
        return {"repo": repo_full_name, "status": "cloned", "commit_sha": actual_sha}
    except Exception as exc:
        return {"repo": repo_full_name, "status": "exception", "error": str(exc)}


def main() -> int:
    REPOS_DIR.mkdir(parents=True, exist_ok=True)
    alerts = json.loads(ALERTS_PATH.read_text(encoding="utf-8"))
    manifest = {r["repo_full_name"]: r for r in json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))}

    alerted_repos = sorted({a["repo_full_name"] for a in alerts})
    print(f"Preparing to shallow-clone {len(alerted_repos)} alerted repositories into {REPOS_DIR}...")

    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {}
        for rname in alerted_repos:
            info = manifest[rname]
            fut = ex.submit(clone_one, rname, info["html_url"], info["commit_sha"])
            futs[fut] = rname
        for fut in as_completed(futs):
            res = fut.result()
            results.append(res)
            print(f"  [{res['status']}] {res['repo']}")

    results.sort(key=lambda x: x["repo"])
    out_path = OUT_DIR / "clone_status.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    ok = sum(1 for r in results if r["status"] in ("cloned", "already_present"))
    print(f"Done: {ok}/{len(results)} repositories ready at exact commit_sha.")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
