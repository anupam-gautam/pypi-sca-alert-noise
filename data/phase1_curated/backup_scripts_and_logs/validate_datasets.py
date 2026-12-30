#!/usr/bin/env python3
"""Automated sanity-check validator for Phase 1 curated datasets.

Checks:
  - Exact count in range: 30-50 repos, 20-30 CVEs
  - Zero duplicate repos, zero duplicate owners, zero duplicate CVE IDs
  - Every repo has a valid 40-char hex commit_sha and valid lockfile_type/path
  - Every repo has >= 100 stars, >= 15 locked packages, and identifiable license
  - Every CVE maps to a real PyPI record in data/cache/osv_pypi_all.zip
  - Zero MAL-* entries and zero withdrawn entries in cves_manifest
  - Reports package overlap between repos and curated CVEs (visibility only)
"""

from __future__ import annotations

import json
import re
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
OUT_DIR = Path(__file__).resolve().parent.parent
CACHE_DIR = REPO_ROOT / "data" / "cache"

REPOS_JSON = OUT_DIR / "repos_manifest.json"
CVES_JSON = OUT_DIR / "cves_manifest.json"
OSV_ZIP = CACHE_DIR / "osv_pypi_all.zip"
REPO_PKGS_JSON = CACHE_DIR / "repo_packages.json"
VALIDATION_JSON = Path(__file__).resolve().parent / "validation_summary.json"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_LOCKFILES = {"poetry.lock", "uv.lock", "pdm.lock"}
BAD_LICENSES = {"", "NONE", "NOASSERTION", "OTHER"}


def normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def validate_cves(errors: list[str]) -> tuple[list[dict], set[str]]:
    if not CVES_JSON.exists():
        errors.append(f"Missing {CVES_JSON}")
        return [], set()

    cves = json.loads(CVES_JSON.read_text(encoding="utf-8"))
    if not (20 <= len(cves) <= 30):
        errors.append(f"CVE count {len(cves)} outside target range [20, 30]")

    seen_cves: set[str] = set()
    seen_osv: set[str] = set()
    cve_pkgs: set[str] = set()

    for item in cves:
        osv_id = str(item.get("osv_id", ""))
        cve_id = str(item.get("cve_id", ""))
        if osv_id.startswith("MAL-"):
            errors.append(f"MAL-* entry found: {osv_id}")
        if not cve_id.startswith("CVE-"):
            errors.append(f"Invalid CVE ID: {cve_id} (osv_id={osv_id})")
        if cve_id in seen_cves:
            errors.append(f"Duplicate CVE ID: {cve_id}")
        if osv_id in seen_osv:
            errors.append(f"Duplicate OSV ID: {osv_id}")
        seen_cves.add(cve_id)
        seen_osv.add(osv_id)
        cve_pkgs.add(normalize_pkg_name(str(item.get("package_name", ""))))

    # Cross-verify every osv_id against the local OSV bulk zip
    if OSV_ZIP.exists():
        wanted = set(seen_osv)
        found: dict[str, dict] = {}
        with zipfile.ZipFile(OSV_ZIP, "r") as zf:
            for info in zf.infolist():
                if info.is_dir() or not info.filename.endswith(".json"):
                    continue
                stem = Path(info.filename).stem
                if stem in wanted:
                    with zf.open(info, "r") as fp:
                        found[stem] = json.load(fp)
        missing = wanted - set(found)
        if missing:
            errors.append(f"OSV IDs not found in bulk zip: {sorted(missing)}")
        for osv_id, rec in found.items():
            if rec.get("withdrawn"):
                errors.append(f"Withdrawn advisory included: {osv_id}")
            ecosystems = {
                str((a.get("package") or {}).get("ecosystem", ""))
                for a in (rec.get("affected") or [])
            }
            if "PyPI" not in ecosystems:
                errors.append(f"Advisory {osv_id} has no PyPI affected entry")
    else:
        errors.append(f"Missing OSV cache zip: {OSV_ZIP}")

    return cves, cve_pkgs


def validate_repos(errors: list[str]) -> list[dict]:
    if not REPOS_JSON.exists():
        errors.append(f"Missing {REPOS_JSON}")
        return []

    repos = json.loads(REPOS_JSON.read_text(encoding="utf-8"))
    if not (30 <= len(repos) <= 50):
        errors.append(f"Repo count {len(repos)} outside target range [30, 50]")

    seen_repos: set[str] = set()
    seen_owners: set[str] = set()

    for item in repos:
        full_name = str(item.get("repo_full_name", ""))
        key = full_name.lower()
        if key in seen_repos:
            errors.append(f"Duplicate repo: {full_name}")
        seen_repos.add(key)

        owner = key.split("/", 1)[0] if "/" in key else ""
        if not owner or owner in seen_owners:
            errors.append(f"Duplicate/invalid owner for repo: {full_name}")
        seen_owners.add(owner)

        sha = str(item.get("commit_sha", ""))
        if not SHA_RE.match(sha):
            errors.append(f"Invalid 40-char commit_sha for {full_name}: {sha}")

        lf_type = str(item.get("lockfile_type", ""))
        lf_path = str(item.get("lockfile_path", ""))
        if lf_type not in ALLOWED_LOCKFILES:
            errors.append(f"Invalid lockfile_type for {full_name}: {lf_type}")
        if not lf_path.endswith(lf_type):
            errors.append(f"Lockfile path mismatch for {full_name}: {lf_path} vs {lf_type}")

        if int(item.get("stars", 0)) < 100:
            errors.append(f"Repo below 100 stars: {full_name} ({item.get('stars')})")
        if int(item.get("locked_package_count", 0)) < 15:
            errors.append(f"Repo below 15 packages: {full_name} ({item.get('locked_package_count')})")

        lic = str(item.get("license", "")).upper().strip()
        if lic in BAD_LICENSES:
            errors.append(f"Repo missing identifiable license: {full_name} ({lic})")

    return repos


def compute_overlap(repos: list[dict], cve_pkgs: set[str]) -> dict:
    if not repos or not REPO_PKGS_JSON.exists():
        return {"computed": False, "repos_referencing_any_cve_pkg": 0, "details": {}}
    pkg_map = json.loads(REPO_PKGS_JSON.read_text(encoding="utf-8"))
    details = {}
    for repo in repos:
        fn = repo["repo_full_name"]
        pkgs = set(pkg_map.get(fn, []))
        matched = sorted(pkgs & cve_pkgs)
        if matched:
            details[fn] = matched
    return {
        "computed": True,
        "total_repos": len(repos),
        "repos_referencing_any_cve_pkg": len(details),
        "cve_packages_referenced_across_corpus": sorted(
            {p for plist in details.values() for p in plist}
        ),
        "per_repo_matches": details,
    }


def main() -> int:
    errors: list[str] = []
    cves, cve_pkgs = validate_cves(errors)
    repos = validate_repos(errors)
    overlap = compute_overlap(repos, cve_pkgs)

    summary = {
        "repos_count": len(repos),
        "cves_count": len(cves),
        "cve_packages_count": len(cve_pkgs),
        "overlap": overlap,
        "errors": errors,
        "passed": len(errors) == 0,
    }
    VALIDATION_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"Repos validated: {len(repos)}")
    print(f"CVEs validated:  {len(cves)} ({len(cve_pkgs)} unique packages)")
    if overlap["computed"]:
        print(
            f"Package overlap (visibility only): "
            f"{overlap['repos_referencing_any_cve_pkg']} / {overlap['total_repos']} repos "
            f"reference >= 1 package from cves_manifest.json"
        )
    if errors:
        print("VALIDATION ERRORS:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("ALL VALIDATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
