#!/usr/bin/env python3
"""Phase 3 Fast-Track Task 1: OSV Advisory Metadata Completeness (RQ3).

Inspects all unique canonical OSV IDs in data/phase2_scans/baseline_alerts.json
against data/cache/osv_pypi_all.zip (and falls back to alias/raw ID lookup if needed)
to quantify missing:
  - patch commit URLs (GitHub/GitLab/Bitbucket/git commit or PR/fix references)
  - CWE IDs (database_specific.cwe_ids)
  - CVSS v3 vectors (severity[].type == 'CVSS_V3')
  - fixed versions (affected[].ranges[].events[].fixed)

Outputs:
  - data/phase3_fasttrack/task1_advisory_metadata.json
  - data/phase3_fasttrack/task1_advisory_metadata.csv
  - data/phase3_fasttrack/task1_summary.json
"""

from __future__ import annotations

import csv
import json
import re
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALERTS_PATH = ROOT / "data" / "phase2_scans" / "baseline_alerts.json"
OSV_ZIP_PATH = ROOT / "data" / "cache" / "osv_pypi_all.zip"
OUT_DIR = ROOT / "preprint_fasttrack"

COMMIT_URL_RE = re.compile(
    r"(?:"
    r"github\.com/[^/]+/[^/]+/commit/[0-9a-fA-F]{7,40}"
    r"|gitlab\.[^/]+/.+/-/commit/[0-9a-fA-F]{7,40}"
    r"|bitbucket\.org/[^/]+/[^/]+/commits/[0-9a-fA-F]{7,40}"
    r"|git\.[^/]+/.+commit[=/][0-9a-fA-F]{7,40}"
    r"|/commit/[0-9a-fA-F]{7,40}"
    r")",
    re.IGNORECASE,
)

PR_URL_RE = re.compile(
    r"(?:github\.com/[^/]+/[^/]+/pull/\d+|gitlab\.[^/]+/.+/-/merge_requests/\d+)",
    re.IGNORECASE,
)


def extract_metadata(osv_rec: dict) -> dict:
    refs = osv_rec.get("references") or []
    commit_urls: list[str] = []
    fix_ref_urls: list[str] = []
    pr_urls: list[str] = []

    for ref in refs:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "").strip()
        rtype = str(ref.get("type") or "").upper()
        if not url:
            continue
        if rtype == "FIX":
            fix_ref_urls.append(url)
        if COMMIT_URL_RE.search(url):
            commit_urls.append(url)
        if PR_URL_RE.search(url):
            pr_urls.append(url)

    # CWE IDs
    db_spec = osv_rec.get("database_specific") or {}
    cwe_ids = sorted({str(c).strip() for c in (db_spec.get("cwe_ids") or []) if str(c).strip()})

    # CVSS vectors
    severities = osv_rec.get("severity") or []
    cvss_v3_vectors: list[str] = []
    cvss_v4_vectors: list[str] = []
    for s in severities:
        if not isinstance(s, dict):
            continue
        stype = str(s.get("type") or "").upper()
        score = str(s.get("score") or "").strip()
        if not score:
            continue
        if stype == "CVSS_V3":
            cvss_v3_vectors.append(score)
        elif stype == "CVSS_V4":
            cvss_v4_vectors.append(score)

    # Fixed versions (PyPI affected ranges)
    fixed_versions: list[str] = []
    has_pypi_affected = False
    for aff in osv_rec.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem") or "").lower()
        if eco == "pypi":
            has_pypi_affected = True
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed_versions.append(str(ev["fixed"]).strip())

    # Check if OSV record explicitly lists any vulnerable function / import symbol
    # (e.g., ecosystem_specific.imports or affected[].ecosystem_specific)
    has_vuln_func_field = False
    for aff in osv_rec.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        eco_spec = aff.get("ecosystem_specific") or {}
        if isinstance(eco_spec, dict) and any(
            k in eco_spec for k in ("imports", "functions", "symbols", "vulnerable_functions")
        ):
            has_vuln_func_field = True

    return {
        "osv_id": osv_rec.get("id"),
        "aliases": osv_rec.get("aliases") or [],
        "published": osv_rec.get("published"),
        "modified": osv_rec.get("modified"),
        "has_patch_commit_url": len(commit_urls) > 0,
        "has_fix_reference": len(fix_ref_urls) > 0,
        "has_pr_url": len(pr_urls) > 0,
        "patch_commit_urls": sorted(set(commit_urls)),
        "fix_ref_urls": sorted(set(fix_ref_urls)),
        "has_cwe_id": len(cwe_ids) > 0,
        "cwe_ids": cwe_ids,
        "has_cvss_v3": len(cvss_v3_vectors) > 0,
        "has_cvss_v4": len(cvss_v4_vectors) > 0,
        "cvss_v3_vectors": sorted(set(cvss_v3_vectors)),
        "has_fixed_version": len(fixed_versions) > 0,
        "fixed_versions": sorted(set(fixed_versions)),
        "has_explicit_vuln_function": has_vuln_func_field,
        "has_pypi_affected": has_pypi_affected,
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    alerts = json.loads(ALERTS_PATH.read_text(encoding="utf-8"))

    # Group alerts by canonical_osv_id
    alerts_by_osv: dict[str, list[dict]] = {}
    for a in alerts:
        alerts_by_osv.setdefault(a["canonical_osv_id"], []).append(a)

    unique_ids = sorted(alerts_by_osv.keys())
    print(f"Loaded {len(alerts)} alerts across {len(unique_ids)} unique canonical OSV IDs.")

    # Load matching records from osv_pypi_all.zip (also index by aliases for any fallback)
    needed_ids = set(unique_ids)
    # Also collect raw osv_scanner_raw_ids and cve_ids for fallback matching
    fallback_to_canonical: dict[str, str] = {}
    for cid, grp in alerts_by_osv.items():
        for a in grp:
            for rid in a.get("osv_scanner_raw_ids") or []:
                fallback_to_canonical.setdefault(rid, cid)
            if a.get("cve_id"):
                fallback_to_canonical.setdefault(a["cve_id"], cid)

    direct_records: dict[str, dict] = {}
    alias_records: dict[str, list[dict]] = {}

    with zipfile.ZipFile(OSV_ZIP_PATH, "r") as zf:
        names = zf.namelist()
        print(f"Scanning {len(names)} records in {OSV_ZIP_PATH.name}...")
        name_set = set(names)

        # Fast path: direct filename lookup
        for cid in unique_ids:
            fname = f"{cid}.json"
            if fname in name_set:
                direct_records[cid] = json.loads(zf.read(fname).decode("utf-8"))

        # Check if any canonical IDs were missing from direct lookup, and also gather PYSEC/alias companions
        missing_direct = [cid for cid in unique_ids if cid not in direct_records]
        # Also check raw IDs (e.g., PYSEC-*) directly so we can report both canonical-only and alias-merged completeness
        for rid, cid in fallback_to_canonical.items():
            fname = f"{rid}.json"
            if fname in name_set and rid != cid:
                rec = json.loads(zf.read(fname).decode("utf-8"))
                alias_records.setdefault(cid, []).append(rec)

        if missing_direct:
            print(f"Direct lookup missed {len(missing_direct)} IDs; scanning zip for alias matches...")
            missing_set = set(missing_direct)
            for fname in names:
                if not fname.endswith(".json"):
                    continue
                rec = json.loads(zf.read(fname).decode("utf-8"))
                rec_id = rec.get("id")
                aliases = set(rec.get("aliases") or [])
                hits = (aliases | {rec_id}) & missing_set
                for h in hits:
                    alias_records.setdefault(h, []).append(rec)

    rows: list[dict] = []
    for cid in unique_ids:
        grp = alerts_by_osv[cid]
        pkgs = sorted({a["package_name"] for a in grp})
        sevs = sorted({a["severity"] for a in grp})
        cve_ids = sorted({a["cve_id"] for a in grp if a.get("cve_id")})

        rec = direct_records.get(cid)
        found_in_zip = rec is not None
        source = "direct_canonical"
        if rec is None and cid in alias_records:
            rec = alias_records[cid][0]
            found_in_zip = True
            source = f"alias_fallback:{rec.get('id')}"

        if rec is not None:
            meta = extract_metadata(rec)
        else:
            meta = {
                "osv_id": cid,
                "aliases": [],
                "published": None,
                "modified": None,
                "has_patch_commit_url": False,
                "has_fix_reference": False,
                "has_pr_url": False,
                "patch_commit_urls": [],
                "fix_ref_urls": [],
                "has_cwe_id": False,
                "cwe_ids": [],
                "has_cvss_v3": False,
                "has_cvss_v4": False,
                "cvss_v3_vectors": [],
                "has_fixed_version": False,
                "fixed_versions": [],
                "has_explicit_vuln_function": False,
                "has_pypi_affected": False,
            }
            source = "not_in_zip"

        # Also check if merging companion PYSEC/GHSA alias records in the zip fills any gap
        merged_commit = meta["has_patch_commit_url"]
        merged_cwe = meta["has_cwe_id"]
        merged_cvss3 = meta["has_cvss_v3"]
        merged_fixed = meta["has_fixed_version"]
        for arec in alias_records.get(cid, []):
            am = extract_metadata(arec)
            merged_commit = merged_commit or am["has_patch_commit_url"]
            merged_cwe = merged_cwe or am["has_cwe_id"]
            merged_cvss3 = merged_cvss3 or am["has_cvss_v3"]
            merged_fixed = merged_fixed or am["has_fixed_version"]

        # Alert-weighted counts
        alert_count = len(grp)
        repo_count = len({a["repo_full_name"] for a in grp})

        row = {
            "canonical_osv_id": cid,
            "cve_ids": cve_ids,
            "packages": pkgs,
            "severities": sevs,
            "alert_count": alert_count,
            "repo_count": repo_count,
            "found_in_osv_zip": found_in_zip,
            "lookup_source": source,
            **meta,
            "merged_has_patch_commit_url": merged_commit,
            "merged_has_cwe_id": merged_cwe,
            "merged_has_cvss_v3": merged_cvss3,
            "merged_has_fixed_version": merged_fixed,
        }
        rows.append(row)

    # Aggregate statistics (unique OSV IDs and alert-weighted)
    n_osv = len(rows)
    n_alerts = sum(r["alert_count"] for r in rows)

    def stat(flag_key: str) -> dict:
        present_osv = sum(1 for r in rows if r[flag_key])
        missing_osv = n_osv - present_osv
        present_alerts = sum(r["alert_count"] for r in rows if r[flag_key])
        missing_alerts = n_alerts - present_alerts
        return {
            "present_osv_ids": present_osv,
            "missing_osv_ids": missing_osv,
            "missing_osv_pct": round(100.0 * missing_osv / n_osv, 2),
            "present_alerts": present_alerts,
            "missing_alerts": missing_alerts,
            "missing_alerts_pct": round(100.0 * missing_alerts / n_alerts, 2),
        }

    # Complete across all 4 core fields
    complete_all4_osv = sum(
        1
        for r in rows
        if r["has_patch_commit_url"] and r["has_cwe_id"] and r["has_cvss_v3"] and r["has_fixed_version"]
    )
    complete_all4_alerts = sum(
        r["alert_count"]
        for r in rows
        if r["has_patch_commit_url"] and r["has_cwe_id"] and r["has_cvss_v3"] and r["has_fixed_version"]
    )

    # Top CWEs
    cwe_counter: Counter[str] = Counter()
    for r in rows:
        for c in r["cwe_ids"]:
            cwe_counter[c] += 1

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_unique_osv_ids": n_osv,
        "total_alerts": n_alerts,
        "found_in_osv_zip": sum(1 for r in rows if r["found_in_osv_zip"]),
        "not_in_osv_zip": sum(1 for r in rows if not r["found_in_osv_zip"]),
        "canonical_record_completeness": {
            "patch_commit_url": stat("has_patch_commit_url"),
            "fix_reference_any": stat("has_fix_reference"),
            "pr_url": stat("has_pr_url"),
            "cwe_id": stat("has_cwe_id"),
            "cvss_v3_vector": stat("has_cvss_v3"),
            "cvss_v4_vector": stat("has_cvss_v4"),
            "fixed_version": stat("has_fixed_version"),
            "explicit_vuln_function": stat("has_explicit_vuln_function"),
            "all_four_core_fields_present": {
                "osv_ids": complete_all4_osv,
                "osv_pct": round(100.0 * complete_all4_osv / n_osv, 2),
                "missing_at_least_one_osv_ids": n_osv - complete_all4_osv,
                "missing_at_least_one_osv_pct": round(100.0 * (n_osv - complete_all4_osv) / n_osv, 2),
                "alerts": complete_all4_alerts,
                "alerts_pct": round(100.0 * complete_all4_alerts / n_alerts, 2),
            },
        },
        "alias_merged_completeness": {
            "patch_commit_url": stat("merged_has_patch_commit_url"),
            "cwe_id": stat("merged_has_cwe_id"),
            "cvss_v3_vector": stat("merged_has_cvss_v3"),
            "fixed_version": stat("merged_has_fixed_version"),
        },
        "top_10_cwes": cwe_counter.most_common(10),
    }

    (OUT_DIR / "task1_advisory_metadata.json").write_text(
        json.dumps(rows, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "task1_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    csv_fields = [
        "canonical_osv_id",
        "cve_ids",
        "packages",
        "severities",
        "alert_count",
        "repo_count",
        "found_in_osv_zip",
        "has_patch_commit_url",
        "has_fix_reference",
        "has_pr_url",
        "has_cwe_id",
        "cwe_ids",
        "has_cvss_v3",
        "has_cvss_v4",
        "has_fixed_version",
        "has_explicit_vuln_function",
    ]
    with (OUT_DIR / "task1_advisory_metadata.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=csv_fields)
        w.writeheader()
        for r in rows:
            out_r = {k: r[k] for k in csv_fields}
            for list_k in ("cve_ids", "packages", "severities", "cwe_ids"):
                out_r[list_k] = ";".join(out_r[list_k])
            w.writerow(out_r)

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
