#!/usr/bin/env python3
"""Phase 2 (Step 4 — Checkpoint 1): Run baseline OSV-Scanner and Trivy scans
across all 40 deterministic CycloneDX SBOMs, normalize every Critical/High
finding to its canonical OSV ID, and quantify scanner agreement/disagreement.

Usage:
  # Quick test on first 5 repos:
  python data/phase2_scans/run_baseline_scans.py --limit 5

  # Full Checkpoint 1 run across all 40 repos:
  python data/phase2_scans/run_baseline_scans.py
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import subprocess
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_JSON = REPO_ROOT / "data" / "phase1_curated" / "repos_manifest.json"
OSV_ZIP = REPO_ROOT / "data" / "cache" / "osv_pypi_all.zip"
SBOMS_DIR = REPO_ROOT / "data" / "phase2_sboms" / "sboms"
SANDBOX_SCRIPT = REPO_ROOT / "docker" / "run_sandbox.ps1"

OUT_DIR = Path(__file__).resolve().parent
RAW_OSV_DIR = OUT_DIR / "raw_osv"
RAW_TRIVY_DIR = OUT_DIR / "raw_trivy"
ALERTS_JSON = OUT_DIR / "baseline_alerts.json"
ALERTS_CSV = OUT_DIR / "baseline_alerts.csv"
SUMMARY_JSON = OUT_DIR / "scanner_comparison_summary.json"
REPORT_MD = OUT_DIR / "scanner_comparison_report.md"

TRIVY_CACHE_HOST = REPO_ROOT / "data" / "cache" / "trivy_cache"
TRIVY_CACHE_CONTAINER = "/workspace/data/cache/trivy_cache"

PEP503_RE = re.compile(r"[-_.]+")

CSV_FIELDS = [
    "repo_full_name",
    "lockfile_type",
    "commit_sha",
    "package_name",
    "package_version",
    "canonical_osv_id",
    "cve_id",
    "severity",
    "cvss_score",
    "detected_by_osv_scanner",
    "detected_by_trivy",
    "agreement_status",
    "osv_scanner_raw_ids",
    "trivy_raw_ids",
    "cwe_ids",
]


def norm_pkg(name: str) -> str:
    return PEP503_RE.sub("-", name).lower().strip()


def cvss3_roundup(val: float) -> float:
    int_input = int(round(val * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def calc_cvss_v3(vector: str) -> float | None:
    if not vector or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    parts = {}
    for tok in vector.split("/")[1:]:
        if ":" in tok:
            k, v = tok.split(":", 1)
            parts[k] = v
    if not {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}.issubset(parts):
        return None
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(parts["AV"])
    ac = {"L": 0.77, "H": 0.44}.get(parts["AC"])
    ui = {"N": 0.85, "R": 0.62}.get(parts["UI"])
    cia = {"N": 0.0, "L": 0.22, "H": 0.56}
    c, i, a = cia.get(parts["C"]), cia.get(parts["I"]), cia.get(parts["A"])
    scope = parts["S"]
    pr = (
        {"N": 0.85, "L": 0.62, "H": 0.27} if scope == "U" else {"N": 0.85, "L": 0.68, "H": 0.50}
    ).get(parts["PR"])
    if None in (av, ac, ui, c, i, a, pr):
        return None
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    return cvss3_roundup(min((impact + expl) if scope == "U" else 1.08 * (impact + expl), 10.0))


def score_to_severity(score: float | None, fallback: str = "UNKNOWN") -> str:
    if score is not None:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score > 0.0:
            return "LOW"
    fb = fallback.upper().strip()
    if fb == "MODERATE":
        return "MEDIUM"
    return fb if fb in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "UNKNOWN"


def build_osv_index() -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    """Load local OSV PyPI bulk dump to map any CVE/GHSA/PYSEC ID to a canonical OSV ID."""
    alias_to_canon: dict[str, str] = {}
    meta_by_canon: dict[str, dict[str, Any]] = {}
    if not OSV_ZIP.exists():
        print(f"WARNING: OSV bulk cache not found at {OSV_ZIP}; normalization will be limited.")
        return alias_to_canon, meta_by_canon

    records = []
    with zipfile.ZipFile(OSV_ZIP, "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            with zf.open(info, "r") as fp:
                rec = json.load(fp)
            oid = str(rec.get("id") or "").strip()
            if not oid or oid.startswith("MAL-") or rec.get("withdrawn"):
                continue
            records.append(rec)

    # Sort so GHSA-* wins as canonical ID over PYSEC-* when both alias the same CVE
    records.sort(key=lambda r: (0 if str(r.get("id", "")).startswith("GHSA-") else 1, str(r.get("id", ""))))

    for rec in records:
        oid = str(rec.get("id") or "").strip()
        aliases = [str(a).strip() for a in (rec.get("aliases") or []) if str(a).strip()]
        all_ids = [oid] + aliases

        existing_canon = next((alias_to_canon[x] for x in all_ids if x in alias_to_canon), None)
        canon = existing_canon or oid

        best_score = None
        for s in rec.get("severity") or []:
            if s.get("type") == "CVSS_V3":
                sc = calc_cvss_v3(str(s.get("score") or ""))
                if sc is not None and (best_score is None or sc > best_score):
                    best_score = sc
        db_sev = str((rec.get("database_specific") or {}).get("severity") or "")
        sev = score_to_severity(best_score, db_sev)
        cves = sorted(x for x in all_ids if x.startswith("CVE-"))
        cwes = [str(c) for c in ((rec.get("database_specific") or {}).get("cwe_ids") or [])]

        if canon not in meta_by_canon:
            meta_by_canon[canon] = {
                "cve_id": cves[0] if cves else "",
                "cvss_score": round(best_score, 1) if best_score is not None else None,
                "severity": sev,
                "cwe_ids": cwes,
            }
        else:
            m = meta_by_canon[canon]
            if not m["cve_id"] and cves:
                m["cve_id"] = cves[0]
            if m["cvss_score"] is None and best_score is not None:
                m["cvss_score"] = round(best_score, 1)
                m["severity"] = sev
            if not m["cwe_ids"] and cwes:
                m["cwe_ids"] = cwes

        for x in all_ids:
            alias_to_canon.setdefault(x, canon)

    return alias_to_canon, meta_by_canon


def run_docker(cmd: str, offline: bool, timeout_s: int) -> subprocess.CompletedProcess:
    args = [
        "powershell",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(SANDBOX_SCRIPT),
        "-TimeoutSeconds",
        str(timeout_s),
        "-Command",
        cmd,
    ]
    if offline:
        args.insert(-2, "-Offline")
    return subprocess.run(args, capture_output=True, text=True)


def ensure_trivy_db() -> None:
    TRIVY_CACHE_HOST.mkdir(parents=True, exist_ok=True)
    db_file = TRIVY_CACHE_HOST / "db" / "trivy.db"
    if db_file.exists() and db_file.stat().st_size > 1_000_000:
        print(f"Using cached Trivy vulnerability DB: {db_file}")
        return
    print("Downloading Trivy vulnerability DB (one-time into data/cache/trivy_cache) ...", flush=True)
    proc = run_docker(
        f"trivy sbom --cache-dir {TRIVY_CACHE_CONTAINER} --download-db-only",
        offline=False,
        timeout_s=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to download Trivy DB: {(proc.stderr or proc.stdout)[:400]}")
    print("Trivy vulnerability DB ready.")


def parse_osv_output(path: Path) -> list[dict[str, Any]]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for res in data.get("results") or []:
        for pkg_entry in res.get("packages") or []:
            pinfo = pkg_entry.get("package") or {}
            pname = norm_pkg(str(pinfo.get("name") or ""))
            pver = str(pinfo.get("version") or "").strip()
            for v in pkg_entry.get("vulnerabilities") or []:
                vid = str(v.get("id") or "").strip()
                if not vid or vid.startswith("MAL-"):
                    continue
                aliases = [str(a).strip() for a in (v.get("aliases") or [])]
                best_score = None
                for s in v.get("severity") or []:
                    if s.get("type") == "CVSS_V3":
                        sc = calc_cvss_v3(str(s.get("score") or ""))
                        if sc is not None and (best_score is None or sc > best_score):
                            best_score = sc
                db_sev = str((v.get("database_specific") or {}).get("severity") or "")
                sev = score_to_severity(best_score, db_sev)
                findings.append(
                    {
                        "raw_id": vid,
                        "aliases": aliases,
                        "package_name": pname,
                        "package_version": pver,
                        "cvss_score": round(best_score, 1) if best_score is not None else None,
                        "severity": sev,
                    }
                )
    return findings


def parse_trivy_output(path: Path) -> list[dict[str, Any]]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            vid = str(v.get("VulnerabilityID") or "").strip()
            if not vid or vid.startswith("MAL-"):
                continue
            pname = norm_pkg(str(v.get("PkgName") or ""))
            pver = str(v.get("InstalledVersion") or "").strip()
            sev = score_to_severity(None, str(v.get("Severity") or ""))
            best_score = None
            for cvss_obj in (v.get("CVSS") or {}).values():
                sc = cvss_obj.get("V3Score")
                if isinstance(sc, (int, float)) and (best_score is None or sc > best_score):
                    best_score = float(sc)
            if best_score is not None:
                sev = score_to_severity(best_score, sev)
            findings.append(
                {
                    "raw_id": vid,
                    "aliases": [],
                    "package_name": pname,
                    "package_version": pver,
                    "cvss_score": round(best_score, 1) if best_score is not None else None,
                    "severity": sev,
                }
            )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Step 4 baseline OSV-Scanner & Trivy scans.")
    parser.add_argument("--limit", type=int, default=0, help="Only scan first N repos (e.g. 5)")
    parser.add_argument("--timeout", type=int, default=120, help="Per-scan timeout seconds (default: 120)")
    args = parser.parse_args()

    print("Loading local OSV PyPI alias index ...", flush=True)
    alias_to_canon, meta_by_canon = build_osv_index()
    print(f"Indexed {len(alias_to_canon):,} IDs -> {len(meta_by_canon):,} canonical OSV records.")

    ensure_trivy_db()

    repos = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    if args.limit > 0:
        repos = repos[: args.limit]

    RAW_OSV_DIR.mkdir(parents=True, exist_ok=True)
    RAW_TRIVY_DIR.mkdir(parents=True, exist_ok=True)

    normalized_alerts: list[dict[str, Any]] = []
    scan_errors: list[dict[str, str]] = []

    for idx, repo in enumerate(repos, start=1):
        full_name = repo["repo_full_name"]
        slug = full_name.replace("/", "__")
        sbom_container = f"/workspace/data/phase2_sboms/sboms/{slug}.cdx.json"
        osv_out_container = f"/workspace/data/phase2_scans/raw_osv/{slug}.json"
        trivy_out_container = f"/workspace/data/phase2_scans/raw_trivy/{slug}.json"
        osv_out_host = RAW_OSV_DIR / f"{slug}.json"
        trivy_out_host = RAW_TRIVY_DIR / f"{slug}.json"

        print(f"[{idx:02d}/{len(repos):02d}] {full_name} ...", end=" ", flush=True)

        # 1. Run OSV-Scanner (needs network for OSV API lookup; returns 0 or 1 on success)
        osv_cmd = (
            f"osv-scanner scan source --verbosity error --format json "
            f"--output-file {osv_out_container} -L {sbom_container}"
        )
        p_osv = run_docker(osv_cmd, offline=False, timeout_s=args.timeout)
        if p_osv.returncode not in (0, 1) or not osv_out_host.exists():
            scan_errors.append({"repo": full_name, "scanner": "osv-scanner", "error": (p_osv.stderr or p_osv.stdout)[:250]})

        # 2. Run Trivy offline against cached DB
        trivy_cmd = (
            f"trivy sbom --quiet --cache-dir {TRIVY_CACHE_CONTAINER} "
            f"--skip-db-update --offline-scan --format json "
            f"--output {trivy_out_container} {sbom_container}"
        )
        p_trivy = run_docker(trivy_cmd, offline=True, timeout_s=args.timeout)
        if p_trivy.returncode != 0 or not trivy_out_host.exists():
            scan_errors.append({"repo": full_name, "scanner": "trivy", "error": (p_trivy.stderr or p_trivy.stdout)[:250]})

        osv_raw = parse_osv_output(osv_out_host)
        trivy_raw = parse_trivy_output(trivy_out_host)

        # Merge by (package_name, package_version, canonical_osv_id)
        merged: dict[tuple[str, str, str], dict[str, Any]] = {}

        def ingest(scanner: str, items: list[dict[str, Any]]) -> None:
            for item in items:
                candidates = [item["raw_id"]] + item["aliases"]
                canon = next((alias_to_canon[c] for c in candidates if c in alias_to_canon), item["raw_id"])
                meta = meta_by_canon.get(canon, {})

                score = meta.get("cvss_score") if meta.get("cvss_score") is not None else item["cvss_score"]
                sev = meta.get("severity") if meta.get("severity") in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else item["severity"]
                if score is not None and score >= 7.0:
                    sev = "CRITICAL" if score >= 9.0 else "HIGH"

                # Keep only Critical and High alerts
                if sev not in {"CRITICAL", "HIGH"}:
                    continue

                cve_id = meta.get("cve_id") or next((c for c in candidates if c.startswith("CVE-")), "")
                key = (item["package_name"], item["package_version"], canon)
                if key not in merged:
                    merged[key] = {
                        "repo_full_name": full_name,
                        "lockfile_type": repo["lockfile_type"],
                        "commit_sha": repo["commit_sha"],
                        "package_name": item["package_name"],
                        "package_version": item["package_version"],
                        "canonical_osv_id": canon,
                        "cve_id": cve_id,
                        "severity": sev,
                        "cvss_score": score,
                        "detected_by_osv_scanner": False,
                        "detected_by_trivy": False,
                        "osv_scanner_raw_ids": set(),
                        "trivy_raw_ids": set(),
                        "cwe_ids": meta.get("cwe_ids") or [],
                    }
                rec = merged[key]
                if scanner == "osv":
                    rec["detected_by_osv_scanner"] = True
                    rec["osv_scanner_raw_ids"].add(item["raw_id"])
                else:
                    rec["detected_by_trivy"] = True
                    rec["trivy_raw_ids"].add(item["raw_id"])

        ingest("osv", osv_raw)
        ingest("trivy", trivy_raw)

        repo_alerts = []
        for rec in merged.values():
            both = rec["detected_by_osv_scanner"] and rec["detected_by_trivy"]
            status = "both" if both else ("osv_only" if rec["detected_by_osv_scanner"] else "trivy_only")
            rec["agreement_status"] = status
            rec["osv_scanner_raw_ids"] = sorted(rec["osv_scanner_raw_ids"])
            rec["trivy_raw_ids"] = sorted(rec["trivy_raw_ids"])
            repo_alerts.append(rec)

        normalized_alerts.extend(repo_alerts)
        osv_c = sum(1 for a in repo_alerts if a["detected_by_osv_scanner"])
        trv_c = sum(1 for a in repo_alerts if a["detected_by_trivy"])
        print(f"OK (Critical/High: total={len(repo_alerts)}, osv={osv_c}, trivy={trv_c})")

    normalized_alerts.sort(
        key=lambda r: (r["repo_full_name"].lower(), r["package_name"], r["canonical_osv_id"])
    )

    ALERTS_JSON.write_text(json.dumps(normalized_alerts, indent=2) + "\n", encoding="utf-8")
    with ALERTS_CSV.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in normalized_alerts:
            out_row = dict(row)
            out_row["detected_by_osv_scanner"] = str(row["detected_by_osv_scanner"]).lower()
            out_row["detected_by_trivy"] = str(row["detected_by_trivy"]).lower()
            out_row["osv_scanner_raw_ids"] = ";".join(row["osv_scanner_raw_ids"])
            out_row["trivy_raw_ids"] = ";".join(row["trivy_raw_ids"])
            out_row["cwe_ids"] = ";".join(row["cwe_ids"])
            writer.writerow(out_row)

    agree_dist = Counter(a["agreement_status"] for a in normalized_alerts)
    sev_dist = Counter(a["severity"] for a in normalized_alerts)
    repos_with_alerts = len({a["repo_full_name"] for a in normalized_alerts})
    unique_vulns = len({a["canonical_osv_id"] for a in normalized_alerts})
    unique_pkgs = len({a["package_name"] for a in normalized_alerts})

    total = len(normalized_alerts)
    disagree_count = agree_dist["osv_only"] + agree_dist["trivy_only"]
    disagree_pct = (100.0 * disagree_count / total) if total else 0.0

    summary = {
        "scanned_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repos_scanned": len(repos),
        "repos_with_critical_high_alerts": repos_with_alerts,
        "total_normalized_alerts": total,
        "unique_canonical_osv_ids": unique_vulns,
        "unique_packages_flagged": unique_pkgs,
        "severity_distribution": dict(sev_dist),
        "agreement_distribution": {
            "both": agree_dist["both"],
            "osv_only": agree_dist["osv_only"],
            "trivy_only": agree_dist["trivy_only"],
        },
        "disagreement_rate_percent": round(disagree_pct, 2),
        "scan_errors": scan_errors,
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    md = f"""# Phase 2 (Step 4 — Checkpoint 1): Baseline Scanner Comparison Report

- **Scanned at (UTC):** `{summary["scanned_at_utc"]}`
- **Repositories scanned:** `{len(repos)}` (using deterministic CycloneDX SBOMs)
- **Repositories with ≥ 1 Critical/High alert:** `{repos_with_alerts} / {len(repos)}`
- **Total normalized Critical/High alerts:** `{total}` (`{unique_vulns}` unique OSV IDs across `{unique_pkgs}` unique PyPI packages)
- **Scanner errors/timeouts:** `{len(scan_errors)}`

## Scanner Agreement & Disagreement (RQ1)

| Detection Category | Alert Count | Share |
| :--- | ---: | ---: |
| Both `OSV-Scanner` and `Trivy` | {agree_dist["both"]} | {(100.0 * agree_dist["both"] / total) if total else 0.0:.1f}% |
| `OSV-Scanner` only | {agree_dist["osv_only"]} | {(100.0 * agree_dist["osv_only"] / total) if total else 0.0:.1f}% |
| `Trivy` only | {agree_dist["trivy_only"]} | {(100.0 * agree_dist["trivy_only"] / total) if total else 0.0:.1f}% |
| **Total disagreement (`osv_only + trivy_only`)** | **{disagree_count}** | **{disagree_pct:.1f}%** |

## Severity Distribution

| Severity | Count |
| :--- | ---: |
| `CRITICAL` | {sev_dist["CRITICAL"]} |
| `HIGH` | {sev_dist["HIGH"]} |
"""
    REPORT_MD.write_text(md, encoding="utf-8")

    print(f"\nDone! Total Critical/High alerts: {total} (both={agree_dist['both']}, osv_only={agree_dist['osv_only']}, trivy_only={agree_dist['trivy_only']}, disagreement={disagree_pct:.1f}%)")
    print(f"Outputs: {ALERTS_CSV}, {ALERTS_JSON}, {REPORT_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
