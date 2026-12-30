#!/usr/bin/env python3
"""Curate 25 PyPI vulnerability advisories from the official OSV PyPI bulk dump.

Downloads https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip to
data/cache/osv_pypi_all.zip (cached locally for reproducibility), filters out
MAL-* and withdrawn records, applies the two-part VulTracer-inspired sampling
strategy (high-impact PyPI packages + 2024 CWE Top 25 diversity), and writes:
  - data/phase1_curated/cves_manifest.json
  - data/phase1_curated/cves_manifest.csv
  - data/phase1_curated/cves_funnel.json
"""

from __future__ import annotations

import csv
import json
import math
import re
import sys
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
CACHE_ZIP = REPO_ROOT / "data" / "cache" / "osv_pypi_all.zip"
OUT_DIR = Path(__file__).resolve().parent.parent
MANIFEST_JSON = OUT_DIR / "cves_manifest.json"
MANIFEST_CSV = OUT_DIR / "cves_manifest.csv"
FUNNEL_JSON = OUT_DIR / "cves_funnel.json"

OSV_PYPI_BULK_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"

TARGET_TOTAL = 25
TOP_PACKAGE_TARGET = 9

HIGH_IMPACT_PACKAGES = [
    "urllib3",
    "requests",
    "cryptography",
    "jinja2",
    "pillow",
    "pyyaml",
    "django",
    "flask",
    "werkzeug",
    "aiohttp",
    "starlette",
    "fastapi",
    "setuptools",
    "tornado",
    "pypdf",
]

CWE_TOP_25_2024 = [
    "CWE-79",
    "CWE-787",
    "CWE-89",
    "CWE-352",
    "CWE-22",
    "CWE-125",
    "CWE-78",
    "CWE-416",
    "CWE-862",
    "CWE-434",
    "CWE-94",
    "CWE-20",
    "CWE-77",
    "CWE-287",
    "CWE-269",
    "CWE-502",
    "CWE-200",
    "CWE-863",
    "CWE-918",
    "CWE-119",
    "CWE-476",
    "CWE-798",
    "CWE-190",
    "CWE-400",
    "CWE-306",
]

CSV_FIELDS = [
    "osv_id",
    "cve_id",
    "package_name",
    "sampling_group",
    "cwe_ids",
    "cvss_score",
    "severity",
    "published_date",
    "affected_version_ranges",
    "fixed_versions",
    "has_patch_commit_url",
    "patch_urls",
    "summary",
]


def normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def download_bulk_zip() -> None:
    if CACHE_ZIP.exists() and CACHE_ZIP.stat().st_size > 1_000_000:
        print(f"Using cached OSV bulk dump: {CACHE_ZIP} ({CACHE_ZIP.stat().st_size:,} bytes)")
        return
    CACHE_ZIP.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {OSV_PYPI_BULK_URL} -> {CACHE_ZIP} ...")
    req = urllib.request.Request(
        OSV_PYPI_BULK_URL,
        headers={"User-Agent": "sca-noise-research-curation/1.0"},
    )
    tmp_path = CACHE_ZIP.with_suffix(".zip.part")
    with urllib.request.urlopen(req, timeout=120) as resp, tmp_path.open("wb") as out:
        total = 0
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            total += len(chunk)
    tmp_path.replace(CACHE_ZIP)
    print(f"Downloaded {total:,} bytes to {CACHE_ZIP}")


def cvss3_roundup(val: float) -> float:
    int_input = int(round(val * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def calc_cvss_v3_base(vector: str) -> float | None:
    """Compute CVSS v3.0 / v3.1 base score from a vector string."""
    if not vector or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    parts: dict[str, str] = {}
    for token in vector.split("/")[1:]:
        if ":" in token:
            k, v = token.split(":", 1)
            parts[k] = v
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(parts):
        return None

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}
    scope = parts["S"]
    pr_map = (
        {"N": 0.85, "L": 0.62, "H": 0.27}
        if scope == "U"
        else {"N": 0.85, "L": 0.68, "H": 0.50}
    )

    try:
        av = av_map[parts["AV"]]
        ac = ac_map[parts["AC"]]
        pr = pr_map[parts["PR"]]
        ui = ui_map[parts["UI"]]
        c = cia_map[parts["C"]]
        i = cia_map[parts["I"]]
        a = cia_map[parts["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        return cvss3_roundup(min(impact + exploitability, 10.0))
    return cvss3_roundup(min(1.08 * (impact + exploitability), 10.0))


def extract_cvss_and_severity(record: dict[str, Any]) -> tuple[float | None, str]:
    best_score: float | None = None
    for sev in record.get("severity") or []:
        if sev.get("type") == "CVSS_V3":
            score = calc_cvss_v3_base(str(sev.get("score", "")))
            if score is not None and (best_score is None or score > best_score):
                best_score = score

    db_sev = str((record.get("database_specific") or {}).get("severity", "")).upper().strip()
    if best_score is not None:
        if best_score >= 9.0:
            label = "CRITICAL"
        elif best_score >= 7.0:
            label = "HIGH"
        elif best_score >= 4.0:
            label = "MODERATE"
        elif best_score > 0.0:
            label = "LOW"
        else:
            label = "NONE"
        return best_score, label

    if db_sev in {"CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"}:
        return None, "MODERATE" if db_sev == "MEDIUM" else db_sev
    return None, "UNKNOWN"


def extract_cwes(record: dict[str, Any]) -> list[str]:
    raw = (record.get("database_specific") or {}).get("cwe_ids") or []
    cleaned = []
    seen = set()
    for item in raw:
        m = re.search(r"CWE-\d+", str(item).upper())
        if m:
            cwe = m.group(0)
            if cwe not in seen:
                seen.add(cwe)
                cleaned.append(cwe)
    return cleaned


def extract_ranges_and_fixes(affected_entry: dict[str, Any]) -> tuple[str, list[str]]:
    ranges_out: list[str] = []
    fixes: list[str] = []
    seen_fix = set()

    for r in affected_entry.get("ranges") or []:
        events = r.get("events") or []
        parts: list[str] = []
        cur_intro: str | None = None
        for ev in events:
            if "introduced" in ev:
                cur_intro = str(ev["introduced"])
            elif "fixed" in ev:
                fv = str(ev["fixed"])
                if fv not in seen_fix:
                    seen_fix.add(fv)
                    fixes.append(fv)
                if cur_intro is not None:
                    parts.append(f">={cur_intro},<{fv}")
                    cur_intro = None
                else:
                    parts.append(f"<{fv}")
            elif "last_affected" in ev:
                lv = str(ev["last_affected"])
                if cur_intro is not None:
                    parts.append(f">={cur_intro},<={lv}")
                    cur_intro = None
                else:
                    parts.append(f"<={lv}")
        if cur_intro is not None:
            parts.append(f">={cur_intro}")
        if parts:
            ranges_out.append(" || ".join(parts))

    if not ranges_out:
        versions = affected_entry.get("versions") or []
        if versions:
            if len(versions) <= 4:
                ranges_out.append(",".join(str(v) for v in versions))
            else:
                ranges_out.append(f"{versions[0]}..{versions[-1]} ({len(versions)} versions)")

    return "; ".join(ranges_out) if ranges_out else "unspecified", fixes


COMMIT_URL_RE = re.compile(
    r"https?://(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[^/]+/[^/]+/(?:commit|commits)/[0-9a-fA-F]{7,40}"
)


def extract_patch_urls(record: dict[str, Any]) -> tuple[bool, list[str]]:
    patch_urls: list[str] = []
    seen = set()
    has_commit = False
    for ref in record.get("references") or []:
        url = str(ref.get("url", "")).strip()
        rtype = str(ref.get("type", "")).upper()
        if not url:
            continue
        is_commit = bool(COMMIT_URL_RE.search(url))
        if is_commit:
            has_commit = True
        if is_commit or rtype == "FIX":
            if url not in seen:
                seen.add(url)
                patch_urls.append(url)
    return has_commit, patch_urls


def clean_summary(record: dict[str, Any]) -> str:
    text = str(record.get("summary") or "").strip()
    if not text:
        text = str(record.get("details") or "").strip()
    text = re.sub(r"\s+", " ", text)
    if len(text) > 220:
        text = text[:217].rstrip() + "..."
    return text


def parse_year(published: str) -> int | None:
    if len(published) >= 4 and published[:4].isdigit():
        return int(published[:4])
    return None


def candidate_sort_key(c: dict[str, Any]) -> tuple[int, float, int, str, str]:
    score = c["cvss_score"] if c["cvss_score"] is not None else (9.0 if c["severity"] == "CRITICAL" else 7.5)
    sev_rank = 2 if c["severity"] == "CRITICAL" else 1
    has_patch = 1 if c["has_patch_commit_url"] else 0
    # Higher score, higher severity label, more recent published date, prefer patch availability for stability
    return (sev_rank, float(score), has_patch, c["published_date"], c["cve_id"])


def main() -> int:
    download_bulk_zip()
    retrieved_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    funnel = {
        "source_url": OSV_PYPI_BULK_URL,
        "cache_path": str(CACHE_ZIP.relative_to(REPO_ROOT)).replace("\\", "/"),
        "retrieved_at_utc": retrieved_at,
        "total_records_in_archive": 0,
        "excluded_mal_prefix": 0,
        "excluded_withdrawn": 0,
        "excluded_no_cve_alias": 0,
        "excluded_no_pypi_affected": 0,
        "excluded_non_high_critical": 0,
        "excluded_outside_2022_2026": 0,
        "eligible_pool_count": 0,
    }

    candidates_by_cve: dict[str, dict[str, Any]] = {}

    with zipfile.ZipFile(CACHE_ZIP, "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            funnel["total_records_in_archive"] += 1
            with zf.open(info, "r") as fp:
                record = json.load(fp)

            osv_id = str(record.get("id", "")).strip()
            if osv_id.startswith("MAL-"):
                funnel["excluded_mal_prefix"] += 1
                continue

            if record.get("withdrawn"):
                funnel["excluded_withdrawn"] += 1
                continue

            aliases = [str(a).strip() for a in (record.get("aliases") or [])]
            cve_aliases = sorted(a for a in aliases if a.startswith("CVE-"))
            if not cve_aliases and osv_id.startswith("CVE-"):
                cve_aliases = [osv_id]
            if not cve_aliases:
                funnel["excluded_no_cve_alias"] += 1
                continue

            pypi_affected = [
                a for a in (record.get("affected") or [])
                if str((a.get("package") or {}).get("ecosystem", "")) == "PyPI"
            ]
            if not pypi_affected:
                funnel["excluded_no_pypi_affected"] += 1
                continue

            cvss_score, severity = extract_cvss_and_severity(record)
            is_high_crit = (cvss_score is not None and cvss_score >= 7.0) or (
                severity in {"CRITICAL", "HIGH"}
            )
            if not is_high_crit:
                funnel["excluded_non_high_critical"] += 1
                continue

            published = str(record.get("published") or "").strip()
            year = parse_year(published)
            if year is None or year < 2022 or year > 2026:
                funnel["excluded_outside_2022_2026"] += 1
                continue

            affected_entry = pypi_affected[0]
            pkg_name = str((affected_entry.get("package") or {}).get("name", "")).strip()
            if not pkg_name:
                continue

            ranges_str, fixes = extract_ranges_and_fixes(affected_entry)
            cwes = extract_cwes(record)
            has_patch_commit, patch_urls = extract_patch_urls(record)
            cve_id = cve_aliases[0]

            entry = {
                "osv_id": osv_id,
                "cve_id": cve_id,
                "package_name": pkg_name,
                "package_norm": normalize_pkg_name(pkg_name),
                "cwe_ids": cwes,
                "cvss_score": round(cvss_score, 1) if cvss_score is not None else None,
                "severity": severity,
                "published_date": published,
                "affected_version_ranges": ranges_str,
                "fixed_versions": fixes,
                "has_patch_commit_url": has_patch_commit,
                "patch_urls": patch_urls,
                "summary": clean_summary(record),
            }

            existing = candidates_by_cve.get(cve_id)
            if existing is None or candidate_sort_key(entry) > candidate_sort_key(existing):
                # Prefer GHSA-* over duplicate PYSEC-* for richer metadata when tied on severity/date
                if existing is not None and existing["osv_id"].startswith("GHSA-") and not osv_id.startswith("GHSA-"):
                    if existing["cwe_ids"] and not entry["cwe_ids"]:
                        continue
                candidates_by_cve[cve_id] = entry

    eligible = sorted(candidates_by_cve.values(), key=candidate_sort_key, reverse=True)
    funnel["eligible_pool_count"] = len(eligible)
    print(f"Eligible High/Critical CVE pool (2022-2026): {len(eligible):,}")

    top_set = set(HIGH_IMPACT_PACKAGES)
    cwe_top25_set = set(CWE_TOP_25_2024)

    selected: list[dict[str, Any]] = []
    selected_cves: set[str] = set()
    selected_pkgs: set[str] = set()
    cwe_counts: Counter[str] = Counter()

    # Slice 1: High-impact ecosystem packages (1 advisory per distinct package, up to TOP_PACKAGE_TARGET)
    for pkg in HIGH_IMPACT_PACKAGES:
        if len(selected) >= TOP_PACKAGE_TARGET:
            break
        pkg_cands = [
            c for c in eligible
            if c["package_norm"] == pkg and c["cve_id"] not in selected_cves
        ]
        if not pkg_cands:
            continue
        # Prefer candidates that also carry a CWE Top 25 label and haven't duplicated an already covered CWE
        pkg_cands.sort(
            key=lambda c: (
                1 if any(x in cwe_top25_set and cwe_counts[x] == 0 for x in c["cwe_ids"]) else 0,
                1 if c["cwe_ids"] else 0,
                candidate_sort_key(c),
            ),
            reverse=True,
        )
        chosen = dict(pkg_cands[0])
        matched_top25 = [x for x in chosen["cwe_ids"] if x in cwe_top25_set]
        chosen["sampling_group"] = "both" if matched_top25 else "top_package"
        selected.append(chosen)
        selected_cves.add(chosen["cve_id"])
        selected_pkgs.add(chosen["package_norm"])
        for x in matched_top25:
            cwe_counts[x] += 1

    slice1_count = len(selected)
    print(f"Slice 1 (high-impact packages) selected: {slice1_count}")

    # Slice 2: 2024 CWE Top 25 diversity (1st pass: uncovered CWEs, distinct packages preferred)
    for cwe in CWE_TOP_25_2024:
        if len(selected) >= TARGET_TOTAL:
            break
        if cwe_counts[cwe] > 0:
            continue
        cands = [
            c for c in eligible
            if cwe in c["cwe_ids"] and c["cve_id"] not in selected_cves
        ]
        if not cands:
            continue
        cands.sort(
            key=lambda c: (
                1 if c["package_norm"] not in selected_pkgs else 0,
                1 if c["package_norm"] in top_set else 0,
                candidate_sort_key(c),
            ),
            reverse=True,
        )
        chosen = dict(cands[0])
        chosen["sampling_group"] = "both" if chosen["package_norm"] in top_set else "cwe_top25"
        selected.append(chosen)
        selected_cves.add(chosen["cve_id"])
        selected_pkgs.add(chosen["package_norm"])
        for x in chosen["cwe_ids"]:
            if x in cwe_top25_set:
                cwe_counts[x] += 1

    # Slice 2 (2nd pass if still under TARGET_TOTAL): allow up to 2 advisories per distinct CWE
    if len(selected) < TARGET_TOTAL:
        for cwe in CWE_TOP_25_2024:
            if len(selected) >= TARGET_TOTAL:
                break
            if cwe_counts[cwe] >= 2:
                continue
            cands = [
                c for c in eligible
                if cwe in c["cwe_ids"] and c["cve_id"] not in selected_cves
            ]
            if not cands:
                continue
            cands.sort(
                key=lambda c: (
                    1 if c["package_norm"] not in selected_pkgs else 0,
                    candidate_sort_key(c),
                ),
                reverse=True,
            )
            chosen = dict(cands[0])
            chosen["sampling_group"] = "both" if chosen["package_norm"] in top_set else "cwe_top25"
            selected.append(chosen)
            selected_cves.add(chosen["cve_id"])
            selected_pkgs.add(chosen["package_norm"])
            for x in chosen["cwe_ids"]:
                if x in cwe_top25_set:
                    cwe_counts[x] += 1

    # Sort output cleanly: by sampling_group priority then CVSS score desc, published desc
    selected.sort(
        key=lambda c: (
            c["cvss_score"] if c["cvss_score"] is not None else 0.0,
            c["published_date"],
            c["cve_id"],
        ),
        reverse=True,
    )

    # Strip internal helper key
    manifest = []
    for item in selected:
        clean = {k: item[k] for k in CSV_FIELDS}
        manifest.append(clean)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    with MANIFEST_CSV.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in manifest:
            csv_row = dict(row)
            csv_row["cwe_ids"] = ";".join(row["cwe_ids"])
            csv_row["fixed_versions"] = ";".join(row["fixed_versions"])
            csv_row["patch_urls"] = ";".join(row["patch_urls"])
            csv_row["has_patch_commit_url"] = str(row["has_patch_commit_url"]).lower()
            writer.writerow(csv_row)

    # Compute summary stats for funnel JSON
    sev_dist = Counter(r["severity"] for r in manifest)
    group_dist = Counter(r["sampling_group"] for r in manifest)
    patch_commit_count = sum(1 for r in manifest if r["has_patch_commit_url"])
    distinct_top25_covered = sorted(c for c in CWE_TOP_25_2024 if cwe_counts[c] > 0)

    funnel["selected_total"] = len(manifest)
    funnel["slice1_top_package_count"] = slice1_count
    funnel["sampling_group_distribution"] = dict(group_dist)
    funnel["severity_distribution"] = dict(sev_dist)
    funnel["has_patch_commit_url_count"] = patch_commit_count
    funnel["missing_patch_commit_url_count"] = len(manifest) - patch_commit_count
    funnel["cwe_top25_covered"] = distinct_top25_covered
    funnel["cwe_top25_counts"] = {c: cwe_counts[c] for c in CWE_TOP_25_2024 if cwe_counts[c] > 0}
    FUNNEL_JSON.write_text(json.dumps(funnel, indent=2) + "\n", encoding="utf-8")

    print(f"Wrote {len(manifest)} advisories to {MANIFEST_JSON} and {MANIFEST_CSV}")
    print(f"Distinct 2024 CWE Top 25 covered: {len(distinct_top25_covered)} / 25: {distinct_top25_covered}")
    print(f"With patch commit URL: {patch_commit_count} / {len(manifest)}")
    print(f"Severity distribution: {dict(sev_dist)}")
    print(f"Sampling group distribution: {dict(group_dist)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
