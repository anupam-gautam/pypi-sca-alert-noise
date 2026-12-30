#!/usr/bin/env python3
"""Curate 40 public Python GitHub repositories with deterministic lock files.

Uses the GitHub REST API authenticated via the GITHUB_TOKEN environment variable.
Strategy:
  1. Query GitHub Repository Search (language:python, stars:>=100, archived:false,
     fork:false, pushed>=cutoff) across ecosystem keywords (pdm, uv, poetry) and
     application domains (web/API, CLI, data/ML, DevOps/security).
  2. Inspect repository root contents in a single API call to detect root-level
     poetry.lock, uv.lock, or pdm.lock (plus tests/ and .github/ directories).
  3. Pin the exact default-branch HEAD 40-char commit SHA.
  4. Download the lock file at that exact commit SHA and parse it with tomllib to
     verify >= 15 resolved third-party packages.
  5. Enforce max 1 repository per GitHub owner/org, identifiable SPDX license,
     and balanced mix across lock-file ecosystems and domains.

Outputs:
  - data/phase1_curated/repos_manifest.json
  - data/phase1_curated/repos_manifest.csv
  - data/phase1_curated/repos_funnel.json
  - data/cache/repo_packages.json
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
import time
import tomllib
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests

REPO_ROOT = Path(__file__).resolve().parents[3]
OUT_DIR = Path(__file__).resolve().parent.parent
CACHE_DIR = REPO_ROOT / "data" / "cache"
MANIFEST_JSON = OUT_DIR / "repos_manifest.json"
MANIFEST_CSV = OUT_DIR / "repos_manifest.csv"
FUNNEL_JSON = OUT_DIR / "repos_funnel.json"
REPO_PACKAGES_CACHE = CACHE_DIR / "repo_packages.json"

GITHUB_API = "https://api.github.com"
TARGET_TOTAL = 40
MIN_STARS = 100
MIN_LOCKED_PACKAGES = 15
RECENCY_DAYS = 548  # ~18 months

LOCKFILE_ORDER = ("pdm.lock", "uv.lock", "poetry.lock")
LOCKFILE_TARGETS = {
    "pdm.lock": 12,
    "uv.lock": 14,
    "poetry.lock": 14,
}

# Repository search queries ordered to discover all 3 lockfile ecosystems and diverse domains
REPO_SEARCH_QUERIES: list[tuple[str, str]] = [
    ("pdm", "pdm"),
    ("pdm fastapi OR django OR flask", "pdm"),
    ("pdm cli OR tool OR devops OR security", "pdm"),
    ("pdm.lock", "pdm"),
    ("uv.lock", "uv"),
    ("uv fastapi OR django OR web", "uv"),
    ("uv cli OR typer OR tool", "uv"),
    ("uv ai OR ml OR llm OR security", "uv"),
    ("poetry.lock", "poetry"),
    ("poetry fastapi OR django OR flask", "poetry"),
    ("poetry cli OR typer OR click", "poetry"),
    ("poetry security OR devops OR kubernetes", "poetry"),
    ("poetry ml OR llm OR data", "poetry"),
    ("fastapi", "any"),
    ("django", "any"),
    ("security scanner", "any"),
    ("cli typer", "any"),
    ("devops kubernetes", "any"),
    ("llm agent", "any"),
]

CSV_FIELDS = [
    "repo_full_name",
    "html_url",
    "default_branch",
    "commit_sha",
    "lockfile_type",
    "lockfile_path",
    "locked_package_count",
    "stars",
    "license",
    "has_ci",
    "has_tests",
    "domain_category",
    "last_pushed_at",
    "retrieved_at_utc",
]

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
BAD_LICENSES = {"", "NONE", "NOASSERTION", "OTHER"}


def normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


class GitHubClient:
    def __init__(self, token: str) -> None:
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "sca-noise-research-curation/1.0",
            }
        )
        self.last_search_ts = 0.0

    def _respect_rate_limit(self, resp: requests.Response, is_search: bool) -> None:
        remaining_raw = resp.headers.get("X-RateLimit-Remaining")
        reset_raw = resp.headers.get("X-RateLimit-Reset")
        if remaining_raw is not None:
            try:
                remaining = int(remaining_raw)
                reset_ts = int(reset_raw) if reset_raw else 0
                if remaining <= (2 if is_search else 20) and reset_ts > 0:
                    wait_s = max(reset_ts - time.time() + 2, 1)
                    print(f"  [rate-limit] remaining={remaining}, sleeping {wait_s:.1f}s", flush=True)
                    time.sleep(min(wait_s, 90))
            except ValueError:
                pass

    def get_json(self, path_or_url: str, params: dict[str, Any] | None = None, is_search: bool = False) -> Any:
        url = path_or_url if path_or_url.startswith("http") else f"{GITHUB_API}{path_or_url}"
        for attempt in range(5):
            if is_search:
                elapsed = time.time() - self.last_search_ts
                if elapsed < 2.2:
                    time.sleep(2.2 - elapsed)
                self.last_search_ts = time.time()

            try:
                resp = self.session.get(url, params=params, timeout=30)
            except requests.RequestException as exc:
                wait_s = 2 ** (attempt + 1)
                print(f"  [net-err] {exc}; retrying in {wait_s}s", flush=True)
                time.sleep(wait_s)
                continue

            if resp.status_code == 200:
                self._respect_rate_limit(resp, is_search)
                return resp.json()

            if resp.status_code in (403, 429):
                retry_after = resp.headers.get("Retry-After")
                reset_raw = resp.headers.get("X-RateLimit-Reset")
                if retry_after and retry_after.isdigit():
                    wait_s = int(retry_after) + 2
                elif reset_raw and reset_raw.isdigit() and resp.headers.get("X-RateLimit-Remaining") == "0":
                    wait_s = max(int(reset_raw) - int(time.time()) + 2, 5)
                else:
                    wait_s = min(2 ** (attempt + 2), 60)
                print(f"  [http {resp.status_code}] backing off {wait_s}s for {url}", flush=True)
                time.sleep(wait_s)
                continue

            if resp.status_code in (404, 422):
                return None

            if resp.status_code >= 500:
                wait_s = 2 ** (attempt + 1)
                print(f"  [http {resp.status_code}] retrying in {wait_s}s", flush=True)
                time.sleep(wait_s)
                continue

            print(f"  [http {resp.status_code}] {url}: {resp.text[:160]}", flush=True)
            return None

        return None

    def get_raw_text(self, url: str) -> str | None:
        for attempt in range(3):
            try:
                resp = self.session.get(url, timeout=30)
            except requests.RequestException:
                time.sleep(2 ** (attempt + 1))
                continue
            if resp.status_code == 200:
                return resp.text
            if resp.status_code == 404:
                return None
            if resp.status_code in (403, 429) or resp.status_code >= 500:
                time.sleep(2 ** (attempt + 1))
                continue
            return None
        return None


def classify_domain(name: str, description: str, topics: list[str]) -> str:
    text = f"{name} {description} {' '.join(topics)}".lower()
    scores = {
        "devops_security": 0,
        "data_ml": 0,
        "web_backend_api": 0,
        "cli_tool": 0,
    }
    kw = {
        "devops_security": [
            "security", "scanner", "scan", "vuln", "pentest", "audit", "crypt",
            "devops", "kubernetes", "k8s", "docker", "terraform", "ansible", "cloud",
            "infra", "deploy", "ci", "cd", "monitor", "observability", "metrics",
            "proxy", "firewall", "auth", "iam", "secrets", "sast", "dast", "cve",
            "compliance", "siem", "aws", "azure", "gcp",
        ],
        "data_ml": [
            "llm", "ai", "ml", "machine-learning", "deep-learning", "neural",
            "transformer", "embedding", "rag", "agent", "nlp", "vision", "torch",
            "pytorch", "tensorflow", "data", "dataframe", "etl", "pipeline",
            "analytics", "notebook", "science", "scientific", "bio", "dataset",
            "inference", "training", "langchain", "openai", "vector",
        ],
        "web_backend_api": [
            "fastapi", "django", "flask", "starlette", "tornado", "aiohttp",
            "api", "rest", "graphql", "web", "backend", "server", "microservice",
            "dashboard", "cms", "saas", "http", "asgi", "wsgi", "portal", "app",
            "platform", "service",
        ],
        "cli_tool": [
            "cli", "command-line", "terminal", "console", "shell", "typer",
            "click", "tui", "linter", "formatter", "converter", "generator",
            "downloader", "scraper", "crawler", "utility", "tool", "automation",
            "script",
        ],
    }
    for cat, words in kw.items():
        for w in words:
            if re.search(rf"\b{re.escape(w)}\b", text):
                scores[cat] += 1
    best_cat, best_score = max(scores.items(), key=lambda kv: kv[1])
    return best_cat if best_score > 0 else "library_framework"


def parse_lockfile_packages(lockfile_type: str, content: str) -> list[str]:
    try:
        data = tomllib.loads(content)
    except Exception:
        return []
    pkgs = data.get("package") or []
    if not isinstance(pkgs, list):
        return []
    names: set[str] = set()
    for pkg in pkgs:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if not name or not isinstance(name, str):
            continue
        source = pkg.get("source")
        if lockfile_type == "uv.lock" and isinstance(source, dict):
            if "virtual" in source or "editable" in source:
                continue
        names.add(normalize_pkg_name(name))
    return sorted(names)


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print(
            "ERROR: GITHUB_TOKEN environment variable is not set.",
            file=sys.stderr,
        )
        return 2

    client = GitHubClient(token)
    now_utc = datetime.now(timezone.utc)
    retrieved_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    cutoff_dt = now_utc - timedelta(days=RECENCY_DAYS)
    cutoff_date_str = cutoff_dt.strftime("%Y-%m-%d")

    funnel: dict[str, Any] = {
        "retrieved_at_utc": retrieved_at,
        "recency_cutoff_utc": cutoff_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "min_stars": MIN_STARS,
        "min_locked_packages": MIN_LOCKED_PACKAGES,
        "target_total": TARGET_TOTAL,
        "lockfile_targets": LOCKFILE_TARGETS,
        "search_hits_unique_repos": 0,
        "candidates_inspected": 0,
        "excluded_duplicate_owner": 0,
        "excluded_repo_flags_or_lang": 0,
        "excluded_low_stars": 0,
        "excluded_stale_push": 0,
        "excluded_missing_license": 0,
        "excluded_no_supported_lockfile": 0,
        "excluded_ecosystem_quota_full": 0,
        "excluded_missing_commit_sha": 0,
        "excluded_lockfile_unparseable": 0,
        "excluded_too_few_packages": 0,
        "kept_total": 0,
    }

    seen_repos: set[str] = set()
    used_owners: set[str] = set()
    selected: list[dict[str, Any]] = []
    repo_packages_map: dict[str, list[str]] = {}
    lockfile_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()

    def need_lockfile(lf: str) -> bool:
        return lockfile_counts[lf] < LOCKFILE_TARGETS[lf]

    def all_done() -> bool:
        return len(selected) >= TARGET_TOTAL

    def evaluate_repo(repo: dict[str, Any]) -> None:
        if all_done():
            return
        full_name = str(repo.get("full_name") or "").strip()
        if not full_name:
            return
        key = full_name.lower()
        if key in seen_repos:
            return
        seen_repos.add(key)
        funnel["search_hits_unique_repos"] += 1

        owner_login = full_name.split("/", 1)[0].lower()
        if owner_login in used_owners:
            funnel["excluded_duplicate_owner"] += 1
            return

        if (
            repo.get("private")
            or repo.get("fork")
            or repo.get("is_template")
            or repo.get("archived")
            or str(repo.get("language") or "").lower() != "python"
        ):
            funnel["excluded_repo_flags_or_lang"] += 1
            return

        stars = int(repo.get("stargazers_count") or 0)
        if stars < MIN_STARS:
            funnel["excluded_low_stars"] += 1
            return

        pushed_at = str(repo.get("pushed_at") or "").strip()
        try:
            pushed_dt = datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
        except ValueError:
            funnel["excluded_stale_push"] += 1
            return
        if pushed_dt < cutoff_dt:
            funnel["excluded_stale_push"] += 1
            return

        lic_obj = repo.get("license") or {}
        spdx = str(lic_obj.get("spdx_id") or "").strip()
        if spdx.upper() in BAD_LICENSES:
            funnel["excluded_missing_license"] += 1
            return

        funnel["candidates_inspected"] += 1
        default_branch = str(repo.get("default_branch") or "main").strip()
        entries = client.get_json(f"/repos/{full_name}/contents", params={"ref": default_branch})
        if not isinstance(entries, list):
            funnel["excluded_no_supported_lockfile"] += 1
            return

        root_map = {str(e.get("name", "")): str(e.get("type", "")) for e in entries}
        root_lower = {k.lower(): v for k, v in root_map.items()}

        found_locks = [lf for lf in LOCKFILE_ORDER if root_map.get(lf) == "file"]
        if not found_locks:
            funnel["excluded_no_supported_lockfile"] += 1
            return

        # Pick a lockfile whose ecosystem quota isn't full yet (prefer pdm > uv > poetry to balance)
        chosen_lock = next((lf for lf in found_locks if need_lockfile(lf)), None)
        if chosen_lock is None:
            funnel["excluded_ecosystem_quota_full"] += 1
            return

        commit_obj = client.get_json(f"/repos/{full_name}/commits/{default_branch}")
        commit_sha = str((commit_obj or {}).get("sha") or "").strip()
        if not SHA_RE.match(commit_sha):
            funnel["excluded_missing_commit_sha"] += 1
            return

        raw_url = f"https://raw.githubusercontent.com/{full_name}/{commit_sha}/{chosen_lock}"
        lock_text = client.get_raw_text(raw_url)
        if not lock_text:
            funnel["excluded_lockfile_unparseable"] += 1
            return

        locked_pkgs = parse_lockfile_packages(chosen_lock, lock_text)
        if len(locked_pkgs) < MIN_LOCKED_PACKAGES:
            funnel["excluded_too_few_packages"] += 1
            return

        has_tests = (root_lower.get("tests") == "dir") or (root_lower.get("test") == "dir")
        has_ci = False
        if root_lower.get(".github") == "dir":
            wf = client.get_json(f"/repos/{full_name}/contents/.github/workflows", params={"ref": default_branch})
            if isinstance(wf, list) and any(str(f.get("name", "")).endswith((".yml", ".yaml")) for f in wf):
                has_ci = True

        description = str(repo.get("description") or "")
        topics = [str(t) for t in (repo.get("topics") or [])]
        domain = classify_domain(full_name, description, topics)

        rec = {
            "repo_full_name": full_name,
            "html_url": str(repo.get("html_url") or f"https://github.com/{full_name}"),
            "default_branch": default_branch,
            "commit_sha": commit_sha,
            "lockfile_type": chosen_lock,
            "lockfile_path": chosen_lock,
            "locked_package_count": len(locked_pkgs),
            "stars": stars,
            "license": spdx,
            "has_ci": has_ci,
            "has_tests": has_tests,
            "domain_category": domain,
            "last_pushed_at": pushed_at,
            "retrieved_at_utc": retrieved_at,
        }
        selected.append(rec)
        used_owners.add(owner_login)
        repo_packages_map[full_name] = locked_pkgs
        lockfile_counts[chosen_lock] += 1
        domain_counts[domain] += 1
        print(
            f"  [KEEP {len(selected):02d}/{TARGET_TOTAL}] {full_name} "
            f"({chosen_lock}, {len(locked_pkgs)} pkgs, {stars}*, ci={has_ci}, tests={has_tests}, {domain})",
            flush=True,
        )

    # Pass 1: Repository search queries
    for terms, eco_hint in REPO_SEARCH_QUERIES:
        if all_done():
            break
        if eco_hint in LOCKFILE_TARGETS and not need_lockfile(f"{eco_hint}.lock"):
            continue
        q = f"{terms} language:python stars:>={MIN_STARS} archived:false fork:false pushed:>={cutoff_date_str}"
        print(f"\n=== Repo Search [{eco_hint}]: {q} ===", flush=True)
        for page in (1, 2):
            if all_done():
                break
            if eco_hint in LOCKFILE_TARGETS and not need_lockfile(f"{eco_hint}.lock"):
                break
            data = client.get_json(
                "/search/repositories",
                params={"q": q, "sort": "stars", "order": "desc", "per_page": 100, "page": page},
                is_search=True,
            )
            items = (data or {}).get("items") or []
            if not items:
                break
            print(f"  page {page}: {len(items)} repos", flush=True)
            for repo in items:
                if all_done():
                    break
                if eco_hint in LOCKFILE_TARGETS and not need_lockfile(f"{eco_hint}.lock"):
                    break
                evaluate_repo(repo)
            if len(items) < 100:
                break

    # Pass 2: Fallback via Code Search for any ecosystem still below target (e.g. pdm.lock)
    for lf in LOCKFILE_ORDER:
        if all_done() or not need_lockfile(lf):
            continue
        print(f"\n=== Code Search fallback for {lf} (need {LOCKFILE_TARGETS[lf] - lockfile_counts[lf]} more) ===", flush=True)
        for page in range(1, 5):
            if all_done() or not need_lockfile(lf):
                break
            data = client.get_json(
                "/search/code",
                params={"q": f"filename:{lf} size:>4000", "per_page": 50, "page": page},
                is_search=True,
            )
            items = (data or {}).get("items") or []
            if not items:
                break
            for item in items:
                if all_done() or not need_lockfile(lf):
                    break
                if str(item.get("path", "")).strip() != lf:
                    continue
                fn = str((item.get("repository") or {}).get("full_name", "")).strip()
                if not fn or fn.lower() in seen_repos:
                    continue
                repo = client.get_json(f"/repos/{fn}")
                if isinstance(repo, dict):
                    evaluate_repo(repo)
            if len(items) < 50:
                break

    # Write outputs
    selected.sort(key=lambda r: (r["lockfile_type"], -r["stars"], r["repo_full_name"].lower()))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    MANIFEST_JSON.write_text(json.dumps(selected, indent=2) + "\n", encoding="utf-8")
    with MANIFEST_CSV.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in selected:
            csv_row = dict(row)
            csv_row["has_ci"] = str(row["has_ci"]).lower()
            csv_row["has_tests"] = str(row["has_tests"]).lower()
            writer.writerow(csv_row)

    REPO_PACKAGES_CACHE.write_text(json.dumps(repo_packages_map, indent=2) + "\n", encoding="utf-8")

    funnel["kept_total"] = len(selected)
    funnel["lockfile_distribution"] = dict(lockfile_counts)
    funnel["domain_distribution"] = dict(domain_counts)
    funnel["has_ci_count"] = sum(1 for r in selected if r["has_ci"])
    funnel["has_tests_count"] = sum(1 for r in selected if r["has_tests"])
    funnel["has_both_ci_and_tests_count"] = sum(1 for r in selected if r["has_ci"] and r["has_tests"])
    FUNNEL_JSON.write_text(json.dumps(funnel, indent=2) + "\n", encoding="utf-8")

    print(f"\nWrote {len(selected)} repositories to {MANIFEST_JSON} and {MANIFEST_CSV}")
    print(f"Lockfile distribution: {dict(lockfile_counts)}")
    print(f"Domain distribution: {dict(domain_counts)}")
    print(f"CI: {funnel['has_ci_count']}/{len(selected)}, Tests: {funnel['has_tests_count']}/{len(selected)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
