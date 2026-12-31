#!/usr/bin/env python3
"""Phase 3 Fast-Track Task 2: Direct (1-hop) vs. Transitive (2+ hops) Breakdown (RQ2).

For each of the 31 alerted repositories:
  1. Extracts direct (1-hop) dependencies from the pinned repo's pyproject.toml
     (and uv.lock virtual/editable root if present), separating runtime direct
     dependencies from dev/optional direct dependencies.
  2. Parses the pinned lock file (poetry.lock, uv.lock, or pdm.lock) to build
     the exact directed package dependency graph.
  3. Runs BFS from direct dependencies (hop = 1) to assign shortest hop depth
     (1, 2, 3, 4, ...) to every alerted package in baseline_alerts.json.

Outputs:
  - data/phase3_fasttrack/task2_hop_depth.json
  - data/phase3_fasttrack/task2_hop_depth.csv
  - data/phase3_fasttrack/task2_summary.json
"""

from __future__ import annotations

import csv
import json
import re
import tomllib
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALERTS_PATH = ROOT / "data" / "phase2_scans" / "baseline_alerts.json"
LOCKFILES_DIR = ROOT / "data" / "phase2_sboms" / "lockfiles"
REPOS_DIR = ROOT / "repos"
OUT_DIR = ROOT / "preprint_fasttrack"

PEP503_RE = re.compile(r"[-_.]+")
DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def norm_name(name: str) -> str:
    return PEP503_RE.sub("-", name).lower().strip()


def extract_dep_name(spec: str) -> str | None:
    m = DEP_NAME_RE.match(str(spec))
    if not m:
        return None
    n = norm_name(m.group(1))
    return None if n == "python" else n


def parse_pyproject_direct_deps(repo_dir: Path) -> tuple[set[str], set[str], set[str]]:
    """Return (runtime_direct, dev_or_opt_direct, project_self_names) from pyproject.toml."""
    runtime: set[str] = set()
    dev_opt: set[str] = set()
    self_names: set[str] = set()

    # Check root pyproject.toml; also check workspace member pyproject.toml files if declared
    root_pp = repo_dir / "pyproject.toml"
    pp_files: list[Path] = []
    if root_pp.exists():
        pp_files.append(root_pp)

    # Parse root first to see if it declares uv/pdm/poetry workspace members
    for pp in list(pp_files):
        try:
            data = tomllib.loads(pp.read_text(encoding="utf-8"))
        except Exception:
            continue

        proj = data.get("project") or {}
        if isinstance(proj, dict):
            if proj.get("name"):
                self_names.add(norm_name(str(proj["name"])))
            for spec in proj.get("dependencies") or []:
                n = extract_dep_name(spec)
                if n:
                    runtime.add(n)
            for _extra, specs in (proj.get("optional-dependencies") or {}).items():
                if isinstance(specs, list):
                    for spec in specs:
                        n = extract_dep_name(spec)
                        if n:
                            dev_opt.add(n)

        # PEP 735 dependency-groups
        for _grp, items in (data.get("dependency-groups") or {}).items():
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, str):
                        n = extract_dep_name(item)
                        if n:
                            dev_opt.add(n)

        tool = data.get("tool") or {}
        if isinstance(tool, dict):
            # Poetry
            poetry = tool.get("poetry") or {}
            if isinstance(poetry, dict):
                if poetry.get("name"):
                    self_names.add(norm_name(str(poetry["name"])))
                for k in (poetry.get("dependencies") or {}).keys():
                    n = extract_dep_name(k)
                    if n:
                        runtime.add(n)
                for k in (poetry.get("dev-dependencies") or {}).keys():
                    n = extract_dep_name(k)
                    if n:
                        dev_opt.add(n)
                for _gname, gval in (poetry.get("group") or {}).items():
                    if isinstance(gval, dict):
                        for k in (gval.get("dependencies") or {}).keys():
                            n = extract_dep_name(k)
                            if n:
                                dev_opt.add(n)

            # PDM
            pdm = tool.get("pdm") or {}
            if isinstance(pdm, dict):
                for _gname, specs in (pdm.get("dev-dependencies") or {}).items():
                    if isinstance(specs, list):
                        for spec in specs:
                            n = extract_dep_name(spec)
                            if n:
                                dev_opt.add(n)

            # UV
            uv = tool.get("uv") or {}
            if isinstance(uv, dict):
                for spec in uv.get("dev-dependencies") or []:
                    n = extract_dep_name(spec)
                    if n:
                        dev_opt.add(n)
                ws = uv.get("workspace") or {}
                if isinstance(ws, dict):
                    for pat in ws.get("members") or []:
                        for mdir in repo_dir.glob(str(pat)):
                            mpp = mdir / "pyproject.toml"
                            if mpp.exists() and mpp not in pp_files:
                                pp_files.append(mpp)

    # Parse any discovered workspace member pyproject.toml files
    for pp in pp_files[1:]:
        try:
            data = tomllib.loads(pp.read_text(encoding="utf-8"))
        except Exception:
            continue
        proj = data.get("project") or {}
        if isinstance(proj, dict):
            if proj.get("name"):
                self_names.add(norm_name(str(proj["name"])))
            for spec in proj.get("dependencies") or []:
                n = extract_dep_name(spec)
                if n:
                    runtime.add(n)
            for _extra, specs in (proj.get("optional-dependencies") or {}).items():
                if isinstance(specs, list):
                    for spec in specs:
                        n = extract_dep_name(spec)
                        if n:
                            dev_opt.add(n)

    # Remove self references
    runtime -= self_names
    dev_opt -= self_names
    return runtime, dev_opt, self_names


def parse_lockfile_graph(
    lock_path: Path, lockfile_type: str
) -> tuple[dict[str, set[str]], set[str], set[str], set[str]]:
    """Return (adj, uv_root_runtime, uv_root_dev_opt, self_names) from lockfile."""
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    packages = data.get("package") or []

    adj: dict[str, set[str]] = {}
    uv_rt: set[str] = set()
    uv_dev: set[str] = set()
    self_names: set[str] = set()

    if lockfile_type == "poetry.lock":
        for pkg in packages:
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            src = norm_name(str(pkg["name"]))
            adj.setdefault(src, set())
            deps = pkg.get("dependencies") or {}
            if isinstance(deps, dict):
                for dname in deps.keys():
                    dn = extract_dep_name(dname)
                    if dn and dn != src:
                        adj[src].add(dn)
            extras = pkg.get("extras") or {}
            if isinstance(extras, dict):
                for specs in extras.values():
                    if isinstance(specs, list):
                        for spec in specs:
                            dn = extract_dep_name(spec)
                            if dn and dn != src:
                                adj[src].add(dn)

    elif lockfile_type == "pdm.lock":
        for pkg in packages:
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            src = norm_name(str(pkg["name"]))
            adj.setdefault(src, set())
            for spec in pkg.get("dependencies") or []:
                dn = extract_dep_name(spec)
                if dn and dn != src:
                    adj[src].add(dn)

    elif lockfile_type == "uv.lock":
        for pkg in packages:
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            src = norm_name(str(pkg["name"]))
            source_meta = pkg.get("source") or {}
            is_local_root = isinstance(source_meta, dict) and (
                "virtual" in source_meta or "editable" in source_meta
            )
            if is_local_root:
                self_names.add(src)
                for dep in pkg.get("dependencies") or []:
                    if isinstance(dep, dict) and dep.get("name"):
                        uv_rt.add(norm_name(str(dep["name"])))
                for grp_deps in (pkg.get("optional-dependencies") or {}).values():
                    if isinstance(grp_deps, list):
                        for dep in grp_deps:
                            if isinstance(dep, dict) and dep.get("name"):
                                uv_dev.add(norm_name(str(dep["name"])))
                for grp_deps in (pkg.get("dev-dependencies") or {}).values():
                    if isinstance(grp_deps, list):
                        for dep in grp_deps:
                            if isinstance(dep, dict) and dep.get("name"):
                                uv_dev.add(norm_name(str(dep["name"])))
                continue

            adj.setdefault(src, set())
            for dep in pkg.get("dependencies") or []:
                if isinstance(dep, dict) and dep.get("name"):
                    dn = norm_name(str(dep["name"]))
                    if dn != src:
                        adj[src].add(dn)
            for grp_deps in (pkg.get("optional-dependencies") or {}).values():
                if isinstance(grp_deps, list):
                    for dep in grp_deps:
                        if isinstance(dep, dict) and dep.get("name"):
                            dn = norm_name(str(dep["name"]))
                            if dn != src:
                                adj[src].add(dn)

    uv_rt -= self_names
    uv_dev -= self_names
    return adj, uv_rt, uv_dev, self_names


def bfs_hops(adj: dict[str, set[str]], roots: set[str]) -> dict[str, int]:
    dist: dict[str, int] = {}
    q: deque[str] = deque()
    for r in sorted(roots):
        if r not in dist:
            dist[r] = 1
            q.append(r)
    while q:
        u = q.popleft()
        du = dist[u]
        for v in adj.get(u, ()):
            if v not in dist:
                dist[v] = du + 1
                q.append(v)
    return dist


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    alerts = json.loads(ALERTS_PATH.read_text(encoding="utf-8"))

    # Group by repo
    repos_info: dict[str, str] = {}
    for a in alerts:
        repos_info[a["repo_full_name"]] = a["lockfile_type"]

    repo_graphs: dict[str, dict] = {}
    for repo_name, lockfile_type in sorted(repos_info.items()):
        slug = repo_name.replace("/", "__")
        repo_dir = REPOS_DIR / slug
        lock_path = LOCKFILES_DIR / slug / lockfile_type
        if not lock_path.exists():
            lock_path = repo_dir / lockfile_type

        rt_direct, dev_direct, pp_self = parse_pyproject_direct_deps(repo_dir)
        adj, uv_rt, uv_dev, uv_self = parse_lockfile_graph(lock_path, lockfile_type)

        all_self = pp_self | uv_self
        rt_direct = (rt_direct | uv_rt) - all_self
        dev_direct = (dev_direct | uv_dev) - all_self
        all_direct = rt_direct | dev_direct

        # BFS from all direct deps
        dist_all = bfs_hops(adj, all_direct)
        dist_rt = bfs_hops(adj, rt_direct)

        # Fallback: in-degree-0 nodes in lockfile graph for any disconnected components
        all_nodes = set(adj.keys())
        in_deg: Counter[str] = Counter()
        for u, nbrs in adj.items():
            for v in nbrs:
                if v in all_nodes:
                    in_deg[v] += 1
        lock_roots = {n for n in all_nodes if in_deg[n] == 0}
        dist_fallback = bfs_hops(adj, lock_roots)

        repo_graphs[repo_name] = {
            "lockfile_type": lockfile_type,
            "runtime_direct_count": len(rt_direct),
            "dev_or_opt_direct_count": len(dev_direct - rt_direct),
            "total_direct_count": len(all_direct),
            "locked_nodes_count": len(all_nodes),
            "rt_direct": rt_direct,
            "dev_direct": dev_direct,
            "all_direct": all_direct,
            "dist_all": dist_all,
            "dist_rt": dist_rt,
            "dist_fallback": dist_fallback,
        }

    enriched: list[dict] = []
    hop_counter: Counter[str] = Counter()
    dep_type_counter: Counter[str] = Counter()
    direct_scope_counter: Counter[str] = Counter()
    source_counter: Counter[str] = Counter()
    by_lockfile: dict[str, Counter[str]] = {}

    for a in alerts:
        repo_name = a["repo_full_name"]
        pkg_norm = norm_name(a["package_name"])
        rg = repo_graphs[repo_name]

        hop = rg["dist_all"].get(pkg_norm)
        hop_source = "pyproject_bfs"
        if hop is None:
            hop = rg["dist_fallback"].get(pkg_norm)
            hop_source = "lockfile_root_fallback" if hop is not None else "unresolved"

        if hop == 1:
            dep_class = "direct"
            if pkg_norm in rg["rt_direct"]:
                direct_scope = "direct_runtime"
            elif pkg_norm in rg["dev_direct"]:
                direct_scope = "direct_dev_or_optional"
            else:
                direct_scope = "direct_fallback_root"
        elif hop is not None and hop >= 2:
            dep_class = "transitive"
            direct_scope = "transitive"
        else:
            dep_class = "unresolved"
            direct_scope = "unresolved"

        hop_bucket = f"{hop}" if (hop is not None and hop <= 4) else ("5+" if hop is not None else "unresolved")

        hop_counter[hop_bucket] += 1
        dep_type_counter[dep_class] += 1
        direct_scope_counter[direct_scope] += 1
        source_counter[hop_source] += 1
        by_lockfile.setdefault(a["lockfile_type"], Counter())[dep_class] += 1

        enriched.append(
            {
                "repo_full_name": repo_name,
                "lockfile_type": a["lockfile_type"],
                "package_name": a["package_name"],
                "package_version": a["package_version"],
                "canonical_osv_id": a["canonical_osv_id"],
                "cve_id": a.get("cve_id"),
                "severity": a["severity"],
                "hop_depth": hop,
                "hop_bucket": hop_bucket,
                "dependency_class": dep_class,
                "direct_scope": direct_scope,
                "hop_source": hop_source,
                "runtime_hop_depth": rg["dist_rt"].get(pkg_norm),
            }
        )

    n = len(enriched)
    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_alerts": n,
        "dependency_class_counts": dict(dep_type_counter),
        "dependency_class_pct": {k: round(100.0 * v / n, 2) for k, v in dep_type_counter.items()},
        "direct_scope_counts": dict(direct_scope_counter),
        "direct_scope_pct": {k: round(100.0 * v / n, 2) for k, v in direct_scope_counter.items()},
        "hop_bucket_counts": {k: hop_counter.get(k, 0) for k in ("1", "2", "3", "4", "5+", "unresolved")},
        "hop_bucket_pct": {
            k: round(100.0 * hop_counter.get(k, 0) / n, 2) for k in ("1", "2", "3", "4", "5+", "unresolved")
        },
        "hop_source_counts": dict(source_counter),
        "by_lockfile_type": {lt: dict(cnt) for lt, cnt in sorted(by_lockfile.items())},
    }

    (OUT_DIR / "task2_hop_depth.json").write_text(json.dumps(enriched, indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "task2_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    csv_fields = [
        "repo_full_name",
        "lockfile_type",
        "package_name",
        "package_version",
        "canonical_osv_id",
        "cve_id",
        "severity",
        "hop_depth",
        "hop_bucket",
        "dependency_class",
        "direct_scope",
        "hop_source",
        "runtime_hop_depth",
    ]
    with (OUT_DIR / "task2_hop_depth.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=csv_fields)
        w.writeheader()
        w.writerows(enriched)

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
