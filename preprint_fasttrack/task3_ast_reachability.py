#!/usr/bin/env python3
"""Phase 3 Fast-Track Task 3: Module-Import Reachability (C_mod) via Python AST (RQ1 & RQ2).

Designed to run INSIDE the offline Docker sandbox (`sca-phase2-sandbox:latest`)
using only Python 3.12 stdlib (`ast`, `json`, `csv`, `pathlib`).

For each of the 31 alerted repositories under /workspace/repos/<slug>/:
  1. Walks all .py files (skipping .git, .venv, venv, __pycache__, build, dist, node_modules).
  2. Parses each file with `ast.parse` and extracts:
       - `import X` / `import X.Y`
       - `from X.Y import Z` (absolute imports, level == 0)
       - string-literal `importlib.import_module("X.Y")` and `__import__("X.Y")`
  3. Separates production/source .py files from test .py files.
  4. Maps each of the 55 unique PyPI packages in baseline_alerts.json to its verified
     Python import module name(s) (handling non-obvious mappings like pillow->PIL,
     dnspython->dns, pyjwt->jwt, pyopenssl->OpenSSL, gitpython->git, protobuf->google.protobuf,
     jaraco-context->jaraco.context, python-multipart->multipart/python_multipart, etc.).
  5. Cross-joins with Task 2 hop-depth results (if present) to classify alerts into:
       - Imported (C_mod reachable): direct vs transitive
       - Never imported (C_mod unreachable): dead direct dependency vs transitive-only (not directly imported)

Outputs:
  - data/phase3_fasttrack/task3_cmod_reachability.json
  - data/phase3_fasttrack/task3_cmod_reachability.csv
  - data/phase3_fasttrack/task3_summary.json
"""

from __future__ import annotations

import ast
import csv
import json
import os
import re
import warnings
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

warnings.filterwarnings("ignore", category=SyntaxWarning)

ROOT = Path(__file__).resolve().parents[1]
ALERTS_PATH = ROOT / "data" / "phase2_scans" / "baseline_alerts.json"
TASK2_PATH = ROOT / "preprint_fasttrack" / "task2_hop_depth.json"
REPOS_DIR = ROOT / "repos"
OUT_DIR = ROOT / "preprint_fasttrack"

PEP503_RE = re.compile(r"[-_.]+")

# Verified PyPI distribution name (PEP 503 normalized) -> canonical import module prefixes.
# Prefix matching checks exact match or dotted prefix (e.g. "google.protobuf" matches
# "google.protobuf" and "google.protobuf.message", but NOT "google.auth").
PACKAGE_TO_MODULES: dict[str, list[str]] = {
    "aiohttp": ["aiohttp"],
    "anyio": ["anyio"],
    "authlib": ["authlib"],
    "black": ["black", "blib2to3"],
    "brotli": ["brotli"],
    "certifi": ["certifi"],
    "cryptography": ["cryptography"],
    "datamodel-code-generator": ["datamodel_code_generator"],
    "django": ["django"],
    "dnspython": ["dns"],
    "docling": ["docling"],
    "docling-core": ["docling_core"],
    "dulwich": ["dulwich"],
    "fastapi": ["fastapi"],
    "filelock": ["filelock"],
    "fsspec": ["fsspec"],
    "gitpython": ["git"],
    "granian": ["granian"],
    "h11": ["h11"],
    "jaraco-context": ["jaraco.context"],
    "jinja2": ["jinja2"],
    "joserfc": ["joserfc"],
    "lxml": ["lxml"],
    "markdown": ["markdown"],
    "mcp": ["mcp"],
    "mitmproxy": ["mitmproxy"],
    "msgpack": ["msgpack"],
    "nicegui": ["nicegui"],
    "orjson": ["orjson"],
    "pillow": ["PIL"],
    "poetry": ["poetry"],
    "protobuf": ["google.protobuf"],
    "pyarrow": ["pyarrow"],
    "pyasn1": ["pyasn1"],
    "pyjwt": ["jwt"],
    "pyopenssl": ["OpenSSL"],
    "pypdf": ["pypdf"],
    "python-engineio": ["engineio"],
    "python-multipart": ["multipart", "python_multipart"],
    "python-socketio": ["socketio"],
    "semver": ["semver"],
    "setuptools": ["setuptools", "pkg_resources"],
    "simpleeval": ["simpleeval"],
    "soupsieve": ["soupsieve"],
    "sqlparse": ["sqlparse"],
    "starlette": ["starlette"],
    "svglib": ["svglib"],
    "torch": ["torch"],
    "tornado": ["tornado"],
    "transformers": ["transformers"],
    "twisted": ["twisted"],
    "ujson": ["ujson"],
    "urllib3": ["urllib3"],
    "virtualenv": ["virtualenv"],
    "yt-dlp": ["yt_dlp"],
}

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    "build",
    "dist",
    "site-packages",
}


def norm_name(name: str) -> str:
    return PEP503_RE.sub("-", name).lower().strip()


def is_test_path(rel_path: Path) -> bool:
    parts = [p.lower() for p in rel_path.parts]
    if any(p in ("tests", "test", "testing") for p in parts[:-1]):
        return True
    fname = parts[-1]
    if fname.startswith("test_") or fname.endswith("_test.py") or fname == "conftest.py":
        return True
    return False


def extract_imports_from_source(source: str) -> set[str]:
    """Parse Python source with ast and return all imported module paths."""
    tree = ast.parse(source)
    imported: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name:
                    imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                imported.add(node.module)
                for alias in node.names:
                    if alias.name and alias.name != "*":
                        imported.add(f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Call):
            # Detect importlib.import_module("pkg.mod") or __import__("pkg.mod")
            func_name = None
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                func_name = "__import__"
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                func_name = "import_module"
            if func_name and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    mod = arg0.value.strip()
                    if mod and not mod.startswith("."):
                        imported.add(mod)

    return imported


def module_matches(imported_paths: set[str], target_prefixes: list[str]) -> list[str]:
    """Return sorted list of matching imported module paths for any target prefix."""
    hits: set[str] = set()
    for imp in imported_paths:
        for pref in target_prefixes:
            if imp == pref or imp.startswith(pref + "."):
                hits.add(imp)
    return sorted(hits)


def scan_repo(repo_dir: Path) -> dict:
    py_files_total = 0
    py_files_prod = 0
    py_files_test = 0
    syntax_errors = 0
    decode_errors = 0

    all_imports: set[str] = set()
    prod_imports: set[str] = set()
    test_imports: set[str] = set()
    import_files_by_mod: dict[str, set[str]] = {}

    if not repo_dir.exists():
        return {
            "exists": False,
            "py_files_total": 0,
            "py_files_prod": 0,
            "py_files_test": 0,
            "syntax_errors": 0,
            "decode_errors": 0,
            "all_imports": set(),
            "prod_imports": set(),
            "test_imports": set(),
            "import_files_by_mod": {},
        }

    for dirpath, dirnames, filenames in os.walk(repo_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            if not fname.endswith(".py"):
                continue
            path = Path(dirpath) / fname
            rel = path.relative_to(repo_dir)
            py_files_total += 1
            is_test = is_test_path(rel)
            if is_test:
                py_files_test += 1
            else:
                py_files_prod += 1

            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                try:
                    text = path.read_text(encoding="latin-1")
                except Exception:
                    decode_errors += 1
                    continue
            except Exception:
                decode_errors += 1
                continue

            try:
                imps = extract_imports_from_source(text)
            except SyntaxError:
                syntax_errors += 1
                continue
            except Exception:
                syntax_errors += 1
                continue

            rel_str = rel.as_posix()
            all_imports.update(imps)
            if is_test:
                test_imports.update(imps)
            else:
                prod_imports.update(imps)
            for m in imps:
                import_files_by_mod.setdefault(m, set()).add(rel_str)

    return {
        "exists": True,
        "py_files_total": py_files_total,
        "py_files_prod": py_files_prod,
        "py_files_test": py_files_test,
        "syntax_errors": syntax_errors,
        "decode_errors": decode_errors,
        "all_imports": all_imports,
        "prod_imports": prod_imports,
        "test_imports": test_imports,
        "import_files_by_mod": import_files_by_mod,
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    alerts = json.loads(ALERTS_PATH.read_text(encoding="utf-8"))

    # Load Task 2 hop depth if available
    hop_lookup: dict[tuple[str, str, str, str], dict] = {}
    if TASK2_PATH.exists():
        for r in json.loads(TASK2_PATH.read_text(encoding="utf-8")):
            key = (r["repo_full_name"], r["package_name"], r["package_version"], r["canonical_osv_id"])
            hop_lookup[key] = r

    alerted_repos = sorted({a["repo_full_name"] for a in alerts})
    repo_scans: dict[str, dict] = {}
    repo_stats: list[dict] = []

    for rname in alerted_repos:
        slug = rname.replace("/", "__")
        res = scan_repo(REPOS_DIR / slug)
        repo_scans[rname] = res
        repo_stats.append(
            {
                "repo_full_name": rname,
                "exists": res["exists"],
                "py_files_total": res["py_files_total"],
                "py_files_prod": res["py_files_prod"],
                "py_files_test": res["py_files_test"],
                "syntax_errors": res["syntax_errors"],
                "unique_import_paths": len(res["all_imports"]),
            }
        )

    rows: list[dict] = []
    cmod_all_cnt: Counter[str] = Counter()
    cmod_prod_cnt: Counter[str] = Counter()
    cross_cnt: Counter[str] = Counter()
    hop_cmod: dict[str, Counter[str]] = {}
    pkg_cmod: dict[str, Counter[str]] = {}
    sev_cmod: dict[str, Counter[str]] = {}

    for a in alerts:
        rname = a["repo_full_name"]
        pkg = a["package_name"]
        pkg_norm = norm_name(pkg)
        prefixes = PACKAGE_TO_MODULES.get(pkg_norm, [pkg_norm.replace("-", "_")])

        scan = repo_scans[rname]
        all_hits = module_matches(scan["all_imports"], prefixes)
        prod_hits = module_matches(scan["prod_imports"], prefixes)
        test_hits = module_matches(scan["test_imports"], prefixes)

        imported_any = len(all_hits) > 0
        imported_prod = len(prod_hits) > 0
        imported_test_only = imported_any and not imported_prod

        cmod_status = "imported" if imported_any else "not_imported"
        cmod_prod_status = (
            "imported_in_prod"
            if imported_prod
            else ("imported_in_tests_only" if imported_test_only else "not_imported")
        )

        # Cross-join hop depth
        hrec = hop_lookup.get((rname, pkg, a["package_version"], a["canonical_osv_id"]), {})
        dep_class = hrec.get("dependency_class", "unknown")
        hop_depth = hrec.get("hop_depth")
        hop_bucket = hrec.get("hop_bucket", "unknown")

        if imported_any:
            attenuation_cat = f"imported_{dep_class}"
        else:
            if dep_class == "direct":
                attenuation_cat = "dead_direct_dependency"
            elif dep_class == "transitive":
                attenuation_cat = "transitive_only_not_imported"
            else:
                attenuation_cat = "not_imported_unknown_hop"

        cmod_all_cnt[cmod_status] += 1
        cmod_prod_cnt[cmod_prod_status] += 1
        cross_cnt[attenuation_cat] += 1
        hop_cmod.setdefault(hop_bucket, Counter())[cmod_status] += 1
        pkg_cmod.setdefault(pkg_norm, Counter())[cmod_status] += 1
        sev_cmod.setdefault(a["severity"], Counter())[cmod_status] += 1

        # Collect up to 5 sample files where imported
        sample_files: set[str] = set()
        for h in all_hits:
            sample_files.update(scan["import_files_by_mod"].get(h, ()))

        rows.append(
            {
                "repo_full_name": rname,
                "lockfile_type": a["lockfile_type"],
                "package_name": pkg,
                "package_version": a["package_version"],
                "canonical_osv_id": a["canonical_osv_id"],
                "cve_id": a.get("cve_id"),
                "severity": a["severity"],
                "hop_depth": hop_depth,
                "hop_bucket": hop_bucket,
                "dependency_class": dep_class,
                "target_module_prefixes": prefixes,
                "cmod_imported_any": imported_any,
                "cmod_imported_prod": imported_prod,
                "cmod_imported_test_only": imported_test_only,
                "cmod_status": cmod_status,
                "cmod_prod_status": cmod_prod_status,
                "attenuation_category": attenuation_cat,
                "matched_import_paths": all_hits[:10],
                "sample_importing_files": sorted(sample_files)[:5],
            }
        )

    n = len(rows)
    total_py = sum(r["py_files_total"] for r in repo_stats)
    total_syntax_err = sum(r["syntax_errors"] for r in repo_stats)

    # Top packages by alert count with C_mod breakdown
    top_pkgs = sorted(
        (
            {
                "package": p,
                "total_alerts": c["imported"] + c["not_imported"],
                "imported": c["imported"],
                "not_imported": c["not_imported"],
                "imported_pct": round(100.0 * c["imported"] / (c["imported"] + c["not_imported"]), 2),
            }
            for p, c in pkg_cmod.items()
        ),
        key=lambda x: (-x["total_alerts"], x["package"]),
    )

    hop_table = {}
    for hb in ("1", "2", "3", "4", "5+", "unresolved"):
        c = hop_cmod.get(hb, Counter())
        tot = c["imported"] + c["not_imported"]
        if tot > 0:
            hop_table[hb] = {
                "total_alerts": tot,
                "imported": c["imported"],
                "not_imported": c["not_imported"],
                "imported_pct": round(100.0 * c["imported"] / tot, 2),
                "pruned_pct": round(100.0 * c["not_imported"] / tot, 2),
            }

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repos_scanned": len(repo_stats),
        "repos_present": sum(1 for r in repo_stats if r["exists"]),
        "total_py_files_scanned": total_py,
        "total_py_syntax_errors": total_syntax_err,
        "total_alerts": n,
        "cmod_overall_counts": dict(cmod_all_cnt),
        "cmod_overall_pct": {k: round(100.0 * v / n, 2) for k, v in cmod_all_cnt.items()},
        "cmod_prod_vs_test_counts": dict(cmod_prod_cnt),
        "cmod_prod_vs_test_pct": {k: round(100.0 * v / n, 2) for k, v in cmod_prod_cnt.items()},
        "attenuation_category_counts": dict(cross_cnt),
        "attenuation_category_pct": {k: round(100.0 * v / n, 2) for k, v in cross_cnt.items()},
        "cmod_by_hop_bucket": hop_table,
        "cmod_by_severity": {
            s: {
                "total": c["imported"] + c["not_imported"],
                "imported": c["imported"],
                "not_imported": c["not_imported"],
                "imported_pct": round(100.0 * c["imported"] / (c["imported"] + c["not_imported"]), 2),
            }
            for s, c in sorted(sev_cmod.items())
        },
        "top_15_packages_by_alerts": top_pkgs[:15],
        "repo_scan_stats": repo_stats,
    }

    (OUT_DIR / "task3_cmod_reachability.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "task3_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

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
        "cmod_imported_any",
        "cmod_imported_prod",
        "cmod_imported_test_only",
        "cmod_status",
        "cmod_prod_status",
        "attenuation_category",
    ]
    with (OUT_DIR / "task3_cmod_reachability.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=csv_fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in csv_fields})

    # Print compact summary without huge repo_scan_stats list
    print_summary = {k: v for k, v in summary.items() if k != "repo_scan_stats"}
    print(json.dumps(print_summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
