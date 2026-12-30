#!/usr/bin/env python3
"""Convert a pinned pdm.lock file into a deterministic CycloneDX 1.5 JSON SBOM.

Runs inside the offline Docker sandbox using only Python 3.12 stdlib (tomllib).
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

PEP503_RE = re.compile(r"[-_.]+")
DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def norm_name(name: str) -> str:
    return PEP503_RE.sub("-", name).lower().strip()


def convert_pdm_lock(lock_path: Path, out_path: Path, repo_name: str) -> int:
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    packages = data.get("package") or []

    root_ref = f"app:{repo_name}"
    comp_by_key: dict[tuple[str, str], dict] = {}
    refs_by_norm: dict[str, list[str]] = {}
    raw_deps_by_ref: dict[str, list[str]] = {}

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("version") or "").strip()
        if not name or not version:
            continue

        norm = norm_name(name)
        purl = f"pkg:pypi/{norm}@{version}"
        key = (norm, version)
        if key not in comp_by_key:
            comp = {
                "bom-ref": purl,
                "type": "library",
                "name": name,
                "version": version,
                "purl": purl,
            }
            summary = str(pkg.get("summary") or "").strip()
            if summary:
                comp["description"] = summary
            comp_by_key[key] = comp
            refs_by_norm.setdefault(norm, []).append(purl)

        dep_names: list[str] = []
        for dep_spec in pkg.get("dependencies") or []:
            m = DEP_NAME_RE.match(str(dep_spec))
            if m:
                dep_names.append(norm_name(m.group(1)))
        raw_deps_by_ref.setdefault(purl, []).extend(dep_names)

    components = [comp_by_key[k] for k in sorted(comp_by_key)]

    dependencies = [
        {
            "ref": root_ref,
            "dependsOn": sorted({c["bom-ref"] for c in components}),
        }
    ]
    for comp in components:
        ref = comp["bom-ref"]
        dep_refs: set[str] = set()
        for dn in raw_deps_by_ref.get(ref, []):
            for target_ref in refs_by_norm.get(dn, []):
                if target_ref != ref:
                    dep_refs.add(target_ref)
        dependencies.append({"ref": ref, "dependsOn": sorted(dep_refs)})

    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{repo_name}:pdm.lock')}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "phase2-curation",
                    "name": "pdm_to_cyclonedx",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "bom-ref": root_ref,
                "type": "application",
                "name": repo_name,
            },
        },
        "components": components,
        "dependencies": dependencies,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    return len(components)


def main() -> int:
    if len(sys.argv) != 4:
        print("Usage: pdm_to_cyclonedx.py <pdm.lock> <out.cdx.json> <repo_name>", file=sys.stderr)
        return 2
    count = convert_pdm_lock(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    print(f"Generated CycloneDX 1.5 SBOM with {count} components")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
