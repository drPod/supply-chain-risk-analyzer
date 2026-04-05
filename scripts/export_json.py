#!/usr/bin/env python3
"""Export SQLite data to risk_data.json for the frontend and Jac backend."""

import json
import math
import os
import sqlite3
import sys

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "supply_chain.db")
OUT_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "risk_data.json")


def export_json():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # Load packages
    cur.execute(
        "SELECT name, version, weekly_downloads, dependent_count, "
        "risk_score, blast_radius, cve_count "
        "FROM packages ORDER BY risk_score DESC"
    )
    packages_raw = [dict(r) for r in cur.fetchall()]

    # Load vulnerabilities per package
    cur.execute("SELECT id, package_name, aliases, summary, severity, cvss_score, "
                "introduced_version, fixed_version, published_date FROM vulnerabilities")
    vulns_by_pkg: dict[str, list] = {}
    for row in cur.fetchall():
        r = dict(row)
        pkg = r.pop("package_name")
        if pkg not in vulns_by_pkg:
            vulns_by_pkg[pkg] = []
        vulns_by_pkg[pkg].append(r)

    # Load dependencies
    cur.execute("SELECT source_package, target_package FROM dependencies")
    deps_by_pkg: dict[str, list] = {}
    for row in cur.fetchall():
        src = row["source_package"]
        tgt = row["target_package"]
        if src not in deps_by_pkg:
            deps_by_pkg[src] = []
        deps_by_pkg[src].append(tgt)

    # Load scenarios
    cur.execute("SELECT * FROM attack_scenarios ORDER BY year")
    scenarios = []
    for row in cur.fetchall():
        s = dict(row)
        for field in ("affected_packages", "timeline", "blast_radius_snapshot", "cascade_data"):
            if isinstance(s.get(field), str):
                try:
                    s[field] = json.loads(s[field])
                except json.JSONDecodeError:
                    pass
        scenarios.append(s)

    conn.close()

    # Build enriched packages list
    packages = []
    for pkg in packages_raw:
        name = pkg["name"]
        packages.append({
            "name": name,
            "version": pkg.get("version", ""),
            "weekly_downloads": pkg["weekly_downloads"],
            "dependent_count": pkg["dependent_count"],
            "risk_score": pkg["risk_score"],
            "blast_radius": pkg["blast_radius"],
            "cve_count": pkg["cve_count"],
            "vulnerabilities": vulns_by_pkg.get(name, [])[:10],  # cap at 10 per package
            "dependencies": deps_by_pkg.get(name, []),
        })

    # Build 3d-force-graph format
    pkg_names = {p["name"] for p in packages}
    nodes = []
    links = []

    for pkg in packages:
        downloads = pkg["weekly_downloads"]
        val = max(1, math.log10(downloads + 1) * 2)
        nodes.append({
            "id": pkg["name"],
            "name": pkg["name"],
            "val": round(val, 2),
            "downloads": downloads,
            "dependent_count": pkg["dependent_count"],
            "risk_score": pkg["risk_score"],
            "cve_count": pkg["cve_count"],
        })
        for dep in pkg["dependencies"]:
            if dep in pkg_names:
                links.append({
                    "source": pkg["name"],
                    "target": dep,
                })

    graph = {"nodes": nodes, "links": links}

    output = {
        "packages": packages,
        "graph": graph,
        "scenarios": scenarios,
    }

    with open(OUT_PATH, "w") as f:
        json.dump(output, f, indent=2)

    size_mb = os.path.getsize(OUT_PATH) / (1024 * 1024)
    print(f"Exported to {OUT_PATH}")
    print(f"  Size: {size_mb:.1f} MB")
    print(f"  Packages: {len(packages)}")
    print(f"  Graph nodes: {len(nodes)}")
    print(f"  Graph links: {len(links)}")
    print(f"  Scenarios: {len(scenarios)}")
    print(f"  Packages with CVEs: {sum(1 for p in packages if p['cve_count'] > 0)}")


def main():
    if not os.path.exists(DB_PATH):
        print(f"ERROR: Database not found at {DB_PATH}. Run init_db.py first.", file=sys.stderr)
        sys.exit(1)
    export_json()


if __name__ == "__main__":
    main()
