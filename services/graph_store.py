"""Process-local package graph.

Jac-scale's per-request ExecutionContext shares Memory but skips later
acommit()s once `_committed` is set, so Jac node graphs built over HTTP
do not reliably survive the next call. Keep the supply-chain dataset in
this module instead.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

_lock = threading.RLock()

# name -> package dict
_packages: dict[str, dict] = {}
# dependency -> list of dependents (reverse edges)
_reverse: dict[str, list[str]] = {}
_scenarios: list[dict] = []
_compromised: dict[str, int] = {}  # name -> depth


def _data_path() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "risk_data.json"


def _index_edges(packages: list[dict]) -> dict[str, list[str]]:
    reverse: dict[str, list[str]] = {}
    for item in packages:
        name = item.get("name") or ""
        deps = item.get("dependencies") or []
        for dep_info in deps:
            dep_name = dep_info if isinstance(dep_info, str) else dep_info.get("name", "")
            if not dep_name:
                continue
            reverse.setdefault(dep_name, []).append(name)
    return reverse


def _slim(item: dict) -> dict:
    deps = item.get("dependencies") or []
    norm_deps = []
    for dep_info in deps:
        if isinstance(dep_info, str):
            norm_deps.append({"name": dep_info, "version_constraint": "*", "is_direct": True})
        elif isinstance(dep_info, dict) and dep_info.get("name"):
            norm_deps.append(
                {
                    "name": dep_info["name"],
                    "version_constraint": dep_info.get("version_constraint", "*"),
                    "is_direct": dep_info.get("is_direct", True),
                }
            )
    return {
        "name": item.get("name", ""),
        "weekly_downloads": int(item.get("weekly_downloads") or 0),
        "maintainer_count": int(item.get("maintainer_count") or 1),
        "dependent_count": int(item.get("dependent_count") or 0),
        "risk_score": float(item.get("risk_score") or 0.0),
        "blast_radius": float(item.get("blast_radius") or 0.0),
        "cve_count": int(item.get("cve_count") or 0),
        "dependencies": norm_deps,
    }


def preload_from_disk() -> None:
    path = _data_path()
    if not path.is_file():
        return
    try:
        raw = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return
    packages = [_slim(p) for p in (raw.get("packages") or [])]
    scenarios = raw.get("scenarios") or []
    with _lock:
        global _packages, _reverse, _scenarios, _compromised
        _packages = {p["name"]: p for p in packages if p["name"]}
        _reverse = _index_edges(list(_packages.values()))
        _scenarios = list(scenarios)
        _compromised = {}


def store_build_graph(packages: list) -> dict:
    if not isinstance(packages, list):
        return {"success": False, "error": "packages must be a list"}
    slimmed = [_slim(p) for p in packages if isinstance(p, dict)]
    # Also materialize dependency-only names so infect/BFS can traverse them.
    names = {p["name"] for p in slimmed if p["name"]}
    extra = []
    for p in slimmed:
        for dep in p["dependencies"]:
            n = dep["name"]
            if n and n not in names:
                names.add(n)
                extra.append(_slim({"name": n}))
    slimmed.extend(extra)
    with _lock:
        global _packages, _reverse, _compromised
        _packages = {p["name"]: p for p in slimmed if p["name"]}
        _reverse = _index_edges(list(_packages.values()))
        _compromised = {}
        count = len(_packages)
    return {"success": True, "package_count": count}


def store_load_scenarios(scenarios: list) -> dict:
    if not isinstance(scenarios, list):
        return {"success": False, "error": "scenarios must be a list"}
    with _lock:
        global _scenarios
        _scenarios = [s for s in scenarios if isinstance(s, dict)]
        count = len(_scenarios)
    return {"success": True, "scenario_count": count}


def store_reset_graph() -> dict:
    with _lock:
        n = len(_compromised)
        _compromised.clear()
        for p in _packages.values():
            p["compromised"] = False
            p["compromise_depth"] = -1
    return {"success": True, "reset_count": n}


def store_get_graph() -> dict:
    with _lock:
        packages = []
        for p in _packages.values():
            name = p["name"]
            depth = _compromised.get(name, -1)
            packages.append(
                {
                    "id": name,
                    "name": name,
                    "weekly_downloads": p["weekly_downloads"],
                    "maintainer_count": p.get("maintainer_count", 1),
                    "dependent_count": p["dependent_count"],
                    "risk_score": p["risk_score"],
                    "blast_radius": p["blast_radius"],
                    "cve_count": p["cve_count"],
                    "compromised": name in _compromised,
                    "compromise_depth": depth,
                    "threat_summary": "",
                    "dependencies": p.get("dependencies") or [],
                }
            )
        return {"success": True, "package_count": len(packages), "packages": packages}


def store_infect_package(package_name: str) -> dict:
    with _lock:
        if package_name not in _packages:
            return {"success": False, "error": "Package not found", "target": package_name}
        visited: dict[str, int] = {}
        queue = [(package_name, 0)]
        compromised_packages = []
        total = 0
        while queue:
            name, depth = queue.pop(0)
            if name in visited:
                continue
            visited[name] = depth
            pkg = _packages.get(name)
            downloads = int(pkg["weekly_downloads"]) if pkg else 0
            total += downloads
            compromised_packages.append(
                {"name": name, "depth": depth, "weekly_downloads": downloads}
            )
            for dep in _reverse.get(name, []):
                if dep not in visited:
                    queue.append((dep, depth + 1))
        _compromised.clear()
        _compromised.update(visited)
        return {
            "success": True,
            "target": package_name,
            "compromised_count": len(compromised_packages),
            "affected_weekly_downloads": total,
            "compromised_package_ids": [p["name"] for p in compromised_packages],
            "compromised_packages": compromised_packages,
        }


def store_get_risk_heatmap(top_n: int = 100) -> dict:
    try:
        n = int(top_n)
    except (TypeError, ValueError):
        n = 100
    with _lock:
        pkgs = []
        for p in _packages.values():
            name = p["name"]
            pkgs.append(
                {
                    "name": name,
                    "weekly_downloads": p["weekly_downloads"],
                    "dependent_count": p["dependent_count"],
                    "risk_score": p["risk_score"],
                    "blast_radius": p["blast_radius"],
                    "cve_count": p["cve_count"],
                    "compromised": name in _compromised,
                    "compromise_depth": _compromised.get(name, -1),
                }
            )
        pkgs.sort(key=lambda x: x["risk_score"], reverse=True)
        top = pkgs[: max(n, 0)]
        return {
            "success": True,
            "package_count": len(top),
            "total_tracked": len(pkgs),
            "packages": top,
        }


def store_get_blast_radius(package_name: str) -> dict:
    with _lock:
        if package_name not in _packages:
            return {"success": False, "error": "Package not found", "target": package_name}
        visited: dict[str, int] = {}
        queue = [(package_name, 0)]
        affected = []
        by_depth: dict[str, list] = {}
        total = 0
        max_depth = 0
        while queue:
            name, depth = queue.pop(0)
            if name in visited:
                continue
            visited[name] = depth
            pkg = _packages.get(name) or {}
            downloads = int(pkg.get("weekly_downloads") or 0)
            total += downloads
            max_depth = max(max_depth, depth)
            rec = {
                "name": name,
                "depth": depth,
                "weekly_downloads": downloads,
                "dependent_count": int(pkg.get("dependent_count") or 0),
                "risk_score": float(pkg.get("risk_score") or 0.0),
            }
            affected.append(rec)
            by_depth.setdefault(str(depth), []).append({"name": name, "downloads": downloads})
            for dep in _reverse.get(name, []):
                if dep not in visited:
                    queue.append((dep, depth + 1))
        return {
            "success": True,
            "target": package_name,
            "affected_count": len(affected),
            "total_downloads_affected": total,
            "max_depth": max_depth,
            "affected": affected,
            "by_depth": by_depth,
        }


def store_get_attack_scenarios() -> dict:
    with _lock:
        scenarios = []
        for s in _scenarios:
            scenarios.append(
                {
                    "id": s.get("id") or s.get("scenario_id") or "",
                    "display_title": s.get("display_title", ""),
                    "year": s.get("year", 0),
                    "attack_type": s.get("attack_type", ""),
                    "description": s.get("description", ""),
                    "affected_packages": s.get("affected_packages", []),
                    "timeline": s.get("timeline", []),
                    "blast_radius_snapshot": s.get("blast_radius_snapshot", {}),
                    "cascade_data": s.get("cascade_data", {}),
                }
            )
        return {"success": True, "scenario_count": len(scenarios), "scenarios": scenarios}


def _pkg(name: str) -> dict | None:
    return _packages.get(name)


def lookup_vulns(package_name: str) -> str:
    with _lock:
        pkg = _pkg(package_name)
        if pkg is None:
            return f"Package '{package_name}' not found in the graph."
        if pkg["cve_count"] == 0:
            return f"{package_name} has no known CVEs in our database."
        return (
            f"{package_name} has {pkg['cve_count']} known CVEs. "
            f"Weekly downloads: {pkg['weekly_downloads']}. Risk score: {pkg['risk_score']}."
        )


def count_vulns_by_severity(package_name: str) -> str:
    with _lock:
        pkg = _pkg(package_name)
        if pkg is None:
            return "Package not found."
        return (
            f"{package_name}: {pkg['cve_count']} total CVEs. "
            f"Risk score: {pkg['risk_score']:.2f} (0-1 scale). "
            f"This package has {pkg['weekly_downloads']:,} weekly downloads."
        )


def get_dependents(package_name: str) -> str:
    with _lock:
        pkg = _pkg(package_name)
        if pkg is None:
            return "Package not found."
        dependents = list(_reverse.get(package_name, []))
        if not dependents:
            return (
                f"{package_name} has {pkg['dependent_count']} dependents (from registry data), "
                "but none are in our tracked graph of 1087 packages."
            )
        return (
            f"{package_name} has {len(dependents)} dependents in our graph: "
            f"{', '.join(dependents[:20])}. Registry reports {pkg['dependent_count']} total dependents."
        )


def compute_blast_radius(package_name: str) -> str:
    with _lock:
        pkg = _pkg(package_name)
        if pkg is None:
            return "Package not found."
        visited: set[str] = set()
        queue = [package_name]
        total_downloads = 0
        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            cur = _pkg(current)
            total_downloads += int(cur["weekly_downloads"]) if cur else 0
            for dep in _reverse.get(current, []):
                if dep not in visited:
                    queue.append(dep)
        return (
            f"Blast radius for {package_name}: {len(visited)} packages affected, "
            f"{total_downloads:,} total weekly downloads at risk."
        )


def get_dependencies(package_name: str) -> str:
    with _lock:
        pkg = _pkg(package_name)
        if pkg is None:
            return "Package not found."
        deps = [d["name"] for d in (pkg.get("dependencies") or []) if d.get("name")]
        if not deps:
            return f"{package_name} has no dependencies in our graph (it may be a leaf package)."
        return f"{package_name} depends on {len(deps)} packages: {', '.join(deps[:20])}."


def get_dep_chain_depth(package_name: str) -> str:
    with _lock:
        pkg = _pkg(package_name)
        if pkg is None:
            return "Package not found."
        visited: set[str] = set()
        queue: list[tuple[str, int]] = [(package_name, 0)]
        max_depth = 0
        while queue:
            current, depth = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            max_depth = max(max_depth, depth)
            cur = _pkg(current)
            for dep in (cur.get("dependencies") or []) if cur else []:
                n = dep.get("name")
                if n and n not in visited:
                    queue.append((n, depth + 1))
        return (
            f"{package_name} has a dependency chain depth of {max_depth} levels, "
            f"with {len(visited)} total transitive dependencies."
        )


def get_package_stats(package_name: str) -> str:
    with _lock:
        pkg = _pkg(package_name)
        if pkg is None:
            return "Package not found."
        graph_dependents = len(_reverse.get(package_name, []))
        graph_deps = len(pkg.get("dependencies") or [])
        return (
            f"Package: {package_name}\n"
            f"Weekly downloads: {pkg['weekly_downloads']:,}\n"
            f"Dependents (registry): {pkg['dependent_count']}\n"
            f"Dependents (in graph): {graph_dependents}\n"
            f"Dependencies (in graph): {graph_deps}\n"
            f"Risk score: {pkg['risk_score']:.3f}\n"
            f"Blast radius: {pkg['blast_radius']:.1f}\n"
            f"Known CVEs: {pkg['cve_count']}"
        )


preload_from_disk()
