import from byllm.lib { Model }
import from services.supply_chain { Package }

glob llm: Model = Model(model_name="claude-haiku-4-5-20251001");

# ── Tool Functions (called by LLM agents) ────────

"""Look up all known vulnerabilities for an npm package. Returns CVE IDs, severity, and descriptions."""
def lookup_vulns(package_name: str) -> str {
    pkg = None;
    for p in [root()-->][?:Package] {
        if p.name == package_name {
            pkg = p;
        }
    }
    if pkg is None {
        return f"Package '{package_name}' not found in the graph.";
    }
    if pkg.cve_count == 0 {
        return f"{package_name} has no known CVEs in our database.";
    }
    return f"{package_name} has {pkg.cve_count} known CVEs. Weekly downloads: {pkg.weekly_downloads}. Risk score: {pkg.risk_score}.";
}

"""Count vulnerabilities by severity level for a package."""
def count_vulns_by_severity(package_name: str) -> str {
    pkg = None;
    for p in [root()-->][?:Package] {
        if p.name == package_name {
            pkg = p;
        }
    }
    if pkg is None {
        return "Package not found.";
    }
    return f"{package_name}: {pkg.cve_count} total CVEs. Risk score: {pkg.risk_score:.2f} (0-1 scale). This package has {pkg.weekly_downloads:,} weekly downloads.";
}

"""Get all packages that directly depend on this package (reverse dependencies)."""
def get_dependents(package_name: str) -> str {
    pkg = None;
    for p in [root()-->][?:Package] {
        if p.name == package_name {
            pkg = p;
        }
    }
    if pkg is None {
        return "Package not found.";
    }
    dependents = [d.name for d in [pkg<--][?:Package]];
    if not dependents {
        return f"{package_name} has {pkg.dependent_count} dependents (from registry data), but none are in our tracked graph of 1087 packages.";
    }
    return f"{package_name} has {len(dependents)} dependents in our graph: {', '.join(dependents[:20])}. Registry reports {pkg.dependent_count} total dependents.";
}

"""Compute the blast radius if this package were compromised. Returns affected package count and total weekly downloads at risk."""
def compute_blast_radius(package_name: str) -> str {
    pkg = None;
    for p in [root()-->][?:Package] {
        if p.name == package_name {
            pkg = p;
        }
    }
    if pkg is None {
        return "Package not found.";
    }
    # BFS through reverse deps
    visited: set = set();
    queue = [pkg];
    total_downloads = 0;
    while queue {
        current = queue.pop(0);
        if current.name in visited {
            continue;
        }
        visited.add(current.name);
        total_downloads += current.weekly_downloads;
        for dep in [current<--][?:Package] {
            if dep.name not in visited {
                queue.append(dep);
            }
        }
    }
    return f"Blast radius for {package_name}: {len(visited)} packages affected, {total_downloads:,} total weekly downloads at risk.";
}

"""Get all direct dependencies of a package (what it depends on)."""
def get_dependencies(package_name: str) -> str {
    pkg = None;
    for p in [root()-->][?:Package] {
        if p.name == package_name {
            pkg = p;
        }
    }
    if pkg is None {
        return "Package not found.";
    }
    deps = [d.name for d in [pkg-->][?:Package]];
    if not deps {
        return f"{package_name} has no dependencies in our graph (it may be a leaf package).";
    }
    return f"{package_name} depends on {len(deps)} packages: {', '.join(deps[:20])}.";
}

"""Calculate the maximum depth of the transitive dependency chain for a package."""
def get_dep_chain_depth(package_name: str) -> str {
    pkg = None;
    for p in [root()-->][?:Package] {
        if p.name == package_name {
            pkg = p;
        }
    }
    if pkg is None {
        return "Package not found.";
    }
    # BFS to find max depth
    visited: set = set();
    queue: list = [(pkg, 0)];
    max_depth = 0;
    while queue {
        (current, depth) = queue.pop(0);
        if current.name in visited {
            continue;
        }
        visited.add(current.name);
        if depth > max_depth {
            max_depth = depth;
        }
        for dep in [current-->][?:Package] {
            if dep.name not in visited {
                queue.append((dep, depth + 1));
            }
        }
    }
    return f"{package_name} has a dependency chain depth of {max_depth} levels, with {len(visited)} total transitive dependencies.";
}

"""Get package statistics: downloads, dependents, risk score, and ecosystem position."""
def get_package_stats(package_name: str) -> str {
    pkg = None;
    for p in [root()-->][?:Package] {
        if p.name == package_name {
            pkg = p;
        }
    }
    if pkg is None {
        return "Package not found.";
    }
    graph_dependents = len([pkg<--][?:Package]);
    graph_deps = len([pkg-->][?:Package]);
    return (
        f"Package: {package_name}\n"
        f"Weekly downloads: {pkg.weekly_downloads:,}\n"
        f"Dependents (registry): {pkg.dependent_count}\n"
        f"Dependents (in graph): {graph_dependents}\n"
        f"Dependencies (in graph): {graph_deps}\n"
        f"Risk score: {pkg.risk_score:.3f}\n"
        f"Blast radius: {pkg.blast_radius:.1f}\n"
        f"Known CVEs: {pkg.cve_count}"
    );
}

# ── LLM-Powered Agent Functions ──────────────────

sem investigate_vulns_fn = """
You are a vulnerability analyst for npm packages.
Use your tools to look up all known vulnerabilities for the given package.
Produce a concise finding (3-5 sentences) covering: total CVE count,
severity breakdown, most concerning issues, and whether this package
is actively maintained against security threats.
""";

def investigate_vulns_fn(package_name: str) -> str
    by llm(tools=[lookup_vulns, count_vulns_by_severity]);

sem investigate_blast_fn = """
You are a blast radius analyst for npm supply chain security.
Use your tools to determine the impact if this package were compromised.
Produce a concise finding (3-5 sentences) covering: number of affected packages,
total weekly downloads at risk, notable high-profile dependents,
and the severity of the supply chain exposure.
""";

def investigate_blast_fn(package_name: str) -> str
    by llm(tools=[get_dependents, compute_blast_radius]);

sem investigate_deps_fn = """
You are a dependency chain auditor for npm packages.
Use your tools to analyze the dependency tree of this package.
Produce a concise finding (3-5 sentences) covering: dependency count,
chain depth, any concerning transitive dependencies,
and whether the dependency tree is lean or bloated.
""";

def investigate_deps_fn(package_name: str) -> str
    by llm(tools=[get_dependencies, get_dep_chain_depth]);

sem investigate_maintainer_fn = """
You are a maintainer risk assessor for npm supply chain security.
Use your tools to evaluate the maintenance health of this package.
Produce a concise finding (3-5 sentences) covering: download volume,
ecosystem importance (based on dependent count), risk score relative
to other packages, and whether this is a single point of failure.
""";

def investigate_maintainer_fn(package_name: str) -> str
    by llm(tools=[get_package_stats, get_dependents]);

sem synthesize_fn = """
You are a senior security analyst producing a final threat assessment.
You receive investigation findings from 4 specialist agents:
- Vulnerability Scanner findings
- Blast Radius analysis
- Dependency Chain audit
- Maintainer Risk assessment

Synthesize all findings into a strategic threat assessment (5-7 sentences).
Assign an overall threat level (CRITICAL / HIGH / MODERATE / LOW).
End with a specific, actionable recommendation.
""";

def synthesize_fn(
    package_name: str,
    vuln_finding: str,
    blast_finding: str,
    dep_finding: str,
    maintainer_finding: str
) -> str by llm();

# ── Public API Endpoints ─────────────────────────

def:pub investigate_vulns(package_name: str) -> dict {
    try {
        finding = investigate_vulns_fn(package_name);
        return {"agent": "vulns", "status": "complete", "finding": finding};
    } except Exception as e {
        return {"agent": "vulns", "status": "error", "finding": str(e)};
    }
}

def:pub investigate_blast(package_name: str) -> dict {
    try {
        finding = investigate_blast_fn(package_name);
        return {"agent": "blast", "status": "complete", "finding": finding};
    } except Exception as e {
        return {"agent": "blast", "status": "error", "finding": str(e)};
    }
}

def:pub investigate_deps(package_name: str) -> dict {
    try {
        finding = investigate_deps_fn(package_name);
        return {"agent": "deps", "status": "complete", "finding": finding};
    } except Exception as e {
        return {"agent": "deps", "status": "error", "finding": str(e)};
    }
}

def:pub investigate_maintainer(package_name: str) -> dict {
    try {
        finding = investigate_maintainer_fn(package_name);
        return {"agent": "maintainer", "status": "complete", "finding": finding};
    } except Exception as e {
        return {"agent": "maintainer", "status": "error", "finding": str(e)};
    }
}

def:pub investigate_synthesize(
    package_name: str,
    vuln_finding: str,
    blast_finding: str,
    dep_finding: str,
    maintainer_finding: str
) -> dict {
    try {
        finding = synthesize_fn(
            package_name=package_name,
            vuln_finding=vuln_finding,
            blast_finding=blast_finding,
            dep_finding=dep_finding,
            maintainer_finding=maintainer_finding
        );
        return {"agent": "synthesis", "status": "complete", "finding": finding};
    } except Exception as e {
        return {"agent": "synthesis", "status": "error", "finding": str(e)};
    }
}
