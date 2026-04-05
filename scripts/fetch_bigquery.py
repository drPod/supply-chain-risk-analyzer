#!/usr/bin/env python3
"""
Fetch reverse dependency data from deps.dev.

Default mode (--fallback): Uses the deps.dev REST API to fetch dependency graphs
for popular packages and builds a local reverse index. No GCP account needed.

Optional mode (--bigquery): Uses BigQuery for much better coverage (5000+ packages).
Requires a GCP account with BigQuery access.
"""

import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "supply_chain.db")
API_BASE = "https://api.deps.dev/v3"
DELAY = 0.15  # seconds between API calls

# Top ~200 popular npm packages by download count / ecosystem importance
EXPANDED_SEEDS = [
    # Original 20
    "express", "react", "webpack", "next", "lodash",
    "chalk", "commander", "axios", "debug", "semver",
    "typescript", "eslint", "jest", "postcss", "minimist",
    "glob", "yargs", "inquirer", "moment", "dotenv",
    # Core utilities
    "ms", "supports-color", "has-flag", "color-convert", "color-name",
    "ansi-styles", "escape-string-regexp", "safe-buffer", "inherits",
    "isarray", "readable-stream", "string_decoder", "util-deprecate",
    "once", "wrappy", "mkdirp", "path-is-absolute", "balanced-match",
    "brace-expansion", "concat-map", "minimatch", "lru-cache",
    "graceful-fs", "picomatch", "fill-range", "to-regex-range",
    "is-number", "braces", "micromatch", "anymatch", "chokidar",
    "resolve", "source-map", "nanoid", "picocolors", "source-map-js",
    # HTTP / networking
    "follow-redirects", "form-data", "combined-stream", "delayed-stream",
    "asynckit", "mime-types", "mime-db", "accepts", "content-type",
    "depd", "on-finished", "send", "body-parser", "cookie",
    "qs", "type-is", "vary", "bytes", "raw-body",
    "iconv-lite", "safer-buffer", "ee-first", "statuses", "destroy",
    "etag", "fresh", "merge-descriptors", "methods", "serve-static",
    "range-parser", "parseurl", "path-to-regexp", "proxy-addr", "utils-merge",
    # React ecosystem
    "react-dom", "react-router", "react-router-dom", "prop-types",
    "loose-envify", "js-tokens", "object-assign", "scheduler",
    "react-is", "hoist-non-react-statics",
    # Build tools
    "esbuild", "rollup", "vite", "terser", "acorn", "estree-walker",
    "magic-string", "tapable", "enhanced-resolve", "watchpack",
    "loader-runner", "schema-utils", "ajv", "ajv-keywords",
    # Testing
    "mocha", "chai", "sinon", "nyc", "istanbul-lib-coverage",
    "istanbul-lib-instrument", "istanbul-lib-report", "istanbul-reports",
    # Famous attack targets
    "event-stream", "ua-parser-js", "colors", "faker", "node-ipc",
    "flatmap-stream",
    # Other high-impact
    "uuid", "rimraf", "cross-spawn", "which", "strip-ansi",
    "wrap-ansi", "string-width", "emoji-regex", "is-fullwidth-code-point",
    "cliui", "y18n", "escalade", "get-caller-file", "require-directory",
    "ws", "node-fetch", "undici", "fastify", "koa",
    "async", "bluebird", "rxjs", "ramda", "underscore",
    "tslib", "core-js", "regenerator-runtime", "babel-runtime",
    "@babel/core", "@babel/preset-env", "@babel/runtime",
    "webpack-cli", "css-loader", "style-loader", "file-loader",
    "url-loader", "html-webpack-plugin",
    "prettier", "nodemon", "pm2", "concurrently",
    "jsonwebtoken", "bcrypt", "helmet", "cors", "morgan",
    "mongoose", "sequelize", "knex", "pg", "mysql2",
    "redis", "ioredis", "amqplib",
    "socket.io", "socket.io-client",
    "winston", "pino", "bunyan",
    "dayjs", "date-fns", "luxon",
    "zod", "joi", "yup",
    "cheerio", "puppeteer", "playwright",
]


def fetch_json(url: str) -> dict | None:
    """Fetch JSON from a URL, return None on error."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "supply-chain-analyzer/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except (urllib.error.HTTPError, urllib.error.URLError, json.JSONDecodeError) as e:
        return None


def get_default_version(package_name: str) -> str | None:
    """Get the default (latest) version of an npm package."""
    encoded = urllib.parse.quote(package_name, safe="")
    url = f"{API_BASE}/systems/NPM/packages/{encoded}"
    data = fetch_json(url)
    if not data:
        return None

    for v in data.get("versions", []):
        if v.get("isDefault"):
            return v["versionKey"]["version"]

    versions = data.get("versions", [])
    for v in reversed(versions):
        if not v.get("isDeprecated"):
            return v["versionKey"]["version"]

    if versions:
        return versions[-1]["versionKey"]["version"]
    return None


def get_dependencies(package_name: str, version: str) -> dict | None:
    """Fetch the dependency graph for a specific package version."""
    encoded_name = urllib.parse.quote(package_name, safe="")
    encoded_ver = urllib.parse.quote(version, safe="")
    url = f"{API_BASE}/systems/NPM/packages/{encoded_name}/versions/{encoded_ver}:dependencies"
    return fetch_json(url)


def fetch_all_dependency_graphs(seeds: list[str]) -> tuple[dict[str, set], dict[str, str]]:
    """
    Fetch dependency graphs for all seeds.
    Returns (forward_deps, versions) where:
      forward_deps: {package_name: {dep1, dep2, ...}}
      versions: {package_name: version}
    """
    forward_deps: dict[str, set] = {}
    versions: dict[str, str] = {}

    for i, seed in enumerate(seeds):
        version = get_default_version(seed)
        if not version:
            continue
        versions[seed] = version
        time.sleep(DELAY)

        deps_data = get_dependencies(seed, version)
        if not deps_data:
            continue

        nodes = deps_data.get("nodes", [])
        edges = deps_data.get("edges", [])

        idx_to_name = {}
        for j, node in enumerate(nodes):
            vk = node.get("versionKey", {})
            name = vk.get("name", "")
            if name:
                idx_to_name[j] = name
                if name not in forward_deps:
                    forward_deps[name] = set()

        for edge in edges:
            from_idx = edge.get("fromNode", -1)
            to_idx = edge.get("toNode", -1)
            from_name = idx_to_name.get(from_idx)
            to_name = idx_to_name.get(to_idx)
            if from_name and to_name and from_name != to_name:
                forward_deps[from_name].add(to_name)
                if to_name not in forward_deps:
                    forward_deps[to_name] = set()

        if (i + 1) % 20 == 0 or i == len(seeds) - 1:
            print(f"  Fetched {i + 1}/{len(seeds)} seeds ({len(forward_deps)} packages discovered)")

        time.sleep(DELAY)

    return forward_deps, versions


def build_reverse_index(forward_deps: dict[str, set]) -> dict[str, set]:
    """Build reverse dependency map: {package: set of packages that depend on it}."""
    reverse: dict[str, set] = {}
    for pkg, deps in forward_deps.items():
        for dep in deps:
            if dep not in reverse:
                reverse[dep] = set()
            reverse[dep].add(pkg)
    return reverse


def fetch_download_counts(package_names: list[str]) -> dict[str, int]:
    """Fetch weekly download counts from npm registry API."""
    counts = {}
    bulk_names = [n for n in package_names if not n.startswith("@")]
    scoped_names = [n for n in package_names if n.startswith("@")]

    BATCH = 30
    batches = [bulk_names[i:i+BATCH] for i in range(0, len(bulk_names), BATCH)]
    print(f"  Fetching download counts: {len(bulk_names)} bulk + {len(scoped_names)} scoped...")

    for i, batch in enumerate(batches):
        joined = ",".join(batch)
        url = f"https://api.npmjs.org/downloads/point/last-week/{joined}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "supply-chain-analyzer/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read())
            for name in batch:
                pkg_data = data.get(name)
                if pkg_data and isinstance(pkg_data, dict):
                    counts[name] = pkg_data.get("downloads", 1000)
        except Exception:
            pass
        if (i + 1) % 5 == 0 or i == len(batches) - 1:
            print(f"    Bulk batch {i + 1}/{len(batches)} ({len(counts)} counts)")
        time.sleep(0.5)

    for i, name in enumerate(scoped_names):
        encoded = urllib.parse.quote(name, safe="")
        url = f"https://api.npmjs.org/downloads/point/last-week/{encoded}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "supply-chain-analyzer/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read())
            if data and isinstance(data, dict):
                counts[name] = data.get("downloads", 1000)
        except Exception:
            pass
        time.sleep(0.3)

    return counts


def save_to_sqlite(
    forward_deps: dict[str, set],
    reverse_deps: dict[str, set],
    downloads: dict[str, int],
    versions: dict[str, str],
):
    """Write package graph data to SQLite."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    all_names = sorted(forward_deps.keys())
    print(f"Saving {len(all_names)} packages to database...")

    for name in all_names:
        dependent_count = len(reverse_deps.get(name, set()))
        weekly_downloads = downloads.get(name, 1000)
        version = versions.get(name, "")
        cur.execute(
            """INSERT OR REPLACE INTO packages (name, version, weekly_downloads, dependent_count)
               VALUES (?, ?, ?, ?)""",
            (name, version, weekly_downloads, dependent_count),
        )

    dep_count = 0
    for pkg, deps in forward_deps.items():
        for dep in deps:
            cur.execute(
                "INSERT OR IGNORE INTO dependencies (source_package, target_package) VALUES (?, ?)",
                (pkg, dep),
            )
            dep_count += 1

    rev_count = 0
    for pkg, dependents in reverse_deps.items():
        for dep in dependents:
            cur.execute(
                "INSERT OR IGNORE INTO dependents (package_name, dependent_name) VALUES (?, ?)",
                (pkg, dep),
            )
            rev_count += 1

    conn.commit()
    conn.close()
    print(f"Saved: {len(all_names)} packages, {dep_count} dependencies, {rev_count} reverse deps")


def run_fallback():
    """REST API fallback mode — no GCP account needed."""
    print(f"Fetching dependency graphs for {len(EXPANDED_SEEDS)} seed packages...")
    print("(REST API fallback mode — use --bigquery for better coverage)\n")

    forward_deps, versions = fetch_all_dependency_graphs(EXPANDED_SEEDS)
    reverse_deps = build_reverse_index(forward_deps)

    all_names = sorted(forward_deps.keys())
    print(f"\nFetching download counts for {len(all_names)} packages...")
    downloads = fetch_download_counts(all_names)

    save_to_sqlite(forward_deps, reverse_deps, downloads, versions)

    # Print summary
    top_depended = sorted(
        [(name, len(deps)) for name, deps in reverse_deps.items()],
        key=lambda x: -x[1],
    )[:15]
    print(f"\nTop depended-on packages:")
    for name, count in top_depended:
        print(f"  {name}: {count} dependents")


def main():
    if not os.path.exists(DB_PATH):
        print(f"ERROR: Database not found at {DB_PATH}. Run init_db.py first.", file=sys.stderr)
        sys.exit(1)

    mode = "--fallback"
    if len(sys.argv) > 1:
        mode = sys.argv[1]

    if mode == "--bigquery":
        print("BigQuery mode not yet implemented. Use --fallback for now.")
        print("To add BigQuery support, you need:")
        print("  1. A GCP account with BigQuery access")
        print("  2. pip install google-cloud-bigquery")
        print("  3. gcloud auth application-default login")
        sys.exit(1)
    else:
        run_fallback()


if __name__ == "__main__":
    main()
