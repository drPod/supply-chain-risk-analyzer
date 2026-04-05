#!/usr/bin/env python3
"""Compute risk scores and blast radius for all packages in the database."""

import math
import os
import sqlite3
import sys

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "supply_chain.db")


def compute_risk():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Get all packages
    cur.execute("SELECT name, weekly_downloads, dependent_count, cve_count FROM packages")
    packages = cur.fetchall()

    if not packages:
        print("No packages in database. Run fetch_bigquery.py first.")
        return

    # Compute blast_radius for each package
    # blast_radius = dependent_count * log10(weekly_downloads + 1)
    # This weights both how many packages depend on it AND how popular those dependents are
    scores = []
    for name, downloads, dep_count, cve_count in packages:
        blast = dep_count * math.log10(max(downloads, 1) + 1)
        scores.append((name, blast, cve_count))

    # Normalize risk_score to 0-1 range
    max_blast = max(s[1] for s in scores) if scores else 1.0
    if max_blast == 0:
        max_blast = 1.0

    updated = 0
    for name, blast, cve_count in scores:
        risk = blast / max_blast
        # Boost risk slightly for packages with known CVEs
        if cve_count > 0:
            risk = min(1.0, risk + 0.05 * min(cve_count, 5))

        cur.execute(
            "UPDATE packages SET blast_radius = ?, risk_score = ? WHERE name = ?",
            (blast, round(risk, 6), name),
        )
        updated += 1

    conn.commit()

    # Print summary
    cur.execute(
        "SELECT name, risk_score, blast_radius, dependent_count, weekly_downloads, cve_count "
        "FROM packages ORDER BY risk_score DESC LIMIT 20"
    )
    top = cur.fetchall()

    print(f"Computed risk scores for {updated} packages\n")
    print(f"{'Package':<30} {'Risk':>6} {'Blast':>12} {'Deps':>6} {'DL/wk':>12} {'CVEs':>5}")
    print("-" * 75)
    for name, risk, blast, deps, dl, cves in top:
        dl_str = f"{dl:,}" if dl else "0"
        print(f"{name:<30} {risk:>6.3f} {blast:>12.1f} {deps:>6} {dl_str:>12} {cves:>5}")

    # Stats
    cur.execute("SELECT COUNT(*) FROM packages WHERE risk_score > 0.8")
    critical = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM packages WHERE risk_score > 0.5")
    high = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM packages WHERE cve_count > 0")
    with_cves = cur.fetchone()[0]

    print(f"\nCritical risk (>0.8): {critical}")
    print(f"High risk (>0.5): {high}")
    print(f"Packages with known CVEs: {with_cves}")

    conn.close()


def main():
    if not os.path.exists(DB_PATH):
        print(f"ERROR: Database not found at {DB_PATH}. Run init_db.py first.", file=sys.stderr)
        sys.exit(1)
    compute_risk()


if __name__ == "__main__":
    main()
