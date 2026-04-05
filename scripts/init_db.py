#!/usr/bin/env python3
"""Initialize the supply chain SQLite database schema."""

import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "supply_chain.db")


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    # Remove existing DB to start fresh
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE packages (
            name TEXT PRIMARY KEY,
            version TEXT,
            weekly_downloads INTEGER DEFAULT 0,
            dependent_count INTEGER DEFAULT 0,
            risk_score REAL DEFAULT 0.0,
            blast_radius REAL DEFAULT 0.0,
            cve_count INTEGER DEFAULT 0
        );

        CREATE TABLE dependencies (
            source_package TEXT NOT NULL,
            target_package TEXT NOT NULL,
            PRIMARY KEY (source_package, target_package)
        );

        CREATE TABLE dependents (
            package_name TEXT NOT NULL,
            dependent_name TEXT NOT NULL,
            PRIMARY KEY (package_name, dependent_name)
        );

        CREATE TABLE vulnerabilities (
            id TEXT PRIMARY KEY,
            package_name TEXT NOT NULL,
            aliases TEXT DEFAULT '',
            summary TEXT DEFAULT '',
            severity TEXT DEFAULT '',
            cvss_score REAL DEFAULT -1,
            introduced_version TEXT DEFAULT '',
            fixed_version TEXT DEFAULT '',
            published_date TEXT DEFAULT ''
        );

        CREATE TABLE attack_scenarios (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            display_title TEXT NOT NULL,
            year INTEGER NOT NULL,
            attack_type TEXT DEFAULT '',
            description TEXT NOT NULL,
            affected_packages TEXT NOT NULL,
            timeline TEXT NOT NULL,
            blast_radius_snapshot TEXT NOT NULL,
            cascade_data TEXT NOT NULL
        );

        CREATE INDEX idx_deps_target ON dependencies(target_package);
        CREATE INDEX idx_dependents_pkg ON dependents(package_name);
        CREATE INDEX idx_vulns_pkg ON vulnerabilities(package_name);
        CREATE INDEX idx_packages_risk ON packages(risk_score DESC);
    """)

    conn.commit()
    conn.close()
    print(f"Database initialized at {DB_PATH}")


if __name__ == "__main__":
    init_db()
