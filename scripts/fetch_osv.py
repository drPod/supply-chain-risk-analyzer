#!/usr/bin/env python3
"""Download and parse OSV npm vulnerability data into SQLite."""

import io
import json
import os
import sqlite3
import sys
import tempfile
import urllib.request
import zipfile

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "supply_chain.db")
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"


def download_osv(dest_path: str):
    """Download the OSV npm zip file."""
    print(f"Downloading OSV npm data from {OSV_URL}...")
    req = urllib.request.Request(OSV_URL, headers={"User-Agent": "supply-chain-analyzer/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    with open(dest_path, "wb") as f:
        f.write(data)
    size_mb = len(data) / (1024 * 1024)
    print(f"Downloaded {size_mb:.1f} MB")


def parse_severity(record: dict) -> tuple[str, float]:
    """Extract severity label and CVSS score from an OSV record."""
    cvss_score = -1.0
    severity = ""

    # Try database_specific first (GHSA records)
    db_specific = record.get("database_specific", {})
    if "severity" in db_specific:
        severity = db_specific["severity"].upper()
    if "cvss" in db_specific:
        cvss = db_specific["cvss"]
        if isinstance(cvss, dict):
            cvss_score = cvss.get("score", -1.0)

    # Try top-level severity array
    for sev in record.get("severity", []):
        sev_type = sev.get("type", "")
        score_str = sev.get("score", "")
        if sev_type in ("CVSS_V3", "CVSS_V4") and score_str:
            # Extract numeric score from vector string
            # Format: "CVSS:3.1/AV:N/AC:L/..." — score is not in the vector,
            # but sometimes it's just a number
            try:
                cvss_score = float(score_str)
            except ValueError:
                pass

    # Derive severity from CVSS if not set
    if not severity and cvss_score >= 0:
        if cvss_score >= 9.0:
            severity = "CRITICAL"
        elif cvss_score >= 7.0:
            severity = "HIGH"
        elif cvss_score >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

    return severity, cvss_score


def parse_version_range(affected: dict) -> tuple[str, str]:
    """Extract introduced and fixed versions from an affected entry."""
    introduced = ""
    fixed = ""

    for r in affected.get("ranges", []):
        for event in r.get("events", []):
            if "introduced" in event:
                introduced = event["introduced"]
            if "fixed" in event:
                fixed = event["fixed"]

    return introduced, fixed


def process_osv_zip(zip_path: str) -> list[dict]:
    """Parse all JSON files in the OSV zip, return vulnerability records."""
    records = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        json_files = [n for n in zf.namelist() if n.endswith(".json")]
        print(f"Processing {len(json_files)} vulnerability records...")

        for i, name in enumerate(json_files):
            try:
                data = json.loads(zf.read(name))
            except (json.JSONDecodeError, KeyError):
                continue

            vuln_id = data.get("id", "")
            if not vuln_id:
                continue

            # Get aliases (CVE numbers etc.)
            aliases = ",".join(data.get("aliases", []))
            summary = data.get("summary", "")[:500]
            published = data.get("published", "")[:10]  # just the date part

            # Process each affected package
            for affected in data.get("affected", []):
                pkg = affected.get("package", {})
                if pkg.get("ecosystem", "").lower() != "npm":
                    continue

                package_name = pkg.get("name", "")
                if not package_name:
                    continue

                severity, cvss_score = parse_severity(data)
                introduced, fixed = parse_version_range(affected)

                records.append({
                    "id": vuln_id,
                    "package_name": package_name,
                    "aliases": aliases,
                    "summary": summary,
                    "severity": severity,
                    "cvss_score": cvss_score,
                    "introduced_version": introduced,
                    "fixed_version": fixed,
                    "published_date": published,
                })

            if (i + 1) % 50000 == 0:
                print(f"  Processed {i + 1}/{len(json_files)} files ({len(records)} npm records)...")

    return records


def insert_records(records: list[dict]):
    """Insert vulnerability records into SQLite."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Deduplicate by (id, package_name) — some vulns affect multiple packages
    seen = set()
    unique = []
    for r in records:
        key = (r["id"], r["package_name"])
        if key not in seen:
            seen.add(key)
            unique.append(r)

    # Use the vuln_id as primary key; if a vuln affects multiple packages,
    # we keep only the first one (simplification for MVP)
    inserted = 0
    skipped = 0
    for r in unique:
        try:
            cur.execute(
                """INSERT OR IGNORE INTO vulnerabilities
                   (id, package_name, aliases, summary, severity, cvss_score,
                    introduced_version, fixed_version, published_date)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (r["id"], r["package_name"], r["aliases"], r["summary"],
                 r["severity"], r["cvss_score"], r["introduced_version"],
                 r["fixed_version"], r["published_date"]),
            )
            if cur.rowcount > 0:
                inserted += 1
            else:
                skipped += 1
        except sqlite3.Error:
            skipped += 1

    conn.commit()
    conn.close()
    print(f"Inserted {inserted} vulnerability records ({skipped} skipped/duplicate)")


def update_package_cve_counts():
    """Update cve_count on the packages table based on vulnerability data."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        UPDATE packages SET cve_count = (
            SELECT COUNT(*) FROM vulnerabilities
            WHERE vulnerabilities.package_name = packages.name
        )
    """)
    conn.commit()
    updated = cur.execute("SELECT COUNT(*) FROM packages WHERE cve_count > 0").fetchone()[0]
    conn.close()
    print(f"Updated CVE counts: {updated} packages have known vulnerabilities")


def main():
    if not os.path.exists(DB_PATH):
        print(f"ERROR: Database not found at {DB_PATH}. Run init_db.py first.", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as tmpdir:
        zip_path = os.path.join(tmpdir, "osv_npm.zip")
        download_osv(zip_path)
        records = process_osv_zip(zip_path)

    print(f"\nTotal npm vulnerability records: {len(records)}")
    insert_records(records)
    update_package_cve_counts()
    print("Done!")


if __name__ == "__main__":
    main()
