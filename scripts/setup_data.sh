#!/usr/bin/env bash
# Setup the supply chain risk data pipeline.
# Run from the project root directory.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."

echo "=== Supply Chain Risk Analyzer — Data Setup ==="
echo ""

echo "[1/6] Initializing database..."
python3 scripts/init_db.py
echo ""

echo "[2/6] Fetching dependency graphs from deps.dev..."
python3 scripts/fetch_bigquery.py --fallback
echo ""

echo "[3/6] Downloading OSV vulnerability data..."
python3 scripts/fetch_osv.py
echo ""

echo "[4/6] Inserting attack scenarios..."
python3 scripts/build_scenarios.py
echo ""

echo "[5/6] Computing risk scores..."
python3 scripts/compute_risk.py
echo ""

echo "[6/6] Exporting JSON for frontend..."
python3 scripts/export_json.py
echo ""

echo "=== Setup complete! ==="
echo ""
echo "Next steps:"
echo "  1. Start the backend:  jac start main.jac"
echo "  2. Open the frontend:  open frontend/index.html"
