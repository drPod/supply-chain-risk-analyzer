# npm Supply Chain Risk Analyzer

3D visualization of the npm ecosystem's single points of failure, backed by real vulnerability data from OSV and dependency graphs from deps.dev.

## Modes

- **Risk Heatmap** — default view showing packages ranked by blast radius (dependents x downloads), color-coded by risk
- **Attack Replays** — curated replays of famous supply chain attacks (event-stream, ua-parser-js, colors.js, node-ipc)
- **Package Scanner** — coming soon: paste your package.json, see your exposure

## Setup

```bash
# 1. Run the data pipeline (fetches ~1000 packages + 217K vulnerability records)
bash scripts/setup_data.sh

# 2. Start the Jac backend
jac start main.jac

# 3. Open the frontend
open frontend/index.html
```

The frontend works without the Jac backend (client-side fallback), but the backend enables server-side blast radius computation and LLM-powered threat assessment.

## Data Pipeline

| Script | Purpose |
|---|---|
| `scripts/init_db.py` | Create SQLite schema |
| `scripts/fetch_bigquery.py` | Fetch dependency graphs from deps.dev REST API |
| `scripts/fetch_osv.py` | Download npm vulnerability data from OSV.dev (192 MB) |
| `scripts/build_scenarios.py` | Insert curated attack scenario data |
| `scripts/compute_risk.py` | Compute blast radius and risk scores |
| `scripts/export_json.py` | Export SQLite to `data/risk_data.json` for frontend |

## API Endpoints

| Endpoint | Purpose |
|---|---|
| `build_graph(packages)` | Load package graph into Jac backend |
| `load_scenarios(scenarios)` | Load attack scenarios |
| `get_risk_heatmap(top_n)` | Top N packages by risk score |
| `get_blast_radius(package_name)` | Simulate compromise cascade (read-only) |
| `get_attack_scenarios()` | List curated attack scenarios |
| `infect_package(package_name)` | Simulate compromise (mutates graph) |
| `reset_graph()` | Clear compromise state |
| `get_graph()` | Full graph dump |
| `assess_compromise()` | LLM-powered threat assessment of compromised packages |
