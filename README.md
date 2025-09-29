### SBOM Toolkit (KG + LLM + GNN)

### Overview

Research toolkit for supply chain analysis that centers on three pillars:
- **SBOM → KG**: Generate CycloneDX SBOMs and enrich them with vulnerabilities (grype), then build a security knowledge graph (NVD, CWE, CAPEC).
- **KG + LLM**: Interact with the graph via an MCP-powered chat interface for grounded analysis.
- **GNN**: Train and run GNN-based models over SBOM/KG features (see `src/sbom_toolkit/ml`).

### Visualization status (experimental)

- Visualization was previously deprecated after SBOM format changes introduced during GNN work. A minimal command is restored for quick looks at CycloneDX SBOMs using D3 templates.
- Command:
  - `uv run sbom visualize path/to/file.json -l force-directed`
  - Works best with enriched SBOMs (post `sbom scan`).
- Optional GNN overlay (work-in-progress):
  - `uv run sbom visualize path/to/enriched.json -l force-directed --with-gnn`
  - Model auto-discovery order: `--model PATH` (if provided), `out/models/best_model.pt`, `outputs/models/best_model.pt`, `best_model.pt`.
  - The details panel shows “GNN Analysis” when available. If you see “Not Available”, the overlay did not attach for that node (still experimental).
  - UI and data mapping may change; treat visuals as indicative, not definitive.

### What works today

- SBOM generation using `syft` (primary) or `cdxgen` (fallback)
- Vulnerability enrichment via `grype` (embedded back into CycloneDX SBOM)
- Knowledge graph build and summary utilities
- MCP chat over a prebuilt KG (requires `OPENAI_API_KEY`)
- KG-vs-LLM performance harness

### Environment and install

- Python: 3.13 (free-threaded recommended; see `.python-version`)
- Package/env manager: `uv`

```bash
# from project root
uv sync

# optional: type check and lint
uv run ty
uv run ruff check
```

External tools required:
- syft (SBOM generation)
- cdxgen (fallback SBOM generator)
- grype (vulnerability scanning)

Check availability:
```bash
uv run sbom health tools
```

### CLI

Top-level:
- `sbom generate`: Generate SBOM for a GitHub repo (syft/cdxgen)
- `sbom scan`: Enrich an existing CycloneDX SBOM with grype results
- `sbom pipeline`: Generate → scan → build KG; optionally start chat

Groups:
- `sbom intelligence kg-build`: Build KG from NVD (+CWE/CAPEC)
- `sbom intelligence kg-summary`: Print KG summary; JSON export; optional charts
- `sbom intelligence mcp-chat`: Chat over a KG (needs `OPENAI_API_KEY`)
- `sbom health tools`: List detected external tools
- `sbom health check`: Run functional checks (generators/scanners/deps)
- `sbom testing test-kg-performance`: Run KG vs LLM evaluation
- `sbom visualize`: Experimental D3 graph for SBOMs (force-directed, hierarchical, circular); supports `--with-gnn` and `--model`.

Examples:
```bash
# Pipeline (SBOM → grype → KG)
uv run sbom pipeline https://github.com/pallets/flask

# SBOM only (prefer syft; use cdxgen if needed)
uv run sbom generate https://github.com/pallets/flask --generator syft

# Scan an existing SBOM (uses grype internally)
uv run sbom scan outputs/sboms/<your_sbom>.json

# Build a KG directly from public data (demo)
uv run sbom intelligence kg-build -o knowledge_graph.json -l 25

# Summarize a KG
uv run sbom intelligence kg-summary knowledge_graph.json --details

# Chat over a KG (requires OPENAI_API_KEY)
export OPENAI_API_KEY=sk-... && uv run sbom intelligence mcp-chat -k knowledge_graph.json

# Experimental SBOM visualization (best with enriched SBOMs)
uv run sbom visualize outputs/scans/<your_enriched_sbom>.json -l force-directed

# Experimental SBOM visualization with GNN overlay (if model is available)
uv run sbom visualize outputs/scans/<your_enriched_sbom>.json -l force-directed --with-gnn --model out/models/best_model.pt
```

Notes:
- The scanner is fixed to grype; no `--scanner` flag is required.
- SBOM format support in practice is CycloneDX JSON (via syft/cdxgen output).
 - This is an active research codebase. Expect breaking changes.

### GNN

- Location: `src/sbom_toolkit/ml/`
  - `training.py`: trains a baseline GCN (requires `torch`, `torch-geometric`, `scikit-learn`) and writes artifacts under `outputs/models/`.
  - `prediction.py`: loads `best_model.pt` and emits per-component predictions for an enriched CycloneDX SBOM.
  - `gnn_predict.py`: lightweight stub (used by legacy paths when full deps aren’t present).
- Quick start (optional):
  - Train: `uv run python src/sbom_toolkit/ml/training.py` (ensure ML deps installed)
  - Predict: `uv run python src/sbom_toolkit/ml/prediction.py outputs/scans/<enriched>.json --model out/models/best_model.pt`
- Visualization overlay is experimental. Even when predictions are computed, some nodes may still show “GNN Analysis: Not Available” due to mapping differences and ongoing refactors.

### Required API keys

```bash
# Required for MCP chat
export OPENAI_API_KEY="..."

# Optional: NVD key for faster NVD queries
export NVD_API_KEY="..."
```

### License

MIT
