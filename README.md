# IoT Communications Analytics Platform (IoT-23)

Big Data Analytics Project (Master 2 GL 2026–2027) — Reproducible, end-to-end data infrastructure turning raw **IoT-23** Zeek flow logs (`conn.log.labeled`) into validated Parquet, **MongoDB** collections & indexed aggregations, **Neo4j** communication graphs & GDS features, **Redis** live counters/windows/Streams replay, **Random Forest & XGBoost** classifiers on honest scenario splits, a **7-page Streamlit dashboard**, reusable exports, and benchmarks.

> **Provenance Guarantee (Point A):** Zero preprocessed Kaggle CSVs are used anywhere in this repository. All ingestion starts directly from authentic raw Zeek `conn.log.labeled` files (see [`docs/provenance.md`](docs/provenance.md) and [`docs/data_dictionary.md`](docs/data_dictionary.md)).

## Prerequisites

- Git
- Docker Desktop (with Docker Compose)
- Python 3.10+

## Quick Start (3 Commands)

1. **Create `.env` and start MongoDB, Neo4j (APOC + GDS), and Redis:**
   ```powershell
   Copy-Item .env.example .env
   docker compose up -d
   ```
2. **Create `.venv` and install pinned dependencies:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --no-cache-dir -r requirements.txt
   ```
3. **Run the complete end-to-end pipeline on the 1,030-row real sample, then launch the dashboard:**
   ```powershell
   .\.venv\Scripts\python.exe -m src.run_all
   .\.venv\Scripts\python.exe -m streamlit run src/dashboard/app.py
   ```

*(Offline test without Docker: run `.\.venv\Scripts\python.exe -m src.run_all --skip-docker` and `.\.venv\Scripts\python.exe -m pytest -v`.)*

## Configuration Options (`src/config.py`)

All scripts read from one central config (`src/config.py`) and `.env`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATASET_SIZE` | `sample` | Switches pipeline paths and MongoDB database between `sample`, `8gb`, and `20gb` without code changes |
| `MONGO_ROOT_USER` / `MONGO_ROOT_PASSWORD` / `MONGO_PORT` | `iot_admin` / — / `27017` | MongoDB credentials & port |
| `NEO4J_USER` / `NEO4J_PASSWORD` / `NEO4J_BOLT_PORT` | `neo4j` / — / `7687` | Neo4j credentials & Bolt port |
| `REDIS_PASSWORD` / `REDIS_PORT` | — / `6379` | Redis password & port |

## Folder Map

- `data/` — Local datasets (raw/processed/rejects/exports ignored by Git; tiny `data/sample/` tracked)
  - `data/sample/` — 5 real captures (**1,030 rows**: 611 Benign, 419 Malicious) for fast dev & tests
  - `data/processed/<DATASET_SIZE>/` — Cleaned `flows.parquet`, `checkpoint.json`, `host_graph_features.parquet`
  - `data/rejects/<DATASET_SIZE>/` — Quarantined invalid/duplicate rows (`rejects.jsonl`)
  - `data/exports/<DATASET_SIZE>/` — Reusable `features.parquet`, `features.csv`, saved `.joblib` models + JSON metadata
- `src/` — Modular pipeline stages:
  - `src/config.py` — Central configuration & `DATASET_SIZE` switch
  - `src/ingest/` — Streaming reader, Zeek glued-field parser, chunked ETL pipeline (Phase 2)
  - `src/validate/` — Validation rules & duplicate UID detection (Phase 2)
  - `src/mongo/` — Document schema, bulk loader, secondary indexes, 10+ queries with `explain()`, `hosts` builder (Phase 3)
  - `src/graph/` — Neo4j edge loader, 8 Cypher queries, GDS Degree/PageRank/WCC/Louvain & feature export (Phase 4)
  - `src/redis/` — Key scheme, minute counters, 60s ZSET windows, HyperLogLog, Streams replay & 2 scored alert rules (Phase 5)
  - `src/ml/` — Leakage-free feature builder, honest `StratifiedGroupKFold` training (RF & XGBoost), Phase 7 learning curve (Phases 6–7)
  - `src/dashboard/app.py` — 7-page Streamlit dashboard (Phase 9)
  - `src/benchmark.py`, `src/export.py`, `src/run_all.py` — Benchmarks, exports & one-command runner (Phases 8 & 10)
- `tests/` — `pytest` unit tests for parser/validator and end-to-end sample integration tests (Phase 8)
- `docs/` — Provenance note, archive inventory, data dictionary, MongoDB/Neo4j/Redis designs, dataset card, architecture diagram
- `reports/<DATASET_SIZE>/` — Data quality reports, `explain()` benchmarks, ML metrics, learning curves, `benchmarks.csv`
- `notebooks/` — Dataset provenance inspection notebook

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## Troubleshooting

- **Docker connection errors (`Could not connect to MongoDB/Neo4j/Redis`):** Open **Docker Desktop**, wait until it is running, then run `docker compose up -d` and check `docker compose ps` until all 3 services show `healthy`.
- **Neo4j GDS takes 30–60s on very first startup:** Neo4j downloads the APOC and GDS plugin JARs into the `neo4j_plugins` volume on first launch; wait for `docker compose ps` to report `healthy`.
- **PowerShell blocks `.venv\Scripts\Activate.ps1`:** Call `.\.venv\Scripts\python.exe` directly (as shown above) to bypass PowerShell execution policy cleanly.
