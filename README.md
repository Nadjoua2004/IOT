# IoT Communications Analytics Platform (IoT-23)

Big Data Analytics Project (Master 2 GL 2026-2027) — End-to-end data infrastructure from raw IoT-23 Zeek flow logs (`conn.log.labeled`) to MongoDB, Neo4j, Redis, Machine Learning (Random Forest & XGBoost), interactive dashboard, exports, and performance report.

## Prerequisites

- Git
- Docker Desktop (with Docker Compose)
- Python 3.10+

## Quick Start

1. Copy `.env.example` to `.env` (if not already present) and adjust credentials if needed.
2. Start the database stack: `docker compose up -d`
3. *(Python environment & pipeline commands will be added in the next steps.)*

## Folder Map

- `data/` — Local dataset files (ignored by Git except `data/sample/`)
  - `data/sample/` — Tiny 1,000-row real sample for fast development and tests
  - `data/raw/` — Raw IoT-23 `conn.log.labeled` files (never committed)
  - `data/processed/` — Cleaned Parquet files (never committed)
  - `data/rejects/` — Quarantined invalid rows with rejection reasons
  - `data/exports/` — Reusable ML feature datasets and benchmark CSVs
- `src/` — Source code split by pipeline stage (`ingest`, `validate`, `mongo`, `graph`, `redis`, `ml`)
- `tests/` — Unit and integration tests (`pytest`)
- `notebooks/` — Dataset inspection and exploratory analysis notebooks
- `docs/` — Provenance notes, archive inventory, data dictionary, architecture diagram
- `reports/` — Data quality reports, benchmark results, final PDF report, slides
- `docker/` — Extra Docker initialization scripts or configuration if needed

## Configuration

*(Central configuration options and `DATASET_SIZE` switch will be documented here.)*

## Troubleshooting

*(Common Docker/database/environment fixes will be added here.)*
