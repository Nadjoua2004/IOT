# Platform Architecture & Polyglot Persistence Design (Phase 11)

## 1. End-to-End Data Flow

```mermaid
flowchart LR
    RAW["Raw IoT-23 Zeek Logs\n(conn.log.labeled)"] --> ETL["Phase 2: Streaming ETL\nParser + Validator + Rejects"]
    ETL --> PQ["Cleaned Parquet\n(flows.parquet)"]
    ETL --> REJ["Quarantined Rejects\n(rejects.jsonl) & Quality Report"]
    PQ --> MONGO["Phase 3: MongoDB\nflows, hosts, scenarios,\n10+ aggregations & indexes"]
    MONGO --> NEO["Phase 4: Neo4j + GDS\nAggregated Host Graph\nPageRank, WCC, Louvain"]
    PQ --> REDIS["Phase 5: Redis\nCounters, 60s ZSET Windows,\nHyperLogLog, Streams Replay & Alerts"]
    PQ --> ML["Phase 6-7: ML Pipeline\nHonest Scenario Split\nRandom Forest & XGBoost"]
    NEO --> ML
    MONGO --> DASH["Phase 9: 7-Page Streamlit Dashboard"]
    NEO --> DASH
    REDIS --> DASH
    ML --> DASH
    ML --> EXP["Phase 10: Reusable Exports\n(Parquet, CSV, Models, Dataset Card)"]
```

## 2. Why Three NoSQL Databases? (Polyglot Persistence Justification)

| Database | Role in Platform | Why It Fits Better Than Alternatives |
| --- | --- | --- |
| **MongoDB** | Primary document store for all validated flows, rejects, runs, and host summaries | Flexible document schema (`src`, `dst`, `stats`, `label`, `meta`) avoids joins, supports high-speed unordered bulk `insert_many`, and executes rich aggregation pipelines accelerated by compound B-tree indexes. |
| **Neo4j (APOC + GDS)** | Communication graph of aggregated `(:Host)-[:CONNECTED_TO]->(:Host)` edges | Multi-hop traversals (`shortestPath`, 2-hop spread, neighbors of infected devices) and graph algorithms (PageRank, Louvain communities, Weakly Connected Components) are natural and orders of magnitude faster than self-joining tables. |
| **Redis** | Real-time streaming replay, minute counters, 60s sliding windows, HyperLogLog & live alerts | Sub-millisecond in-memory operations with native TTLs, `ZADD`/`ZREMRANGEBYSCORE` sliding windows, ~12 KB HyperLogLog distinct port/IP counters (`PFADD`), and ordered consumer-group replay via Redis Streams (`XADD`/`XREADGROUP`/`XACK`). |
