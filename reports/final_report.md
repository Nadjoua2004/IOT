# IoT Communications Analytics Platform — Final Technical Report

**Course:** Big Data Analytics Project (Master 2 GL, 2026–2027)  
**Dataset:** IoT-23 (Stratosphere Laboratory, CTU Prague — Raw Zeek `conn.log.labeled`)  
**Stack:** Python 3.10, PyArrow/Parquet, MongoDB 7.0.14, Neo4j 5.24.2 (APOC + GDS 2.12.0), Redis 7.4.1, Scikit-Learn, XGBoost, Streamlit, Docker Compose

---

## 1. Context, Problem & Dataset Provenance (Phases 0–1)

### 1.1 Problem Statement
Modern IoT networks generate massive volumes of heterogeneous connection logs dominated by automated malware scans (Mirai, Okiru, Torii, Hajime, DDoS). Building trustworthy Intrusion Detection Systems (IDS) requires more than training a classifier on a static CSV: it requires a **reproducible, auditable, polyglot data infrastructure** capable of streaming raw network logs without exhausting memory, validating and quarantining malformed records, supporting document aggregations, uncovering host-to-host communication topologies, processing real-time sliding windows, and evaluating ML models without data leakage.

### 1.2 Provenance & Kaggle Compliance Statement (Point A)
**Zero preprocessed Kaggle CSV files are used anywhere in this codebase, notebooks, or exports.** Every record originates from the official raw IoT-23 archive (`iot_23_datasets_full.tar.gz`) parsed exclusively by our own streaming code (`src/ingest/reader.py`, `src/ingest/parser.py`, `src/validate/rules.py`).

| Provenance Field | Verified Value |
| --- | --- |
| Archive Filename | `iot_23_datasets_full.tar.gz` |
| Exact Size | `21,510,801,277` bytes (`20.03 GiB` compressed / `105.77 GB` uncompressed) |
| SHA-256 Checksum | `ced07fb52b0fdeef9b44c65682490f67c1b1477c92feefbc80c44a2062351f35` |
| Raw Format Proof | `#separator \x09` (tabs), `#unset_field -`, `#empty_field (empty)`, `#fields ts uid id.orig_h ... tunnel_parents   label   detailed-label` |
| Provenance Docs | `docs/provenance.md`, `docs/archive_inventory.csv`, `docs/data_dictionary.md` |

### 1.3 Archive Composition Check: 8 GB vs 20 GB (Point B)
A single-pass streaming inventory (`tarfile` mode `"r|gz"`, peak RAM `298.1 MB`) across `iot_23_datasets_full.tar.gz` revealed:

| File Category | File Count | Uncompressed Size | Role in Pipeline |
| --- | ---: | ---: | --- |
| `conn.log.labeled` | 23 | 43.83 GB | All 20 malware + 3 benign Zeek flow captures (used) |
| `.pcap` / `.pcapng` | 39 | 61.94 GB | Raw packet captures (not used by `conn.log` pipeline) |
| `other` | 22 | 0.00 GB | Small README / metadata files |

**Critical Point B Finding:** The 20.03 GB "full" package differs from the ~8.7 GB "light" package primarily because it includes **61.94 GB of raw `.pcap` files** alongside the exact same 23 `conn.log.labeled` files. Following the Phase 7 fallback specification, we define two exact, reproducible comparison tiers evaluated on the **same 5 held-out test scenarios** (Section 7).

---

## 2. System Architecture & Polyglot Persistence Choices (Phases 0 & 11)

```mermaid
flowchart LR
    RAW["Raw IoT-23 Zeek Logs\n(conn.log.labeled)"] --> ETL["Phase 2: Streaming ETL\nParser + Validator + Rejects"]
    ETL --> PQ["Cleaned Parquet\n(flows.parquet)"]
    ETL --> REJ["Rejects (rejects.jsonl)\n& Data Quality Report"]
    PQ --> MONGO["Phase 3: MongoDB\nflows, hosts, scenarios,\n13 aggregations + 5 indexes"]
    MONGO --> NEO["Phase 4: Neo4j + GDS\nAggregated Host Graph\nPageRank, WCC, Louvain"]
    PQ --> REDIS["Phase 5: Redis\nMinute Counters, 60s ZSET,\nHyperLogLog, Streams & Alerts"]
    PQ --> ML["Phases 6-7: ML Pipeline\nHonest Scenario Split\nRF & XGBoost + Learning Curve"]
    NEO --> ML
    MONGO --> DASH["Phase 9: 7-Page Streamlit Dashboard"]
    NEO --> DASH
    REDIS --> DASH
    ML --> DASH
    ML --> EXP["Phase 10: Exports\nParquet, CSV, Models, Dataset Card"]
```

### Why Three NoSQL Databases?
| Database | Role | Justification |
| --- | --- | --- |
| **MongoDB 7.0.14** | Primary document store (`flows`, `hosts`, `scenarios`, `ingestion_runs`, `quality_reports`, `rejects`) | Self-contained flow documents with shallow sub-documents (`src`, `dst`, `stats`, `label`, `meta`) avoid runtime joins, ingest fast via unordered `insert_many`, and support compound B-tree indexes for analytical aggregations. |
| **Neo4j 5.24.2 (APOC + GDS)** | Communication topology (`(:Host)-[:CONNECTED_TO]->(:Host)`) | Multi-hop traversals (`shortestPath`, 2-hop spread, infected neighbors) and GDS algorithms (Degree, PageRank, WCC, Louvain) expose botnet star topologies that flat tables hide. |
| **Redis 7.4.1** | Real-time counters, 60s sliding windows, HyperLogLog, Streams replay & alerts | Sub-millisecond in-memory operations with native TTLs, `ZADD`/`ZREMRANGEBYSCORE` sliding windows, ~12 KB HyperLogLog distinct port/target estimators (`PFADD`), and ordered consumer-group replay (`XADD`/`XREADGROUP`/`XACK`). |

---

## 3. Data Quality, Streaming ETL & Design Choices (Phase 2)

### 3.1 Parsing Traps Handled
1. **Glued 21st column:** Raw Zeek files declare `#separator \x09` (tabs), yet `tunnel_parents`, `label`, and `detailed-label` are glued into the 21st tab field using spaces (e.g., `(empty)   Malicious   PartOfAHorizontalPortScan`). `src/ingest/parser.py` cleanly splits the glued tail while preserving raw strings for audit.
2. **Dual null markers:** Both `-` and `(empty)` normalize to `None`/`null` across nullable numeric (`duration`, `orig_bytes`, `resp_bytes`) and string (`service`, `history`, `tunnel_parents`) columns.
3. **Validation & quarantine (never drop silently):** Every flow is checked against port range `0–65535`, valid IPv4/IPv6, `proto in {tcp, udp, icmp}`, valid Zeek `conn_state`, non-negative counts/duration, `orig_ip_bytes >= orig_bytes`, capture date window (`2017–2022` UTC), and unique `uid` per capture. Invalid rows are written to `data/rejects/<DATASET_SIZE>/rejects.jsonl` with `reason_code`, `source_file`, `line_number`, and `raw_line`.
4. **Idempotency & flat memory:** Deterministic `_id = SHA-256(scenario | uid | ts)[:32]` prevents duplicates on re-runs; chunked `ParquetWriter` + per-file `checkpoint.json` keeps Colab streaming ETL peak RAM flat at **298.1 MB** even across the entire 20.03 GB archive.

### 3.2 Sample Data Quality Results (`reports/sample/data_quality_report.md`)
- **Throughput:** `10,509 rows/s` (`1,030 read → 1,030 accepted → 0 rejected`, `0` duplicate UIDs).
- **Missingness (expected Zeek behavior on unanswered `S0` scans):** `service` `71.65%`, `duration` / `orig_bytes` / `resp_bytes` `22.14%`, `history` `6.21%`, `detailed_label_raw` `59.32%` (benign flows), `local_orig` / `local_resp` / `tunnel_parents` `100%`.

| Scenario (Sample) | Rows | Benign | Malicious |
| --- | ---: | ---: | ---: |
| `CTU-Honeypot-Capture-4-1` | 200 | 200 | 0 |
| `CTU-Honeypot-Capture-5-1` | 200 | 200 | 0 |
| `CTU-Honeypot-Capture-7-1` | 130 | 130 | 0 |
| `CTU-IoT-Malware-Capture-1-1` | 250 | 81 | 169 |
| `CTU-IoT-Malware-Capture-17-1` | 250 | 0 | 250 |
| **Total (`data/sample/`)** | **1,030** | **611** | **419** |

---

## 4. MongoDB Results: Modeling, Indexes & `explain()` Benchmarks (Phase 3)

- **Bulk load (`iot23_sample`):** `1,030` flows loaded via unordered `insert_many` in `0.29 s` (**3,555 rows/s**; scaling to **8,852–9,168 rows/s** on 65k–353k rows). `hosts` collection aggregated into `23` unique source hosts via `$merge`.
- **Index-after-load:** Five secondary indexes (`ts`, `(src.ip, ts)`, `(dst.ip, ts)`, `(meta.scenario, label.binary)`, `dst.port`) created *after* bulk loading to avoid per-batch B-tree rebalancing.
- **Proof via `explain("executionStats")` (`reports/sample/mongo_explain_benchmarks.csv`):**

| Query | No Index Stage / Docs Examined | With Index Stage / Docs Examined | 5-Run Median Latency (ms) |
| --- | --- | --- | ---: |
| `q01_top_talkers` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 (full group) | 4.60 |
| `q02_traffic_per_minute` | `COLLSCAN` / 1,030 | `IXSCAN` / 1,030 (`idx_ts`) | 5.51 |
| `q03_label_distribution_per_scenario` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 (full group) | 3.84 |
| `q04_top_malicious_dst_ports` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 | 3.16 |
| `q05_hosts_many_distinct_ports` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 | 3.69 |
| `q06_avg_duration_bytes_by_proto_service` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 | 5.47 |
| `q07_conn_state_benign_vs_malicious` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 | 3.15 |
| `q08_rare_detailed_labels` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 | 3.18 |
| `q09_busiest_windows` | `COLLSCAN` / 1,030 | `IXSCAN` / 1,030 (`idx_ts`) | 5.56 |
| `q10_failed_connection_ratio_per_host` | `COLLSCAN` / 1,030 | `COLLSCAN` / 1,030 | 4.72 |
| `q11_selective_scenario_malicious` | `COLLSCAN` / 1,030 | **`IXSCAN` / 0** (`idx_scenario_label`) | **2.28** |
| `q12_selective_src_ip_timeline` | `COLLSCAN` / 1,030 | **`IXSCAN` / 50** (`idx_src_ip_ts`, −95.1% docs) | **3.60** |
| `q13_selective_port_23` | `COLLSCAN` / 1,030 | **`IXSCAN` / 83** (`idx_dst_port`, −91.9% docs) | **2.13** |

---

## 5. Neo4j Communication Graph & GDS Results (Phase 4)

- **Why aggregated edges:** Creating one relationship per raw flow would generate hundreds of millions of edges on full IoT-23. Aggregating by `(scenario, src_ip, dst_ip)` compressed `1,030` sample flows into **456 `Host` nodes, 5 `Scenario` nodes, and 461 `CONNECTED_TO` edges** (loaded in `3.80 s`), and `353,111` 20 GB-tier flows into **259,477 `Host` nodes and 260,143 edges** (`106.82 s`).
- **8 Cypher queries** executed in `16.7–77.1 ms` (`reports/sample/neo4j_query_results.json`).
- **GDS Algorithms (`reports/sample/neo4j_gds_summary.json`):** Ran Degree (in/out), PageRank, Weakly Connected Components (**6 components**), and Louvain (**6 communities**) in `1.99 s`, exporting `host_graph_features.parquet` & `.csv` for ML:

| Host IP | Internal | Out-Degree | In-Degree | Distinct Peers | PageRank | Interpretation |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `192.168.100.111` | `True` | **250** | 0 | **250** | 0.1500 | Infected botnet scanner (pure outbound star topology — Capture 17-1) |
| `192.168.100.103` | `True` | **134** | 5 | **136** | **0.8004** | Infected Mirai hub (highest PageRank + high fan-out — Capture 1-1) |
| `192.168.2.3` | `True` | 33 | 0 | 33 | 0.1500 | Benign IoT device (normal low fan-out) |
| `192.168.1.132` | `True` | 11 | 0 | 11 | 0.1500 | Benign IoT device (Philips/Echo/Somfy capture) |

---

## 6. Redis Live Counters, Windows, HyperLogLog & Streams Replay (Phase 5)

- **Key design (`docs/redis_key_scheme.md`):** Minute counters (`cnt:{scenario}:flows/bytes/malicious/proto:{minute}`, TTL 24h), 60-second sliding windows (`win:host:flows:{ip}` via `ZADD` + `ZREMRANGEBYSCORE`, TTL 1h), HyperLogLog distinct ports & destination IPs (`hll:host:ports/dsts:{ip}:{minute}`, TTL 1h), Streams (`stream:iot23:flows:{dataset}` with `XADD MAXLEN ~`, `XREADGROUP`, `XACK`), and real-time alert list (`alerts:iot23:{dataset}`).
- **Throughput & memory (`reports/sample/redis_metrics.json` & `benchmarks.csv`):**
  - Producer replay: **7,404 events/s** on sample (**19,313 events/s** on 65k; **11,315 events/s** on 353k flows).
  - Consumer throughput (counters + ZSET + 2 HLLs + 2 rules): **245–290 events/s** using **1.97 MB** RAM (`8.41 MB` at 353k replay).
  - `MAXLEN ~ 200` trimming verified: `1,030` events pushed → `203` retained in stream (memory bounded).
- **Real-Time Alert Rules Scored Against Ground-Truth Labels:**

| Alert Rule | Rule Definition | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Rule 1 (`SCAN_ACTIVITY`)** | HLL distinct ports `>= 8` OR distinct dst IPs `>= 10` per minute | 391 | 96 | 28 | 0.8029 | 0.9332 | 0.8631 |
| **Rule 2 (`FLOW_BURST`)** | ZSET 60s sliding window flows per host `>= 20` | 390 | 103 | 29 | 0.7911 | 0.9308 | 0.8553 |
| **Combined Rules** | Rule 1 OR Rule 2 | **404** | **109** | **15** | **0.7875** | **0.9642** | **0.8670** |

---

## 7. Machine Learning & 8 GB vs 20 GB Scaling Comparison (Phases 6–7)

### 7.1 Honest Evaluation Protocol (Zero Leakage)
- **Leakage columns strictly removed:** `src_ip`, `dst_ip`, `uid`, `ts`, `ts_epoch`, `scenario_id`, `source_file`, `_id`.
- **Honest split:** Entire scenarios held out via `StratifiedGroupKFold` / fixed 5-scenario test set (`40,130` identical flows in Phase 7: `CTU-Honeypot-Capture-7-1`, `CTU-IoT-Malware-Capture-1-1`, `CTU-IoT-Malware-Capture-3-1`, `CTU-IoT-Malware-Capture-34-1`, `CTU-IoT-Malware-Capture-8-1`).
- **Imbalance handling (training set only):** `class_weight="balanced"` (Random Forest / Decision Tree) and `scale_pos_weight` (XGBoost); test set is never resampled.

### 7.2 Sample Model Results (With Neo4j GDS Features Attached — `reports/sample/ml_metrics.csv`)
| Model | Precision | Recall | Macro F1 | PR-AUC | ROC-AUC | Train (s) | Inference (flows/s) | Size (KB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| MajorityBaseline | 0.0000 | 0.0000 | 0.2447 | 0.6760 | 0.5000 | 0.010 | 43,188 | — |
| DecisionTreeBaseline | 0.0000 | 0.0000 | 0.2447 | 0.6760 | 0.5000 | 0.018 | 44,759 | — |
| **RandomForest** | **0.8333** | 0.1183 | **0.3544** | **0.8860** | **0.8752** | 0.226 | 7,518 | 102.0 |
| XGBoost | 0.1486 | 0.0651 | 0.1153 | 0.6417 | 0.1437 | 0.116 | 29,519 | 80.8 |

*Feature Importance Insight:* In Random Forest, **Neo4j GDS graph features ranked #1 (`src_out_degree`: `0.1395`) and #3 (`src_distinct_peers`: `0.1162`)**, alongside `dst_port` (`0.1347`), `history_S` (`0.0909`), and `scan_like_flag` (`0.0861`) — demonstrating concrete ML value from graph enrichment.

### 7.2b BONUS Model: LightGBM with OOF Threshold Tuning on 20 GB Tier (`reports/20gb/ml_metrics.json`)
Trained on the exact same **312,981-row (18 scenarios)** training split and evaluated on the identical **40,130-row (5 scenarios)** fixed held-out test set using out-of-fold threshold tuning (`threshold = 0.78`) and engineered behavioral port/packet features:

| Model (20 GB Tier) | Threshold | Precision | Recall | Macro F1 | PR-AUC | ROC-AUC | Train (s) | Inference (flows/s) | Size (KB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **LightGBM** | 0.78 | **0.9173** | 0.1802 | 0.3527 | **0.9255** | 0.7974 | **2.70** | **454,013** | **99.57** |
| RandomForest (3-seed mean) | 0.50 | — | 0.2631 | **0.4170** | 0.9162 | **0.8245** | 31.93 | — | — |
| XGBoost (3-seed mean) | 0.50 | — | 0.0801 | 0.2610 | 0.8488 | 0.6785 | 6.97 | — | — |

*LightGBM Highlights:* Achieved the **highest PR-AUC overall (`0.9255`)** and **highest precision (`0.9173`)** while training **11.8× faster than Random Forest** (`2.70 s` vs `31.93 s`) and scoring at **454,013 flows/s** (`99.57 KB` model). Top features: `bytes_per_orig_pkt` (`0.3857`), `history` (`0.1715`), `orig_ip_bytes` (`0.1096`), `dst_port` (`0.0761`), `pkts_ratio` (`0.0704`), and `dst_is_telnet` (`0.0686`). Evaluation plot saved in `reports/20gb/plots/lightgbm_evaluation.png` and displayed interactively on Dashboard Page 6.

### 7.3 Phase 7 Comparison: 8 GB Tier vs 20 GB Tier (`reports/phase7/comparison_table.csv`)
**Dataset definitions:**
- **8 GB Tier (`data/processed/8gb/flows.parquet`):** `65,162` validated flows across `10` scenarios (5 fixed test + 5 training scenarios, up to 10k rows/scenario).
- **20 GB Tier (`data/processed/20gb/flows.parquet`):** `353,111` validated flows streamed across **all 23 scenarios** (the exact same 5 fixed test scenarios + all 18 remaining training scenarios, capped at 25k rows/scenario so 12 GB RAM is never dominated by 100M repetitive scan rows from 4 giant captures).

| Metric | 8 GB Tier (10 scenarios) | 20 GB Tier (All 23 scenarios) | Gain / Cost |
| --- | --- | --- | --- |
| **Rows (flows)** | 65,162 | 353,111 | **5.42×** |
| **Scenarios / detailed labels covered** | 10 / 9 | 23 / 12 | **+13 scenarios, +3 rare labels** |
| **MongoDB load + index time** | 7.11s + 1.31s | 39.89s + 20.55s | 7.18× |
| **MongoDB data + index size** | 44.39 MB + 4.65 MB | 243.86 MB + 31.36 MB | 5.61× |
| **Query latency p50 / p95** | 81.03 ms / 182.07 ms | 323.67 ms / 728.61 ms | p50 3.99× |
| **Neo4j nodes / edges** | 25,528 / 25,764 | 259,477 / 260,143 | edges 10.10× |
| **Graph load time** | 12.17 s | 106.82 s | 8.78× |
| **Redis replay throughput (events/s)** | 19,313 | 11,315 | 0.59× (8.41 MB RAM) |
| **Colab Streaming ETL Peak RAM** | 298.1 MB | 298.1 MB | **Flat** |
| **RF: PR-AUC / ROC-AUC (3 seeds)** | 0.7981 / 0.4779 | **0.9162 / 0.8245** | **+0.1181 PR-AUC / +0.3466 ROC-AUC** |
| **XGBoost: PR-AUC / ROC-AUC (3 seeds)** | 0.7611 / 0.4967 | **0.8488 / 0.6785** | **+0.0877 PR-AUC / +0.1818 ROC-AUC** |
| **RF: macro F1 / recall (@0.5)** | 0.4023 ± 0.0002 / 0.2420 | 0.4170 ± 0.0707 / 0.2631 | F1 +0.0147 |
| **XGBoost: macro F1 / recall (@0.5)** | 0.2983 ± 0.0000 / 0.2053 | 0.2610 ± 0.0000 / 0.0801 | F1 −0.0373 |
| **Training time (RF / XGBoost)** | 0.84s / 0.69s | 31.93s / 6.97s | RF 38.01×, XGB 10.10× |

### 7.4 Data Richness Gain (`docs/phase7_extraction_summary.json`)
| Detailed Label | 8 GB Tier (10 scenarios) | 20 GB Tier (23 scenarios) | Status in 8 GB Tier |
| --- | ---: | ---: | --- |
| `PartOfAHorizontalPortScan` | 19,537 | 183,270 | Present |
| `Okiru` | 2,440 | 65,538 | Present (26.9× more in 20 GB) |
| `Benign` | 24,226 | 56,858 | Present |
| `DDoS` | 6,178 | 34,336 | Present (5.6× more in 20 GB) |
| `C&C` | 12,445 | 12,508 | Present |
| `Attack` | 314 | 336 | Present |
| `C&C-HeartBeat` | 2 | 165 | Tiny (82.5× more in 20 GB) |
| `C&C-FileDownload` | 5 | 43 | Tiny (8.6× more in 20 GB) |
| `C&C-Torii` | 15 | 29 | Present |
| `FileDownload` | **0** | **16** | **COMPLETELY MISSING** |
| `C&C-HeartBeat-FileDownload` | **0** | **11** | **COMPLETELY MISSING** |
| `C&C-Mirai` | **0** | **1** | **COMPLETELY MISSING** |

### 7.5 Learning Curve on 20 GB Tier (`reports/phase7/learning_curve.csv`, 3 Seeds)
| Train % | Train Rows | RF PR-AUC (mean ± std) | RF Macro F1 (@0.5) | XGB PR-AUC (mean ± std) | XGB Macro F1 (@0.5) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10% | 31,298 | 0.8560 ± 0.0094 | 0.3698 | 0.8329 ± 0.0163 | 0.3533 |
| 25% | 78,245 | 0.8675 ± 0.0182 | 0.3812 | 0.8497 ± 0.0104 | 0.2846 |
| 50% | 156,490 | 0.8775 ± 0.0184 | 0.3782 | 0.8981 ± 0.0146 | 0.3270 |
| 75% | 234,736 | 0.8941 ± 0.0231 | **0.4486** | **0.9008 ± 0.0147** | 0.2699 |
| 100% | 312,981 | **0.9177 ± 0.0008** | 0.4207 | 0.8431 ± 0.0090 | 0.2605 |

### 7.6 Phase 7 Conclusion & Recommendation
1. **When more data clearly helps:** Adding all 23 scenarios uncovered **3 completely missing rare attack labels** (`FileDownload`, `C&C-HeartBeat-FileDownload`, `C&C-Mirai`) and drove dramatic generalization gains on completely unseen test scenarios (**RF PR-AUC `0.7981 → 0.9162`**, **RF ROC-AUC `0.4779 → 0.8245`**, **XGBoost ROC-AUC `0.4967 → 0.6785`**).
2. **When diminishing returns & cost dominate:** Infrastructure cost scaled **4×–10×** (MongoDB storage `5.6×`, Neo4j edges `10.1×`, RF training time `38×`), and XGBoost PR-AUC peaked at **75%** (`0.9008`) before dropping slightly at 100% (`0.8431`) due to redundant scan flows.
3. **Recommendation:** Prioritize **scenario diversity** (balanced per-scenario caps across all 23 captures) over raw uncurated row volume, and pair Random Forest / XGBoost with **post-hoc probability threshold tuning** (moving below `0.50`) to convert strong `0.918` PR-AUC into high operational attack recall.

---

## 8. Tests, Benchmarks, Dashboard & Exports (Phases 8–10)

- **Automated Testing (`pytest -v`):** **12/12 tests passed** (`4.21 s`), covering raw Zeek null markers, glued tail splitting, invalid ports/IPs/protocols/states/timestamps, `orig_ip_bytes < orig_bytes`, duplicate `uid` quarantine, deterministic `_id`, zero ML leakage, honest scenario split, and live MongoDB/Neo4j/Redis counts.
- **Reproducibility:** One command (`.\.venv\Scripts\python.exe -m src.run_all`) executes Phases 2–10 cleanly from raw logs to exports and `benchmarks.csv`.
- **Dashboard (`src/dashboard/app.py`):** 7 interactive Streamlit pages connected to live MongoDB, Neo4j, Redis, ML JSON/CSV outputs, and Phase 7 comparison & learning curves.
- **Exports (`data/exports/`):** Both **Parquet and CSV** exported for `sample` (`1,030 × 26` features) and `20gb` (`353,111 × 25` features), alongside [`docs/dataset_card.md`](../docs/dataset_card.md) and all benchmark/ML CSVs.

---

## 9. Limitations & Future Work (Phase 11)

- **Lab-generated traffic:** IoT-23 originates from controlled CTU honeypots/lab devices rather than enterprise production IoT fleets.
- **No packet payload:** Only Zeek `conn.log` flow headers/metadata are analyzed (`.pcap` payloads are excluded for scalability).
- **Scenario bias & class imbalance:** Malware captures are heavily skewed toward repetitive `S0` port scans, and some attack families appear in only one capture, causing probability shift across unseen scenarios.
- **Label noise:** Heuristic Stratosphere labeling can occasionally mix benign background traffic inside malware captures.
- **Future work:** Add probability threshold tuning & calibration for higher attack recall, temporal sliding-window graph snapshots in Neo4j, SHAP explainability, and unsupervised anomaly detection (Isolation Forest trained purely on benign IoT traffic).

---

## 10. Student Contribution Table (Verified Against `git log`)

| Student | Owned Phases & Deliverables | Git Branch / Evidence |
| --- | --- | --- |
| **Nadjoua Sahnoune** | Phases 0–5, 7–11: Repo/Docker stack, Colab provenance & 23-scenario extraction, streaming ETL/validator, MongoDB/Neo4j+GDS/Redis pipelines, Phase 7 comparison benchmarks, Dashboard Pages 1–5 & 7, pytest suite, exports & report | `main`, `nadjoua-pipeline` |
| **Nesrine Tamourtbir** | Phase 6 BONUS & Dashboard Page 6: LightGBM classifier with OOF threshold tuning (`0.78`) & engineered port/packet features on 353k-row 20 GB tier (`PR-AUC = 0.9255`, `454k flows/s`), evaluation plots (`reports/20gb/plots/lightgbm_evaluation.png`), unified multi-model Page 6 Dashboard selector | `lightgbm-model` (merged cleanly into `nadjoua-pipeline`) |
