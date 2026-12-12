# IoT-23 Clean Feature Dataset Card (Phase 10)

## 1. Overview

- **Dataset Name:** IoT-23 Cleaned Flow & Graph Feature Table
- **Version:** `1.0.0` (matches `PARSER_VERSION` in `src/config.py`)
- **Upstream Source:** Official Stratosphere Laboratory IoT-23 raw Zeek `conn.log.labeled` captures (`iot_23_datasets_full.tar.gz`, SHA-256 `ced07fb52b0fdeef9b44c65682490f67c1b1477c92feefbc80c44a2062351f35`) — **no preprocessed Kaggle CSVs used**.
- **Output Files:** `data/exports/<DATASET_SIZE>/features.parquet` and `data/exports/<DATASET_SIZE>/features.csv`.

## 2. How It Was Generated

1. Raw Zeek `conn.log.labeled` files are streamed chunk-by-chunk (`src/ingest/reader.py`), skipping `#` metadata headers.
2. The glued 21st column (`tunnel_parents   label   detailed-label`) is split cleanly; `-` and `(empty)` markers are converted to `null` (`src/ingest/parser.py`).
3. Every flow passes strict validation rules (`src/validate/rules.py`: port range `0–65535`, valid IPv4/IPv6, valid protocol & Zeek `conn_state`, non-negative counts/duration, `orig_ip_bytes >= orig_bytes`, capture timestamp window, unique `uid` per capture). Invalid rows are quarantined in `data/rejects/<DATASET_SIZE>/rejects.jsonl`.
4. Behavioral derived features (`duration_missing`, `bytes_missing`, `total_bytes`, `total_pkts`, `bytes_ratio`, `pkts_ratio`, `bytes_per_sec`, `scan_like_flag`) are added, plus optional Neo4j GDS host features (`src_in_degree`, `src_out_degree`, `src_distinct_peers`, `src_pagerank`) when Phase 4 has been executed.
5. Capture-identity leakage columns (`src_ip`, `dst_ip`, `uid`, `ts`, `source_file`) are excluded from feature columns; `scenario_id` is retained **strictly** as a grouping key for honest `StratifiedGroupKFold` / leave-scenarios-out splits.

## 3. Schema & Columns

| Column Group | Columns | Type |
| --- | --- | --- |
| Categorical flow features | `proto`, `service`, `conn_state`, `history` | `string` |
| Numeric flow features | `src_port`, `dst_port`, `duration`, `orig_bytes`, `resp_bytes`, `missed_bytes`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes` | `int` / `float` |
| Derived behavioral features | `duration_missing`, `bytes_missing`, `total_bytes`, `total_pkts`, `bytes_ratio`, `pkts_ratio`, `bytes_per_sec`, `scan_like_flag` | `int` / `float` |
| Optional Neo4j GDS features | `src_in_degree`, `src_out_degree`, `src_distinct_peers`, `src_pagerank` | `float` |
| Grouping key (NEVER train on) | `scenario_id` | `string` |
| Targets | `y_binary` (`0` = benign, `1` = malicious), `y_multiclass` (normalized `detailed-label`, rare classes merged into `other`) | `int` / `string` |

## 4. Label Definition & Sample Class Counts (`DATASET_SIZE=sample`)

- **Binary (`y_binary`):** `0` = `benign` (611 flows), `1` = `malicious` (419 flows), total = **1,030 flows** across 5 real captures.
- **Multi-class (`y_multiclass`):** `Benign` (611), `PartOfAHorizontalPortScan` (259), `Okiru` (85), `DDoS` (75).

## 5. Known Limitations

- **Lab-generated IoT traffic:** Captures come from controlled Stratosphere Lab IoT devices and honeypots, not live enterprise networks.
- **No packet payload:** Only Zeek `conn.log` flow metadata is used (no deep packet inspection / `.pcap` payloads).
- **Scenario bias & class imbalance:** Malware captures are heavily dominated by repetitive port-scan (`S0`) flows, and certain attack families appear in only one capture, making leave-scenarios-out evaluation essential.
- **Label noise:** Stratosphere ground-truth rules can occasionally label background noise inside malware captures differently from pure honeypot traffic.
