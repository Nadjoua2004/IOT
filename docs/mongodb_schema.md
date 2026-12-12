# MongoDB Document Schema & Design Justification (Phase 3)

## 1. Collections (`iot23_<DATASET_SIZE>`)

1. **`flows`** — One document per validated IoT-23 network connection flow.
2. **`hosts`** — Aggregated per-IP summary (`flow_count`, `bytes`, `distinct_peers`, `first_seen`, `last_seen`, `malicious_ratio`), reused by Neo4j and ML.
3. **`scenarios`** — Per-capture metadata and Benign/Malicious counts.
4. **`ingestion_runs`** — Audit trail of every ETL + load run (run ID, timestamp, parser version, rows/sec).
5. **`quality_reports`** — Stored Phase 2 data quality reports (missing %, rejection rates per rule).
6. **`rejects`** — Quarantined invalid/duplicate raw lines with `reason_code`, `source_file`, and `line_number`.

## 2. `flows` Document Schema

```json
{
  "_id": "a1b2c3... (deterministic SHA-256 of scenario + uid + ts)",
  "ts": "2018-05-09T15:30:31.015811Z",
  "ts_epoch": 1525879831.015811,
  "uid": "CUmrqr4svHuSXJy5z7",
  "src": { "ip": "192.168.100.103", "port": 51524 },
  "dst": { "ip": "65.127.233.163", "port": 23 },
  "proto": "tcp",
  "service": null,
  "conn_state": "S0",
  "history": "S",
  "stats": {
    "duration": 2.999051,
    "orig_bytes": 0,
    "resp_bytes": 0,
    "missed_bytes": 0,
    "orig_pkts": 3,
    "orig_ip_bytes": 180,
    "resp_pkts": 0,
    "resp_ip_bytes": 0
  },
  "label": {
    "binary": "malicious",
    "detailed": "PartOfAHorizontalPortScan",
    "raw": "Malicious",
    "detailed_raw": "PartOfAHorizontalPortScan"
  },
  "meta": {
    "scenario": "CTU-IoT-Malware-Capture-1-1",
    "source_file": "CTU-IoT-Malware-Capture-1-1__conn.log.labeled",
    "line_number": 9,
    "run_id": "run_20261210T...",
    "ingested_at": "2026-12-10T...",
    "parser_version": "1.0.0"
  }
}
```

## 3. Why This Flat-With-Subdocuments Design Suits IoT-23 Volume

- **Zero runtime joins:** Each flow is self-contained, so high-volume scans and aggregations (`$match`, `$group`, `$sort`) never require expensive `$lookup` joins across collections.
- **Logical grouping without deep nesting:** Grouping into shallow sub-documents (`src`, `dst`, `stats`, `label`, `meta`) keeps keys clean, readable, and directly indexable via compound B-tree indexes (`(src.ip, ts)`, `(dst.ip, ts)`, `(meta.scenario, label.binary)`, `dst.port`).
- **Write-optimized & idempotent:** Unordered bulk `insert_many` with a deterministic `_id` achieves high ingestion throughput (tens of thousands of docs/sec) while guaranteeing that re-runs never create duplicates.
- **Index-after-load strategy:** Loading documents first and building secondary B-tree indexes afterward avoids per-batch index tree rebalancing and dramatically speeds up bulk loading at multi-GB scale.
