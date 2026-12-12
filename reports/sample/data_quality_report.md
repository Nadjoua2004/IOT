# Data Quality Report (`DATASET_SIZE=sample`)

- **Ingestion Run ID:** `run_20261212T001334Z_c1aaa500`
- **Generated At (UTC):** `2026-12-12T00:13:34.572288+00:00`
- **Parser Version:** `1.0.0`
- **Elapsed Time:** `0.10 s` (`10509 rows/s`)

## 1. Before vs After Cleaning

| Metric | Count | Rate |
| --- | ---: | ---: |
| Rows Read (raw data lines) | 1,030 | 100.00% |
| Rows Accepted (cleaned) | 1,030 | 100.00% |
| Rows Rejected (quarantined) | 0 | 0.00% |
| Duplicate UIDs Quarantined | 0 | — |

## 2. Per-File & Per-Scenario Summary

| Scenario | Source File | Read | Accepted | Rejected | Benign | Malicious |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `CTU-Honeypot-Capture-4-1` | `CTU-Honeypot-Capture-4-1__conn.log.labeled` | 200 | 200 | 0 | 200 | 0 |
| `CTU-Honeypot-Capture-5-1` | `CTU-Honeypot-Capture-5-1__conn.log.labeled` | 200 | 200 | 0 | 200 | 0 |
| `CTU-Honeypot-Capture-7-1` | `CTU-Honeypot-Capture-7-1__conn.log.labeled` | 130 | 130 | 0 | 130 | 0 |
| `CTU-IoT-Malware-Capture-1-1` | `CTU-IoT-Malware-Capture-1-1__conn.log.labeled` | 250 | 250 | 0 | 81 | 169 |
| `CTU-IoT-Malware-Capture-17-1` | `CTU-IoT-Malware-Capture-17-1__conn.log.labeled` | 250 | 250 | 0 | 0 | 250 |

## 3. Rejections by Rule

_No rejected rows on this dataset._

## 4. Missing Values (%) per Nullable Column (Accepted Rows)

| Column | Missing Count | Missing % |
| --- | ---: | ---: |
| `service` | 738 | 71.65% |
| `duration` | 228 | 22.14% |
| `orig_bytes` | 228 | 22.14% |
| `resp_bytes` | 228 | 22.14% |
| `local_orig` | 1,030 | 100.00% |
| `local_resp` | 1,030 | 100.00% |
| `history` | 64 | 6.21% |
| `tunnel_parents` | 1,030 | 100.00% |
| `detailed_label_raw` | 611 | 59.32% |

## 5. Detailed Label Distribution (Accepted Rows)

| Detailed Label | Count |
| --- | ---: |
| `Benign` | 611 |
| `PartOfAHorizontalPortScan` | 259 |
| `Okiru` | 85 |
| `DDoS` | 75 |
