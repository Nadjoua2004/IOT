# Phase 7 Comparison: 8 GB Tier (10 Scenarios) vs 20 GB Tier (All 23 Scenarios)

- **Generated At (UTC):** `2026-12-13T13:49:57.272419+00:00`
- **Fixed Held-Out Test Set (identical for both tiers):** `40,130` rows across `5` scenarios (`CTU-Honeypot-Capture-7-1`, `CTU-IoT-Malware-Capture-1-1`, `CTU-IoT-Malware-Capture-3-1`, `CTU-IoT-Malware-Capture-34-1`, `CTU-IoT-Malware-Capture-8-1`)
- **Seeds:** `[42, 102, 202]`

| Metric | 8 GB Tier (10 scenarios) | 20 GB Tier (All 23 scenarios) | Gain / cost |
| --- | --- | --- | --- |
| Rows (flows) | 65,162 | 353,111 | 5.42x |
| Scenarios / detailed labels covered | 10 / 9 | 23 / 12 | +13 scenarios, +3 rare labels |
| MongoDB load + index time | 7.11s + 1.31s | 39.89s + 20.55s | 7.18x |
| MongoDB data + index size | 44.39 MB + 4.65 MB | 243.86 MB + 31.36 MB | 5.61x |
| Query latency p50 / p95 | 81.03 ms / 182.07 ms | 323.67 ms / 728.61 ms | p50 3.99x |
| Neo4j nodes / edges | 25,528 / 25,764 | 259,477 / 260,143 | edges 10.10x |
| Graph load time | 12.17 s | 106.82 s | 8.78x |
| Redis replay throughput (events/s) | 19,313 | 11,315 | 0.59x (8.41 MB RAM) |
| Colab Streaming ETL Peak RAM | 298.1 MB | 298.1 MB | flat |
| RF: PR-AUC / ROC-AUC (3 seeds) | 0.7981 / 0.4779 | 0.9162 / 0.8245 | +0.1181 PR-AUC / +0.3466 ROC-AUC |
| XGBoost: PR-AUC / ROC-AUC (3 seeds) | 0.7611 / 0.4967 | 0.8488 / 0.6785 | +0.0877 PR-AUC / +0.1818 ROC-AUC |
| RF: macro F1 / malicious recall (@0.5) | 0.4023 +/- 0.0002 / 0.2420 | 0.4170 +/- 0.0707 / 0.2631 | F1 +0.0147 |
| XGBoost: macro F1 / malicious recall (@0.5) | 0.2983 +/- 0.0000 / 0.2053 | 0.2610 +/- 0.0000 / 0.0801 | F1 -0.0373 |
| Training time (RF / XGBoost) | 0.84s / 0.69s | 31.93s / 6.97s | RF 38.01x, XGB 10.10x |
