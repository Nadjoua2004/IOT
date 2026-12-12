# Redis Key Naming Scheme & Time-Window Design (Phase 5)

All Redis keys follow a deterministic, colon-delimited namespace (`<family>:<scope>:<metric>:<bucket>`) with explicit TTLs so memory stays bounded under continuous IoT traffic.

| Key Pattern | Redis Data Type | Commands Used | TTL | Purpose |
| --- | --- | --- | ---: | --- |
| `cnt:{scenario}:flows:{minute}` | String (int) | `INCR`, `EXPIRE` | 86,400 s (24h) | Total flows per scenario per UTC minute |
| `cnt:{scenario}:bytes:{minute}` | String (int) | `INCRBY`, `EXPIRE` | 86,400 s (24h) | Total IP bytes per scenario per UTC minute |
| `cnt:{scenario}:malicious:{minute}` | String (int) | `INCR`, `EXPIRE` | 86,400 s (24h) | Malicious flows per scenario per UTC minute |
| `cnt:{scenario}:proto:{minute}` | Hash | `HINCRBY`, `EXPIRE` | 86,400 s (24h) | Per-protocol flow counts (`tcp`/`udp`/`icmp`) per minute |
| `win:host:flows:{ip}` | Sorted Set (ZSET) | `ZADD`, `ZREMRANGEBYSCORE`, `ZCARD`, `EXPIRE` | 3,600 s (1h) | Exact 60-second sliding window of flow timestamps per source host |
| `hll:host:ports:{ip}:{minute}` | HyperLogLog | `PFADD`, `PFCOUNT`, `EXPIRE` | 3,600 s (1h) | Memory-cheap (~12 KB max) estimate of distinct destination ports per host & minute |
| `hll:host:dsts:{ip}:{minute}` | HyperLogLog | `PFADD`, `PFCOUNT`, `EXPIRE` | 3,600 s (1h) | Memory-cheap estimate of distinct destination IPs contacted per host & minute |
| `stream:iot23:flows:{dataset_size}` | Stream | `XADD MAXLEN ~`, `XREADGROUP`, `XACK` | Trimmed via `MAXLEN` | Ordered real-time traffic replay stream with consumer group |
| `alerts:iot23:{dataset_size}` | List (JSON) | `RPUSH`, `LRANGE` | 86,400 s (24h) | Real-time alerts raised by Rule 1 (Scan) and Rule 2 (Burst) |

## Alert Rules Evaluated in Stream Consumer

1. **Rule 1 — `SCAN_ACTIVITY` (Port / Horizontal Scan):** Triggered when a host contacts `>= 8` distinct destination ports **or** `>= 10` distinct destination IPs in the same minute (measured cheaply via HyperLogLog `PFCOUNT`).
2. **Rule 2 — `FLOW_BURST` (Abnormal Rate Burst):** Triggered when a host generates `>= 20` flows within a 60-second sliding window (measured via Sorted Set `ZCARD` after `ZREMRANGEBYSCORE`).

Both rules are scored against ground-truth `label_binary == "malicious"` to compute **Precision, Recall, and F1**.
