# Neo4j Communication Graph Model (Phase 4)

## 1. Graph Schema

- **Nodes:**
  - `(:Host {ip, internal, first_seen, last_seen})` — unique constraint on `Host.ip`. `internal` is `true` for RFC1918 / private IPs (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`), `false` for public internet IPs.
  - `(:Scenario {name})` — unique constraint on `Scenario.name`.
- **Relationships:**
  - `(:Host)-[:CONNECTED_TO {scenario, flows, bytes, pkts, protos, malicious_flows, malicious_ratio, first_ts, last_ts}]->(:Host)`
  - `(:Host)-[:OBSERVED_IN]->(:Scenario)`

## 2. Why Flows Are Aggregated into Edges

Raw IoT-23 captures contain tens to hundreds of millions of individual network flows (for example, a single Mirai scanner sends millions of tiny SYN packets to the same target subnets). Creating one Neo4j relationship per raw flow would explode memory and disk without adding topological insight. Aggregating flows by `(scenario, src_ip, dst_ip)` preserves **who talked to whom**, **volume** (`flows`, `bytes`, `pkts`), **protocol diversity** (`protos`), **malicious density** (`malicious_flows`, `malicious_ratio`), and **time span** (`first_ts`, `last_ts`) while keeping the graph fast for Cypher traversals and GDS algorithms.

## 3. Global vs Per-Scenario Graphs

Keeping `scenario` as an edge property (and linking hosts to `(:Scenario)`) allows running both:
- **Global queries & GDS projections** across all scenarios, and
- **Per-scenario queries & GDS projections** filtered by `r.scenario = $scenario`, preventing cross-capture leakage when comparing benign vs malicious topologies.
