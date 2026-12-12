"""8 required Neo4j Cypher analytical queries (Phase 4)."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List

from src import config
from src.graph.load import get_neo4j_driver
from src.utils.logging_utils import get_logger

logger = get_logger("phase4.neo4j.queries")

CYPHER_QUERIES: Dict[str, str] = {
    # 1. Highest degree hosts (in + out)
    "q01_highest_degree": """
        MATCH (h:Host)
        RETURN h.ip AS ip,
               h.internal AS internal,
               COUNT { (h)-[:CONNECTED_TO]->() } AS out_degree,
               COUNT { (h)<-[:CONNECTED_TO]-() } AS in_degree,
               COUNT { (h)-[:CONNECTED_TO]-() } AS total_degree
        ORDER BY total_degree DESC
        LIMIT 15
    """,
    # 2. Highest fan-out (port-scan / botnet candidates)
    "q02_highest_fan_out": """
        MATCH (h:Host)-[r:CONNECTED_TO]->(dst:Host)
        RETURN h.ip AS src_ip,
               h.internal AS internal,
               count(DISTINCT dst) AS distinct_targets,
               sum(r.flows) AS total_flows,
               sum(r.malicious_flows) AS malicious_flows
        ORDER BY distinct_targets DESC, total_flows DESC
        LIMIT 15
    """,
    # 3. Shortest path between two active hosts
    "q03_shortest_path": """
        MATCH (h:Host)
        WITH h, COUNT { (h)-[:CONNECTED_TO]-() } AS deg
        ORDER BY deg DESC
        LIMIT 2
        WITH collect(h) AS top_hosts
        WHERE size(top_hosts) = 2
        WITH top_hosts[0] AS a, top_hosts[1] AS b
        MATCH p = shortestPath((a)-[:CONNECTED_TO*..6]-(b))
        RETURN a.ip AS start_ip,
               b.ip AS end_ip,
               length(p) AS hops,
               [n IN nodes(p) | n.ip] AS path_ips
    """,
    # 4. Direct neighbors of infected devices (hosts sending malicious flows)
    "q04_neighbors_of_infected": """
        MATCH (infected:Host)-[r:CONNECTED_TO]->(neighbor:Host)
        WHERE r.malicious_flows > 0
        RETURN infected.ip AS infected_ip,
               neighbor.ip AS neighbor_ip,
               r.scenario AS scenario,
               r.flows AS flows,
               r.malicious_flows AS malicious_flows
        ORDER BY r.malicious_flows DESC
        LIMIT 25
    """,
    # 5. Devices talking ONLY to external IPs
    "q05_only_external_peers": """
        MATCH (h:Host)-[:CONNECTED_TO]->(dst:Host)
        WITH h, collect(DISTINCT dst.internal) AS peer_flags, count(DISTINCT dst) AS peer_count
        WHERE size(peer_flags) = 1 AND peer_flags[0] = false
        RETURN h.ip AS ip, h.internal AS internal, peer_count
        ORDER BY peer_count DESC
        LIMIT 20
    """,
    # 6. Hosts contacted by BOTH benign and malicious devices/edges
    "q06_contacted_by_benign_and_malicious": """
        MATCH (src:Host)-[r:CONNECTED_TO]->(target:Host)
        WITH target,
             sum(CASE WHEN r.malicious_flows > 0 THEN 1 ELSE 0 END) AS mal_edges,
             sum(CASE WHEN r.malicious_flows = 0 THEN 1 ELSE 0 END) AS benign_edges,
             collect(DISTINCT r.scenario) AS scenarios
        WHERE mal_edges > 0 AND benign_edges > 0
        RETURN target.ip AS target_ip, mal_edges, benign_edges, scenarios
        ORDER BY (mal_edges + benign_edges) DESC
        LIMIT 20
    """,
    # 7. 2-hop spread from infected hosts
    "q07_two_hop_spread": """
        MATCH (infected:Host)-[r1:CONNECTED_TO]->(mid:Host)-[r2:CONNECTED_TO]-(hop2:Host)
        WHERE r1.malicious_flows > 0 AND hop2.ip <> infected.ip
        RETURN infected.ip AS infected_ip,
               mid.ip AS intermediate_ip,
               hop2.ip AS two_hop_ip,
               r1.scenario AS scenario
        LIMIT 25
    """,
    # 8. Edges with highest malicious ratio
    "q08_highest_malicious_ratio_edges": """
        MATCH (src:Host)-[r:CONNECTED_TO]->(dst:Host)
        WHERE r.malicious_flows > 0
        RETURN src.ip AS src_ip,
               dst.ip AS dst_ip,
               r.scenario AS scenario,
               r.flows AS flows,
               r.malicious_flows AS malicious_flows,
               r.malicious_ratio AS malicious_ratio
        ORDER BY r.malicious_ratio DESC, r.flows DESC
        LIMIT 25
    """,
}


def run_cypher_queries() -> Dict[str, Any]:
    """Execute all 8 required Phase 4 Cypher queries and save results."""
    driver = get_neo4j_driver()
    results: Dict[str, Any] = {}
    timings_ms: Dict[str, float] = {}
    try:
        with driver.session() as session:
            for name, cypher in CYPHER_QUERIES.items():
                t0 = time.perf_counter()
                records: List[Dict[str, Any]] = [rec.data() for rec in session.run(cypher)]
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                results[name] = records
                timings_ms[name] = elapsed_ms
                logger.info("Cypher %s returned %d rows in %.2f ms", name, len(records), elapsed_ms)

        payload = {"timings_ms": timings_ms, "results": results}
        config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = config.REPORTS_DIR / "neo4j_query_results.json"
        out_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        return payload
    finally:
        driver.close()


if __name__ == "__main__":
    run_cypher_queries()
