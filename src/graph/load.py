"""Extract aggregated edges from MongoDB and batch-load into Neo4j (Phase 4)."""

from __future__ import annotations

import ipaddress
import json
import time
from typing import Any, Dict, List

from neo4j import Driver, GraphDatabase

from src import config
from src.mongo.indexes import get_mongo_client
from src.utils.logging_utils import get_logger, retry_connection

logger = get_logger("phase4.neo4j.load")


def get_neo4j_driver() -> Driver:
    def _connect() -> Driver:
        driver = GraphDatabase.driver(
            config.NEO4J_URI,
            auth=(config.NEO4J_USER, config.NEO4J_PASSWORD),
        )
        driver.verify_connectivity()
        return driver

    return retry_connection(_connect, "Neo4j", logger=logger)


def _is_internal_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def create_constraints(driver: Driver) -> None:
    """Create unique constraints & indexes BEFORE loading (Phase 4 MUST)."""
    statements = [
        "CREATE CONSTRAINT host_ip_unique IF NOT EXISTS FOR (h:Host) REQUIRE h.ip IS UNIQUE",
        "CREATE CONSTRAINT scenario_name_unique IF NOT EXISTS FOR (s:Scenario) REQUIRE s.name IS UNIQUE",
        "CREATE INDEX host_internal_idx IF NOT EXISTS FOR (h:Host) ON (h.internal)",
    ]
    with driver.session() as session:
        for stmt in statements:
            session.run(stmt)
    logger.info("Ensured Neo4j constraints and indexes.")


def extract_edges_from_mongodb() -> List[Dict[str, Any]]:
    """Aggregate flows by (scenario, src.ip, dst.ip) directly in MongoDB."""
    client = get_mongo_client()
    try:
        db = client[config.MONGO_DB]
        pipeline = [
            {
                "$group": {
                    "_id": {
                        "scenario": "$meta.scenario",
                        "src_ip": "$src.ip",
                        "dst_ip": "$dst.ip",
                    },
                    "flows": {"$sum": 1},
                    "bytes": {
                        "$sum": {
                            "$add": [
                                {"$ifNull": ["$stats.orig_bytes", 0]},
                                {"$ifNull": ["$stats.resp_bytes", 0]},
                            ]
                        }
                    },
                    "pkts": {
                        "$sum": {
                            "$add": [
                                {"$ifNull": ["$stats.orig_pkts", 0]},
                                {"$ifNull": ["$stats.resp_pkts", 0]},
                            ]
                        }
                    },
                    "protos": {"$addToSet": "$proto"},
                    "malicious_flows": {
                        "$sum": {"$cond": [{"$eq": ["$label.binary", "malicious"]}, 1, 0]}
                    },
                    "first_ts": {"$min": "$ts_epoch"},
                    "last_ts": {"$max": "$ts_epoch"},
                }
            }
        ]
        raw_edges = list(db["flows"].aggregate(pipeline, allowDiskUse=True))
    finally:
        client.close()

    edges: List[Dict[str, Any]] = []
    for doc in raw_edges:
        flows = int(doc["flows"])
        mal = int(doc["malicious_flows"])
        src_ip = doc["_id"]["src_ip"]
        dst_ip = doc["_id"]["dst_ip"]
        edges.append(
            {
                "scenario": doc["_id"]["scenario"],
                "src_ip": src_ip,
                "src_internal": _is_internal_ip(src_ip),
                "dst_ip": dst_ip,
                "dst_internal": _is_internal_ip(dst_ip),
                "flows": flows,
                "bytes": int(doc["bytes"]),
                "pkts": int(doc["pkts"]),
                "protos": sorted(p for p in doc.get("protos", []) if p),
                "malicious_flows": mal,
                "malicious_ratio": round(mal / flows, 6) if flows else 0.0,
                "first_ts": float(doc["first_ts"]),
                "last_ts": float(doc["last_ts"]),
            }
        )
    return edges


def load_graph_to_neo4j(batch_size: int = 2000, clean_first: bool = True) -> Dict[str, Any]:
    """Load aggregated communication edges into Neo4j in batches using UNWIND + MERGE."""
    driver = get_neo4j_driver()
    try:
        if clean_first:
            with driver.session() as session:
                session.run("MATCH (n) DETACH DELETE n")
            logger.info("Cleared existing Neo4j graph.")

        create_constraints(driver)
        edges = extract_edges_from_mongodb()
        logger.info("Extracted %d aggregated edges from MongoDB.", len(edges))

        cypher = """
        UNWIND $batch AS row
        MERGE (s:Scenario {name: row.scenario})
        MERGE (src:Host {ip: row.src_ip})
          ON CREATE SET src.internal = row.src_internal,
                        src.first_seen = row.first_ts,
                        src.last_seen = row.last_ts
          ON MATCH SET  src.first_seen = CASE WHEN row.first_ts < src.first_seen THEN row.first_ts ELSE src.first_seen END,
                        src.last_seen  = CASE WHEN row.last_ts  > src.last_seen  THEN row.last_ts  ELSE src.last_seen  END
        MERGE (dst:Host {ip: row.dst_ip})
          ON CREATE SET dst.internal = row.dst_internal,
                        dst.first_seen = row.first_ts,
                        dst.last_seen = row.last_ts
          ON MATCH SET  dst.first_seen = CASE WHEN row.first_ts < dst.first_seen THEN row.first_ts ELSE dst.first_seen END,
                        dst.last_seen  = CASE WHEN row.last_ts  > dst.last_seen  THEN row.last_ts  ELSE dst.last_seen  END
        MERGE (src)-[:OBSERVED_IN]->(s)
        MERGE (dst)-[:OBSERVED_IN]->(s)
        MERGE (src)-[r:CONNECTED_TO {scenario: row.scenario}]->(dst)
        SET r.flows = row.flows,
            r.bytes = row.bytes,
            r.pkts = row.pkts,
            r.protos = row.protos,
            r.malicious_flows = row.malicious_flows,
            r.malicious_ratio = row.malicious_ratio,
            r.first_ts = row.first_ts,
            r.last_ts = row.last_ts
        """

        t0 = time.perf_counter()
        with driver.session() as session:
            for start in range(0, len(edges), batch_size):
                batch = edges[start : start + batch_size]
                session.run(cypher, batch=batch)
        load_elapsed = round(time.perf_counter() - t0, 4)

        with driver.session() as session:
            host_count = session.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
            scenario_count = session.run("MATCH (s:Scenario) RETURN count(s) AS c").single()["c"]
            edge_count = session.run("MATCH ()-[r:CONNECTED_TO]->() RETURN count(r) AS c").single()["c"]

        summary = {
            "dataset_size": config.DATASET_SIZE,
            "host_nodes": host_count,
            "scenario_nodes": scenario_count,
            "connected_to_edges": edge_count,
            "load_seconds": load_elapsed,
        }
        config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        (config.REPORTS_DIR / "neo4j_load_summary.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
        logger.info(
            "Neo4j load complete: hosts=%d, scenarios=%d, edges=%d in %.2fs",
            host_count,
            scenario_count,
            edge_count,
            load_elapsed,
        )
        return summary
    finally:
        driver.close()


if __name__ == "__main__":
    load_graph_to_neo4j(clean_first=True)
