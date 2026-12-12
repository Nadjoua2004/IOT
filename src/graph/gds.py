"""Run Neo4j GDS algorithms (Degree, PageRank, WCC, Louvain) & export host graph features (Phase 4)."""

from __future__ import annotations

import json
import time
from typing import Any, Dict

import pandas as pd

from src import config
from src.graph.load import get_neo4j_driver
from src.utils.logging_utils import get_logger

logger = get_logger("phase4.neo4j.gds")


def run_gds_and_export_features() -> Dict[str, Any]:
    """Project global Host graph in Neo4j GDS, run 4 algorithms, and export features for ML."""
    driver = get_neo4j_driver()
    graph_name = f"iot23_hosts_{config.DATASET_SIZE}"
    t0 = time.perf_counter()
    try:
        with driver.session() as session:
            # Drop stale projection if it exists (idempotent re-runs)
            exists = session.run(
                "CALL gds.graph.exists($name) YIELD exists RETURN exists", name=graph_name
            ).single()["exists"]
            if exists:
                session.run("CALL gds.graph.drop($name, false)", name=graph_name)

            # Project directed Host -> Host graph with flow count weight
            session.run(
                """
                CALL gds.graph.project(
                    $name,
                    'Host',
                    {
                        CONNECTED_TO: {
                            orientation: 'NATURAL',
                            properties: ['flows', 'malicious_flows']
                        }
                    }
                )
                """,
                name=graph_name,
            )

            # 1. Out-degree & In-degree
            out_deg = {
                r["ip"]: float(r["score"])
                for r in session.run(
                    """
                    CALL gds.degree.stream($name, {orientation: 'NATURAL'})
                    YIELD nodeId, score
                    RETURN gds.util.asNode(nodeId).ip AS ip, score
                    """,
                    name=graph_name,
                )
            }
            in_deg = {
                r["ip"]: float(r["score"])
                for r in session.run(
                    """
                    CALL gds.degree.stream($name, {orientation: 'REVERSE'})
                    YIELD nodeId, score
                    RETURN gds.util.asNode(nodeId).ip AS ip, score
                    """,
                    name=graph_name,
                )
            }

            # 2. PageRank
            pagerank = {
                r["ip"]: float(r["score"])
                for r in session.run(
                    """
                    CALL gds.pageRank.stream($name)
                    YIELD nodeId, score
                    RETURN gds.util.asNode(nodeId).ip AS ip, score
                    """,
                    name=graph_name,
                )
            }

            # 3. Weakly Connected Components (WCC)
            wcc = {
                r["ip"]: int(r["componentId"])
                for r in session.run(
                    """
                    CALL gds.wcc.stream($name)
                    YIELD nodeId, componentId
                    RETURN gds.util.asNode(nodeId).ip AS ip, componentId
                    """,
                    name=graph_name,
                )
            }

            # 4. Louvain Communities (requires undirected projection for modularity; GDS supports Louvain on natural/undirected)
            undir_name = f"{graph_name}_undir"
            if session.run("CALL gds.graph.exists($n) YIELD exists RETURN exists", n=undir_name).single()["exists"]:
                session.run("CALL gds.graph.drop($n, false)", n=undir_name)

            session.run(
                """
                CALL gds.graph.project(
                    $name,
                    'Host',
                    {CONNECTED_TO: {orientation: 'UNDIRECTED'}}
                )
                """,
                name=undir_name,
            )
            louvain = {
                r["ip"]: int(r["communityId"])
                for r in session.run(
                    """
                    CALL gds.louvain.stream($name)
                    YIELD nodeId, communityId
                    RETURN gds.util.asNode(nodeId).ip AS ip, communityId
                    """,
                    name=undir_name,
                )
            }

            # Distinct peers + internal flag per host
            peer_rows = list(
                session.run(
                    """
                    MATCH (h:Host)
                    OPTIONAL MATCH (h)-[:CONNECTED_TO]-(p:Host)
                    RETURN h.ip AS ip,
                           h.internal AS internal,
                           count(DISTINCT p) AS distinct_peers
                    """
                )
            )

            # Clean up in-memory projections
            session.run("CALL gds.graph.drop($name, false)", name=graph_name)
            session.run("CALL gds.graph.drop($name, false)", name=undir_name)

        # Build host feature table for Phase 6 ML
        records = []
        for row in peer_rows:
            ip = row["ip"]
            records.append(
                {
                    "ip": ip,
                    "is_internal": bool(row["internal"]),
                    "in_degree": in_deg.get(ip, 0.0),
                    "out_degree": out_deg.get(ip, 0.0),
                    "distinct_peers": int(row["distinct_peers"]),
                    "pagerank": round(pagerank.get(ip, 0.0), 8),
                    "wcc_id": wcc.get(ip, -1),
                    "community_id": louvain.get(ip, -1),
                }
            )

        df = pd.DataFrame(records).sort_values("pagerank", ascending=False)
        config.PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
        config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        parquet_out = config.PROCESSED_DIR / "host_graph_features.parquet"
        csv_out = config.PROCESSED_DIR / "host_graph_features.csv"
        df.to_parquet(parquet_out, index=False)
        df.to_csv(csv_out, index=False)

        elapsed = round(time.perf_counter() - t0, 4)
        summary = {
            "dataset_size": config.DATASET_SIZE,
            "hosts_scored": len(df),
            "wcc_component_count": int(df["wcc_id"].nunique()) if len(df) else 0,
            "louvain_community_count": int(df["community_id"].nunique()) if len(df) else 0,
            "top_pagerank_hosts": df.head(10).to_dict(orient="records"),
            "top_out_degree_hosts": df.sort_values("out_degree", ascending=False).head(10).to_dict(orient="records"),
            "elapsed_seconds": elapsed,
            "exported_parquet": str(parquet_out),
            "exported_csv": str(csv_out),
        }
        (config.REPORTS_DIR / "neo4j_gds_summary.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
        logger.info(
            "GDS complete: hosts=%d, WCC=%d, Louvain=%d in %.2fs",
            summary["hosts_scored"],
            summary["wcc_component_count"],
            summary["louvain_community_count"],
            elapsed,
        )
        return summary
    finally:
        driver.close()


if __name__ == "__main__":
    run_gds_and_export_features()
