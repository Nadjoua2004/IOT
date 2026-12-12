"""Phase 8 unified benchmark script: ingestion rows/s, 5-run MongoDB latency (median & p95), Neo4j & Redis."""

from __future__ import annotations

import csv
import json
import statistics
import time
from typing import Any, Dict, List

from src import config
from src.ingest.pipeline import run_etl
from src.utils.logging_utils import get_logger

logger = get_logger("phase8.benchmark")


def _p95(values: List[float]) -> float:
    s = sorted(values)
    idx = min(len(s) - 1, int(round(0.95 * (len(s) - 1))))
    return s[idx]


def run_benchmarks(include_docker: bool = True) -> List[Dict[str, Any]]:
    """Run reproducible performance benchmarks and save to reports/<DATASET_SIZE>/benchmarks.csv."""
    rows: List[Dict[str, Any]] = []

    # 1. ETL ingestion throughput
    etl_rep = run_etl()
    rows.append(
        {
            "component": "ETL_Parquet",
            "metric": "ingestion_rows_per_sec",
            "median_value": etl_rep["rows_per_second"],
            "p95_value": etl_rep["rows_per_second"],
            "unit": "rows/s",
            "notes": f"read={etl_rep['totals']['rows_read']}, elapsed={etl_rep['elapsed_seconds']}s",
        }
    )

    if include_docker:
        # 2. MongoDB query latency (5 runs, median and p95)
        try:
            from src.mongo.indexes import get_mongo_client
            from src.mongo.queries import get_aggregation_queries

            mc = get_mongo_client()
            try:
                db = mc[config.MONGO_DB]
                sample_doc = db["flows"].find_one({}, {"meta.scenario": 1, "src.ip": 1})
                if sample_doc:
                    queries = get_aggregation_queries(
                        sample_scenario=sample_doc["meta"]["scenario"],
                        sample_src_ip=sample_doc["src"]["ip"],
                    )
                    for qname, pipeline in queries.items():
                        lat_ms = []
                        for _ in range(5):
                            t0 = time.perf_counter()
                            list(db["flows"].aggregate(pipeline, allowDiskUse=True))
                            lat_ms.append((time.perf_counter() - t0) * 1000.0)
                        rows.append(
                            {
                                "component": "MongoDB",
                                "metric": f"query_latency_{qname}",
                                "median_value": round(statistics.median(lat_ms), 3),
                                "p95_value": round(_p95(lat_ms), 3),
                                "unit": "ms",
                                "notes": "5 runs with indexes",
                            }
                        )
            finally:
                mc.close()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Skipping MongoDB benchmarks (unavailable): %s", exc)

        # 3. Neo4j graph load time (from Phase 4 summary or live run)
        neo_summary_path = config.REPORTS_DIR / "neo4j_load_summary.json"
        if neo_summary_path.exists():
            ns = json.loads(neo_summary_path.read_text(encoding="utf-8"))
            rows.append(
                {
                    "component": "Neo4j",
                    "metric": "graph_load_time",
                    "median_value": ns["load_seconds"],
                    "p95_value": ns["load_seconds"],
                    "unit": "s",
                    "notes": f"hosts={ns['host_nodes']}, edges={ns['connected_to_edges']}",
                }
            )

        # 4. Redis replay throughput (from Phase 5 metrics)
        red_summary_path = config.REPORTS_DIR / "redis_metrics.json"
        if red_summary_path.exists():
            rs = json.loads(red_summary_path.read_text(encoding="utf-8"))
            rows.append(
                {
                    "component": "Redis",
                    "metric": "replay_produce_throughput",
                    "median_value": rs["producer"]["events_per_sec_produced"],
                    "p95_value": rs["producer"]["events_per_sec_produced"],
                    "unit": "events/s",
                    "notes": f"events={rs['producer']['events_produced']}",
                }
            )
            rows.append(
                {
                    "component": "Redis",
                    "metric": "stream_consume_throughput",
                    "median_value": rs["consumer"]["events_per_sec_consumed"],
                    "p95_value": rs["consumer"]["events_per_sec_consumed"],
                    "unit": "events/s",
                    "notes": f"mem={rs['consumer']['redis_used_memory_human']}",
                }
            )

    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_csv = config.REPORTS_DIR / "benchmarks.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=["component", "metric", "median_value", "p95_value", "unit", "notes"]
        )
        writer.writeheader()
        writer.writerows(rows)

    logger.info("Saved %d benchmark rows to %s", len(rows), out_csv)
    return rows


if __name__ == "__main__":
    run_benchmarks(include_docker=True)
