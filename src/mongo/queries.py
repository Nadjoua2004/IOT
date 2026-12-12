"""10 required MongoDB aggregation queries + explain() with/without index benchmarks (Phase 3)."""

from __future__ import annotations

import csv
import json
import time
from typing import Any, Dict, List, Tuple

from src import config
from src.mongo.indexes import create_flow_indexes, drop_secondary_indexes, get_mongo_client
from src.utils.logging_utils import get_logger

logger = get_logger("phase3.mongo.queries")


def get_aggregation_queries(sample_scenario: str | None = None, sample_src_ip: str | None = None) -> Dict[str, List[Dict[str, Any]]]:
    """Return the 10 required Phase 3 MongoDB aggregation pipelines."""
    q: Dict[str, List[Dict[str, Any]]] = {
        # 1. Top talkers (by flow count & bytes)
        "q01_top_talkers": [
            {
                "$group": {
                    "_id": "$src.ip",
                    "flows": {"$sum": 1},
                    "total_bytes": {
                        "$sum": {
                            "$add": [
                                {"$ifNull": ["$stats.orig_bytes", 0]},
                                {"$ifNull": ["$stats.resp_bytes", 0]},
                            ]
                        }
                    },
                }
            },
            {"$sort": {"flows": -1}},
            {"$limit": 10},
        ],
        # 2. Traffic per minute
        "q02_traffic_per_minute": [
            {"$match": {"ts": {"$ne": None}}},
            {
                "$group": {
                    "_id": {"$dateTrunc": {"date": "$ts", "unit": "minute"}},
                    "flows": {"$sum": 1},
                    "malicious_flows": {
                        "$sum": {"$cond": [{"$eq": ["$label.binary", "malicious"]}, 1, 0]}
                    },
                }
            },
            {"$sort": {"_id": 1}},
            {"$limit": 100},
        ],
        # 3. Label distribution per scenario
        "q03_label_distribution_per_scenario": [
            {
                "$group": {
                    "_id": {"scenario": "$meta.scenario", "label": "$label.binary"},
                    "count": {"$sum": 1},
                }
            },
            {"$sort": {"_id.scenario": 1, "count": -1}},
        ],
        # 4. Top destination ports of malicious flows (uses dst.port / scenario+label index)
        "q04_top_malicious_dst_ports": [
            {"$match": {"label.binary": "malicious"}},
            {"$group": {"_id": "$dst.port", "flows": {"$sum": 1}}},
            {"$sort": {"flows": -1}},
            {"$limit": 15},
        ],
        # 5. Hosts hitting many distinct destination ports (port scanners)
        "q05_hosts_many_distinct_ports": [
            {
                "$group": {
                    "_id": "$src.ip",
                    "ports": {"$addToSet": "$dst.port"},
                    "flows": {"$sum": 1},
                }
            },
            {"$project": {"distinct_ports": {"$size": "$ports"}, "flows": 1}},
            {"$sort": {"distinct_ports": -1}},
            {"$limit": 10},
        ],
        # 6. Average duration and bytes by protocol and service
        "q06_avg_duration_bytes_by_proto_service": [
            {
                "$group": {
                    "_id": {"proto": "$proto", "service": {"$ifNull": ["$service", "unknown"]}},
                    "flows": {"$sum": 1},
                    "avg_duration": {"$avg": "$stats.duration"},
                    "avg_orig_bytes": {"$avg": "$stats.orig_bytes"},
                    "avg_resp_bytes": {"$avg": "$stats.resp_bytes"},
                }
            },
            {"$sort": {"flows": -1}},
            {"$limit": 20},
        ],
        # 7. Connection state distribution: benign vs malicious
        "q07_conn_state_benign_vs_malicious": [
            {
                "$group": {
                    "_id": {"conn_state": "$conn_state", "label": "$label.binary"},
                    "count": {"$sum": 1},
                }
            },
            {"$sort": {"count": -1}},
        ],
        # 8. Rare detailed labels (sorted ascending by frequency)
        "q08_rare_detailed_labels": [
            {"$match": {"label.binary": "malicious"}},
            {"$group": {"_id": "$label.detailed", "count": {"$sum": 1}}},
            {"$sort": {"count": 1}},
        ],
        # 9. Busiest 1-minute traffic windows
        "q09_busiest_windows": [
            {"$match": {"ts": {"$ne": None}}},
            {
                "$group": {
                    "_id": {"$dateTrunc": {"date": "$ts", "unit": "minute"}},
                    "flows": {"$sum": 1},
                    "bytes": {"$sum": {"$ifNull": ["$stats.orig_ip_bytes", 0]}},
                }
            },
            {"$sort": {"flows": -1}},
            {"$limit": 10},
        ],
        # 10. Failed-connection ratio per host (S0 / REJ / RSTO / RSTR / RSTOS0)
        "q10_failed_connection_ratio_per_host": [
            {
                "$group": {
                    "_id": "$src.ip",
                    "total_flows": {"$sum": 1},
                    "failed_flows": {
                        "$sum": {
                            "$cond": [
                                {"$in": ["$conn_state", ["S0", "REJ", "RSTO", "RSTR", "RSTOS0"]]},
                                1,
                                0,
                            ]
                        }
                    },
                }
            },
            {
                "$project": {
                    "total_flows": 1,
                    "failed_flows": 1,
                    "failed_ratio": {"$divide": ["$failed_flows", "$total_flows"]},
                }
            },
            {"$sort": {"failed_ratio": -1, "total_flows": -1}},
            {"$limit": 10},
        ],
    }

    # Add targeted selective queries that directly exercise compound indexes for explain() proof
    if sample_scenario:
        q["q11_selective_scenario_malicious"] = [
            {"$match": {"meta.scenario": sample_scenario, "label.binary": "malicious"}},
            {"$group": {"_id": "$dst.port", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": 10},
        ]
    if sample_src_ip:
        q["q12_selective_src_ip_timeline"] = [
            {"$match": {"src.ip": sample_src_ip}},
            {"$sort": {"ts": 1}},
            {"$limit": 50},
        ]
    q["q13_selective_port_23"] = [
        {"$match": {"dst.port": 23}},
        {"$group": {"_id": "$label.binary", "count": {"$sum": 1}}},
    ]
    return q


def _extract_explain_stats(explain_doc: Dict[str, Any]) -> Tuple[int, int, float, str]:
    """Extract (docs_examined, keys_examined, exec_ms, plan_stage) from MongoDB explain()."""
    docs_examined = 0
    keys_examined = 0
    exec_ms = 0.0
    stages_found: List[str] = []

    def _walk(obj: Any) -> None:
        nonlocal docs_examined, keys_examined, exec_ms
        if isinstance(obj, dict):
            if "executionStats" in obj and isinstance(obj["executionStats"], dict):
                es = obj["executionStats"]
                docs_examined += int(es.get("totalDocsExamined", 0))
                keys_examined += int(es.get("totalKeysExamined", 0))
                exec_ms += float(es.get("executionTimeMillis", 0.0))
            if "stage" in obj and isinstance(obj["stage"], str):
                if obj["stage"] in ("COLLSCAN", "IXSCAN", "COUNT_SCAN", "EXPRESS_IXSCAN"):
                    stages_found.append(obj["stage"])
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(explain_doc)
    stage = "+".join(dict.fromkeys(stages_found)) if stages_found else "UNKNOWN"
    return docs_examined, keys_examined, exec_ms, stage


def run_queries_and_explain_benchmark() -> Dict[str, Any]:
    """Run all queries WITHOUT indexes, create indexes, then run WITH indexes and compare."""
    client = get_mongo_client()
    try:
        db = client[config.MONGO_DB]
        sample_doc = db["flows"].find_one({}, {"meta.scenario": 1, "src.ip": 1})
        if not sample_doc:
            raise RuntimeError(f"Collection {config.MONGO_DB}.flows is empty. Load MongoDB first.")

        sample_scenario = sample_doc["meta"]["scenario"]
        sample_src_ip = sample_doc["src"]["ip"]
        queries = get_aggregation_queries(sample_scenario=sample_scenario, sample_src_ip=sample_src_ip)

        # 1. Measure WITHOUT secondary indexes
        drop_secondary_indexes(db)
        without_stats: Dict[str, Dict[str, Any]] = {}
        for name, pipeline in queries.items():
            t0 = time.perf_counter()
            expl = db.command("explain", {"aggregate": "flows", "pipeline": pipeline, "cursor": {}}, verbosity="executionStats")
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            docs_ex, keys_ex, exec_ms, stage = _extract_explain_stats(expl)
            without_stats[name] = {
                "docs_examined": docs_ex,
                "keys_examined": keys_ex,
                "explain_ms": exec_ms,
                "wall_ms": wall_ms,
                "stage": stage,
            }

        # 2. Create secondary indexes AFTER load
        create_flow_indexes(db)

        # 3. Measure WITH secondary indexes + capture actual query outputs
        with_stats: Dict[str, Dict[str, Any]] = {}
        query_outputs: Dict[str, List[Dict[str, Any]]] = {}
        for name, pipeline in queries.items():
            t0 = time.perf_counter()
            expl = db.command("explain", {"aggregate": "flows", "pipeline": pipeline, "cursor": {}}, verbosity="executionStats")
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            docs_ex, keys_ex, exec_ms, stage = _extract_explain_stats(expl)
            with_stats[name] = {
                "docs_examined": docs_ex,
                "keys_examined": keys_ex,
                "explain_ms": exec_ms,
                "wall_ms": wall_ms,
                "stage": stage,
            }
            query_outputs[name] = list(db["flows"].aggregate(pipeline, allowDiskUse=True))

        # 4. Write comparison CSV + JSON reports
        rows = []
        for name in queries:
            wo = without_stats[name]
            wi = with_stats[name]
            rows.append(
                {
                    "query": name,
                    "no_idx_stage": wo["stage"],
                    "no_idx_docs_examined": wo["docs_examined"],
                    "no_idx_wall_ms": wo["wall_ms"],
                    "with_idx_stage": wi["stage"],
                    "with_idx_docs_examined": wi["docs_examined"],
                    "with_idx_keys_examined": wi["keys_examined"],
                    "with_idx_wall_ms": wi["wall_ms"],
                }
            )

        config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        csv_path = config.REPORTS_DIR / "mongo_explain_benchmarks.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

        (config.REPORTS_DIR / "mongo_query_results.json").write_text(
            json.dumps(query_outputs, indent=2, default=str), encoding="utf-8"
        )
        logger.info("Saved MongoDB explain benchmarks (%d queries) to %s", len(rows), csv_path)
        return {"benchmarks": rows, "query_count": len(rows)}
    finally:
        client.close()


if __name__ == "__main__":
    run_queries_and_explain_benchmark()
