"""Build aggregated `hosts` collection in MongoDB for Neo4j & ML reuse (Phase 3)."""

from __future__ import annotations

import time
from typing import Dict

from src import config
from src.mongo.indexes import get_mongo_client
from src.utils.logging_utils import get_logger

logger = get_logger("phase3.mongo.hosts")


def build_hosts_collection() -> Dict[str, float | int]:
    """Aggregate flows per source IP into the `hosts` collection via $merge."""
    client = get_mongo_client()
    try:
        db = client[config.MONGO_DB]
        db["hosts"].drop()
        t0 = time.perf_counter()

        pipeline = [
            {
                "$group": {
                    "_id": "$src.ip",
                    "flow_count": {"$sum": 1},
                    "total_orig_bytes": {"$sum": {"$ifNull": ["$stats.orig_bytes", 0]}},
                    "total_resp_bytes": {"$sum": {"$ifNull": ["$stats.resp_bytes", 0]}},
                    "distinct_peers_set": {"$addToSet": "$dst.ip"},
                    "distinct_dst_ports_set": {"$addToSet": "$dst.port"},
                    "first_seen": {"$min": "$ts"},
                    "last_seen": {"$max": "$ts"},
                    "malicious_flows": {
                        "$sum": {"$cond": [{"$eq": ["$label.binary", "malicious"]}, 1, 0]}
                    },
                    "scenarios": {"$addToSet": "$meta.scenario"},
                }
            },
            {
                "$project": {
                    "ip": "$_id",
                    "flow_count": 1,
                    "total_orig_bytes": 1,
                    "total_resp_bytes": 1,
                    "total_bytes": {"$add": ["$total_orig_bytes", "$total_resp_bytes"]},
                    "distinct_peers": {"$size": "$distinct_peers_set"},
                    "distinct_dst_ports": {"$size": "$distinct_dst_ports_set"},
                    "first_seen": 1,
                    "last_seen": 1,
                    "malicious_flows": 1,
                    "malicious_ratio": {
                        "$cond": [
                            {"$gt": ["$flow_count", 0]},
                            {"$divide": ["$malicious_flows", "$flow_count"]},
                            0.0,
                        ]
                    },
                    "scenarios": 1,
                }
            },
            {"$merge": {"into": "hosts", "on": "_id", "whenMatched": "replace", "whenNotMatched": "insert"}},
        ]
        list(db["flows"].aggregate(pipeline, allowDiskUse=True))
        elapsed = round(time.perf_counter() - t0, 4)
        host_count = db["hosts"].count_documents({})
        logger.info("Built hosts collection: %d hosts in %.4fs", host_count, elapsed)
        return {"hosts_count": host_count, "elapsed_seconds": elapsed}
    finally:
        client.close()


if __name__ == "__main__":
    build_hosts_collection()
