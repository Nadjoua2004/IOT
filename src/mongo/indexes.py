"""MongoDB index management (created AFTER bulk loading) (Phase 3)."""

from __future__ import annotations

import time
from typing import Dict, List, Tuple

from pymongo import ASCENDING, MongoClient

from src import config
from src.utils.logging_utils import get_logger, retry_connection

logger = get_logger("phase3.mongo.indexes")

FLOW_INDEX_SPECS: List[Tuple[str, List[Tuple[str, int]]]] = [
    ("idx_ts", [("ts", ASCENDING)]),
    ("idx_src_ip_ts", [("src.ip", ASCENDING), ("ts", ASCENDING)]),
    ("idx_dst_ip_ts", [("dst.ip", ASCENDING), ("ts", ASCENDING)]),
    ("idx_scenario_label", [("meta.scenario", ASCENDING), ("label.binary", ASCENDING)]),
    ("idx_dst_port", [("dst.port", ASCENDING)]),
]


def get_mongo_client() -> MongoClient:
    def _connect() -> MongoClient:
        client = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
        return client

    return retry_connection(_connect, "MongoDB", logger=logger)


def create_flow_indexes(db=None) -> Dict[str, float]:
    """Create the 5 required secondary indexes on `flows` after bulk loading."""
    own_client = None
    if db is None:
        own_client = get_mongo_client()
        db = own_client[config.MONGO_DB]

    timings: Dict[str, float] = {}
    try:
        flows = db["flows"]
        for name, keys in FLOW_INDEX_SPECS:
            t0 = time.perf_counter()
            flows.create_index(keys, name=name)
            elapsed = round(time.perf_counter() - t0, 4)
            timings[name] = elapsed
            logger.info("Created index %s on flows in %.4fs", name, elapsed)
        db["hosts"].create_index([("malicious_ratio", ASCENDING)], name="idx_hosts_mal_ratio")
        db["rejects"].create_index([("reason_code", ASCENDING)], name="idx_rejects_reason")
    finally:
        if own_client is not None:
            own_client.close()
    return timings


def drop_secondary_indexes(db=None) -> None:
    """Drop secondary indexes on `flows` (keeps _id_) to measure unindexed explain() baselines."""
    own_client = None
    if db is None:
        own_client = get_mongo_client()
        db = own_client[config.MONGO_DB]
    try:
        db["flows"].drop_indexes()
        logger.info("Dropped secondary indexes on flows.")
    finally:
        if own_client is not None:
            own_client.close()


if __name__ == "__main__":
    create_flow_indexes()
