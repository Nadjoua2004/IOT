"""Phase 8 integration tests on the 1,030-row real sample (ETL + ML + optional Docker DB assertions)."""

from __future__ import annotations

import pandas as pd
import pytest

from src import config
from src.ingest.pipeline import run_etl
from src.ml.features import LEAKAGE_COLUMNS, build_feature_dataframe
from src.ml.train import make_honest_scenario_split


def test_etl_and_ml_split_on_real_sample(tmp_path):
    """Run streaming ETL end-to-end on data/sample/ and verify exact counts & zero leakage."""
    proc_dir = tmp_path / "processed"
    rej_dir = tmp_path / "rejects"
    rep_dir = tmp_path / "reports"

    report = run_etl(
        raw_dir=config.DATA_DIR / "sample",
        processed_dir=proc_dir,
        rejects_dir=rej_dir,
        reports_dir=rep_dir,
        dataset_size="sample",
    )
    assert report["totals"]["rows_read"] == 1030
    assert report["totals"]["rows_accepted"] == 1030
    assert report["totals"]["rows_rejected"] == 0

    parquet_path = proc_dir / "flows.parquet"
    assert parquet_path.exists()
    df = pd.read_parquet(parquet_path)
    assert len(df) == 1030
    assert df["_id"].nunique() == 1030

    feat_df, num_cols, cat_cols, _ = build_feature_dataframe(parquet_path=parquet_path)
    assert set(num_cols + cat_cols).isdisjoint(set(LEAKAGE_COLUMNS))

    train_idx, test_idx, train_scens, test_scens = make_honest_scenario_split(feat_df)
    assert len(train_idx) > 0 and len(test_idx) > 0
    assert set(train_scens).isdisjoint(set(test_scens))


def _docker_services_available() -> bool:
    try:
        from pymongo import MongoClient
        from neo4j import GraphDatabase
        import redis

        mc = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=1500)
        mc.admin.command("ping")
        mc.close()

        nd = GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD))
        nd.verify_connectivity()
        nd.close()

        rc = redis.Redis(
            host=config.REDIS_HOST,
            port=config.REDIS_PORT,
            password=config.REDIS_PASSWORD,
            socket_connect_timeout=1.5,
        )
        rc.ping()
        return True
    except Exception:  # noqa: BLE001
        return False


@pytest.mark.skipif(
    not _docker_services_available(),
    reason="Docker services (MongoDB/Neo4j/Redis) are not running. Start Docker Desktop and `docker compose up -d`.",
)
def test_full_docker_pipeline_counts_on_sample():
    """Verify live MongoDB, Neo4j, and Redis counts on the 1,030-row sample."""
    from src.mongo.indexes import get_mongo_client
    from src.graph.load import get_neo4j_driver
    from src.redis.keys import get_redis_client, key_stream

    mc = get_mongo_client()
    try:
        db = mc[config.MONGO_DB]
        assert db["flows"].count_documents({}) == 1030
        assert db["hosts"].count_documents({}) > 0
    finally:
        mc.close()

    driver = get_neo4j_driver()
    try:
        with driver.session() as session:
            hosts = session.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
            edges = session.run("MATCH ()-[r:CONNECTED_TO]->() RETURN count(r) AS c").single()["c"]
            assert hosts > 0
            assert edges > 0
    finally:
        driver.close()

    r = get_redis_client()
    assert r.xlen(key_stream()) > 0
