"""Phase 7: Full 8 GB tier (65k / 10 scenarios) vs 20 GB tier (353k / 23 scenarios) comparison.

Runs the IDENTICAL pipeline on both tiers (MongoDB, Neo4j, Redis, RF & XGBoost on the
exact same 5 fixed held-out test scenarios over 3 seeds) plus the 10/25/50/75/100% learning curve.
"""

from __future__ import annotations

import csv
import ctypes
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import time
from typing import Any, Dict, List

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from pymongo import ASCENDING, MongoClient
from pymongo.errors import BulkWriteError
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, f1_score, recall_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from xgboost import XGBClassifier

from src import config
from src.graph.load import create_constraints, get_neo4j_driver
from src.ml.features import build_feature_dataframe
from src.mongo.indexes import FLOW_INDEX_SPECS, get_mongo_client
from src.mongo.queries import get_aggregation_queries
from src.mongo.schema import row_to_flow_document
from src.redis.keys import get_redis_client
from src.utils.logging_utils import get_logger

logger = get_logger("phase7.compare")

SEEDS = [42, 102, 202]
FRACTIONS = [0.10, 0.25, 0.50, 0.75, 1.00]


def _get_peak_rss_mb() -> float:
    """Return Windows process PeakWorkingSetSize in MB (stdlib ctypes, no extra deps)."""
    try:
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return round(counters.PeakWorkingSetSize / (1024 * 1024), 1)
    except Exception:  # noqa: BLE001
        pass
    return 0.0


def _p95(vals: List[float]) -> float:
    s = sorted(vals)
    return s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))]


def _benchmark_mongodb_tier(tier: str, parquet_path: Path) -> Dict[str, Any]:
    db_name = f"{config.MONGO_DB.rsplit('_', 1)[0]}_{tier}"
    client = get_mongo_client()
    try:
        db = client[db_name]
        db["flows"].drop()
        t0 = time.perf_counter()
        inserted = 0
        pf = pq.ParquetFile(parquet_path)
        for batch in pf.iter_batches(batch_size=25_000):
            docs = [row_to_flow_document(r) for r in batch.to_pylist()]
            try:
                res = db["flows"].insert_many(docs, ordered=False)
                inserted += len(res.inserted_ids)
            except BulkWriteError as bwe:
                inserted += bwe.details.get("nInserted", 0)
        load_sec = time.perf_counter() - t0

        # Build indexes AFTER load
        t_idx = time.perf_counter()
        for name, keys in FLOW_INDEX_SPECS:
            db["flows"].create_index(keys, name=name)
        idx_sec = time.perf_counter() - t_idx

        cstats = db.command("collStats", "flows")
        data_mb = round(cstats.get("size", 0) / (1024 * 1024), 2)
        idx_mb = round(cstats.get("totalIndexSize", 0) / (1024 * 1024), 2)

        # Measure query latency (p50 & p95) across core queries (3 runs each)
        sample_doc = db["flows"].find_one({}, {"meta.scenario": 1, "src.ip": 1})
        queries = get_aggregation_queries(
            sample_scenario=sample_doc["meta"]["scenario"],
            sample_src_ip=sample_doc["src"]["ip"],
        )
        all_lat_ms: List[float] = []
        for qname in (
            "q01_top_talkers",
            "q03_label_distribution_per_scenario",
            "q04_top_malicious_dst_ports",
            "q07_conn_state_benign_vs_malicious",
            "q11_selective_scenario_malicious",
            "q12_selective_src_ip_timeline",
            "q13_selective_port_23",
        ):
            pipeline = queries[qname]
            for _ in range(3):
                tq = time.perf_counter()
                list(db["flows"].aggregate(pipeline, allowDiskUse=True))
                all_lat_ms.append((time.perf_counter() - tq) * 1000.0)

        logger.info(
            "MongoDB [%s]: %d rows in %.2fs (%.0f rows/s) | data=%.1f MB + idx=%.1f MB | q_p50=%.1f ms, q_p95=%.1f ms",
            tier,
            inserted,
            load_sec,
            inserted / max(load_sec, 1e-6),
            data_mb,
            idx_mb,
            statistics.median(all_lat_ms),
            _p95(all_lat_ms),
        )
        return {
            "db_name": db_name,
            "rows": inserted,
            "load_seconds": round(load_sec, 2),
            "index_seconds": round(idx_sec, 2),
            "ingest_rows_per_sec": round(inserted / max(load_sec, 1e-6), 1),
            "data_size_mb": data_mb,
            "index_size_mb": idx_mb,
            "query_p50_ms": round(statistics.median(all_lat_ms), 2),
            "query_p95_ms": round(_p95(all_lat_ms), 2),
        }
    finally:
        client.close()


def _benchmark_neo4j_tier(tier: str, db_name: str) -> Dict[str, Any]:
    import ipaddress

    mc = get_mongo_client()
    try:
        db = mc[db_name]
        pipeline = [
            {
                "$group": {
                    "_id": {"scenario": "$meta.scenario", "src_ip": "$src.ip", "dst_ip": "$dst.ip"},
                    "flows": {"$sum": 1},
                    "bytes": {"$sum": {"$add": [{"$ifNull": ["$stats.orig_bytes", 0]}, {"$ifNull": ["$stats.resp_bytes", 0]}]}},
                    "pkts": {"$sum": {"$add": [{"$ifNull": ["$stats.orig_pkts", 0]}, {"$ifNull": ["$stats.resp_pkts", 0]}]}},
                    "malicious_flows": {"$sum": {"$cond": [{"$eq": ["$label.binary", "malicious"]}, 1, 0]}},
                    "first_ts": {"$min": "$ts_epoch"},
                    "last_ts": {"$max": "$ts_epoch"},
                }
            }
        ]
        raw_edges = list(db["flows"].aggregate(pipeline, allowDiskUse=True))
    finally:
        mc.close()

    def _priv(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    edges = [
        {
            "scenario": d["_id"]["scenario"],
            "src_ip": d["_id"]["src_ip"],
            "src_internal": _priv(d["_id"]["src_ip"]),
            "dst_ip": d["_id"]["dst_ip"],
            "dst_internal": _priv(d["_id"]["dst_ip"]),
            "flows": int(d["flows"]),
            "bytes": int(d["bytes"]),
            "pkts": int(d["pkts"]),
            "malicious_flows": int(d["malicious_flows"]),
            "malicious_ratio": round(int(d["malicious_flows"]) / max(int(d["flows"]), 1), 6),
            "first_ts": float(d["first_ts"]),
            "last_ts": float(d["last_ts"]),
        }
        for d in raw_edges
    ]

    driver = get_neo4j_driver()
    try:
        with driver.session() as session:
            # Batch-delete previous graph safely in small 2,000-node transactions
            while True:
                deleted = session.run(
                    "MATCH (n) WITH n LIMIT 2000 DETACH DELETE n RETURN count(n) AS c"
                ).single()["c"]
                if deleted == 0:
                    break

        create_constraints(driver)
        cypher = """
        UNWIND $batch AS row
        MERGE (src:Host {ip: row.src_ip})
          ON CREATE SET src.internal = row.src_internal
        MERGE (dst:Host {ip: row.dst_ip})
          ON CREATE SET dst.internal = row.dst_internal
        MERGE (src)-[r:CONNECTED_TO {scenario: row.scenario}]->(dst)
        SET r.flows = row.flows, r.bytes = row.bytes, r.pkts = row.pkts,
            r.malicious_flows = row.malicious_flows, r.malicious_ratio = row.malicious_ratio,
            r.first_ts = row.first_ts, r.last_ts = row.last_ts
        """
        t0 = time.perf_counter()
        with driver.session() as session:
            for i in range(0, len(edges), 2000):
                session.run(cypher, batch=edges[i : i + 2000])
        elapsed = round(time.perf_counter() - t0, 2)

        with driver.session() as session:
            nodes = session.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
            rels = session.run("MATCH ()-[r:CONNECTED_TO]->() RETURN count(r) AS c").single()["c"]

        logger.info("Neo4j [%s]: nodes=%d, edges=%d in %.2fs", tier, nodes, rels, elapsed)
        return {"nodes": nodes, "edges": rels, "load_seconds": elapsed}
    finally:
        driver.close()


def _benchmark_redis_tier(tier: str, parquet_path: Path) -> Dict[str, Any]:
    df = pd.read_parquet(
        parquet_path,
        columns=["_id", "ts_epoch", "src_ip", "dst_ip", "dst_port", "proto", "orig_ip_bytes", "label_binary", "scenario_id"],
    ).sort_values("ts_epoch", ascending=True)

    r = get_redis_client()
    stream_name = f"stream:iot23:phase7:{tier}"
    r.delete(stream_name)

    t0 = time.perf_counter()
    pipe = r.pipeline(transaction=False)
    produced = 0
    for row in df.rename(columns={"_id": "flow_id"}).itertuples(index=False):
        pipe.xadd(
            stream_name,
            {
                "flow_id": str(row.flow_id),
                "ts_epoch": f"{float(row.ts_epoch):.6f}",
                "src_ip": str(row.src_ip),
                "dst_ip": str(row.dst_ip),
                "dst_port": str(int(row.dst_port)),
                "proto": str(row.proto),
                "label": str(row.label_binary),
                "scenario": str(row.scenario_id),
            },
            maxlen=50_000,
            approximate=True,
        )
        produced += 1
        if produced % 1000 == 0:
            pipe.execute()
    if produced % 1000 != 0:
        pipe.execute()
    elapsed = max(time.perf_counter() - t0, 1e-6)
    throughput = round(produced / elapsed, 1)
    mem_human = r.info("memory").get("used_memory_human", "0B")
    r.delete(stream_name)

    logger.info("Redis [%s]: produced %d events in %.2fs (%.0f events/s, mem=%s)", tier, produced, elapsed, throughput, mem_human)
    return {
        "events_produced": produced,
        "elapsed_seconds": round(elapsed, 2),
        "throughput_events_per_sec": throughput,
        "memory_human": mem_human,
    }


def _build_prep(num_cols: List[str], cat_cols: List[str]) -> ColumnTransformer:
    return ColumnTransformer(
        transformers=[
            ("num", "passthrough", num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), cat_cols),
        ]
    )


def _eval_ml_tier(
    tier: str,
    parquet_path: Path,
    fixed_test_scenarios: List[str],
    run_learning_curve: bool = False,
) -> Dict[str, Any]:
    df, num_cols, cat_cols, meta = build_feature_dataframe(
        parquet_path=parquet_path,
        graph_features_path=parquet_path.parent / "host_graph_features.parquet",
    )
    feature_cols = num_cols + cat_cols

    test_mask = df["scenario_id"].isin(fixed_test_scenarios).values
    train_df = df[~test_mask].reset_index(drop=True)
    test_df = df[test_mask].reset_index(drop=True)

    X_train_full = train_df[feature_cols]
    y_train_full = train_df["y_binary"].values
    X_test = test_df[feature_cols]
    y_test = test_df["y_binary"].values

    logger.info(
        "ML [%s]: train=%d rows (%d scenarios) | fixed_test=%d rows (%d scenarios)",
        tier,
        len(X_train_full),
        train_df["scenario_id"].nunique(),
        len(X_test),
        test_df["scenario_id"].nunique(),
    )

    def _fit_eval(X_tr, y_tr, model_name: str, seed: int) -> Dict[str, float]:
        if model_name == "RandomForest":
            clf = RandomForestClassifier(
                n_estimators=100, max_depth=14, class_weight="balanced", random_state=seed, n_jobs=-1
            )
        else:
            spw = float((y_tr == 0).sum() / max((y_tr == 1).sum(), 1))
            clf = XGBClassifier(
                n_estimators=120,
                max_depth=6,
                learning_rate=0.1,
                scale_pos_weight=spw,
                eval_metric="logloss",
                random_state=seed,
                n_jobs=-1,
            )
        pipe = Pipeline([("prep", _build_prep(num_cols, cat_cols)), ("clf", clf)])
        t0 = time.perf_counter()
        pipe.fit(X_tr, y_tr)
        train_sec = time.perf_counter() - t0
        y_pred = pipe.predict(X_test)
        y_score = pipe.predict_proba(X_test)[:, 1]
        return {
            "f1_macro": float(f1_score(y_test, y_pred, average="macro", zero_division=0)),
            "malicious_recall": float(recall_score(y_test, y_pred, zero_division=0)),
            "benign_recall": float(recall_score(y_test, y_pred, pos_label=0, zero_division=0)),
            "pr_auc": float(average_precision_score(y_test, y_score)),
            "roc_auc": float(roc_auc_score(y_test, y_score)),
            "train_seconds": train_sec,
        }

    # 3-seed evaluation on full tier training set
    tier_models: Dict[str, Dict[str, float]] = {}
    for model_name in ("RandomForest", "XGBoost"):
        runs = [_fit_eval(X_train_full, y_train_full, model_name, seed) for seed in SEEDS]
        tier_models[model_name] = {
            "f1_macro_mean": round(float(np.mean([r["f1_macro"] for r in runs])), 4),
            "f1_macro_std": round(float(np.std([r["f1_macro"] for r in runs])), 4),
            "minority_recall_mean": round(float(np.mean([r["malicious_recall"] for r in runs])), 4),
            "minority_recall_std": round(float(np.std([r["malicious_recall"] for r in runs])), 4),
            "benign_recall_mean": round(float(np.mean([r["benign_recall"] for r in runs])), 4),
            "pr_auc_mean": round(float(np.mean([r["pr_auc"] for r in runs])), 4),
            "pr_auc_std": round(float(np.std([r["pr_auc"] for r in runs])), 4),
            "roc_auc_mean": round(float(np.mean([r["roc_auc"] for r in runs])), 4),
            "train_seconds_mean": round(float(np.mean([r["train_seconds"] for r in runs])), 2),
        }
        logger.info(
            "  [%s] %-12s | F1=%.4f±%.4f | Recall=%.4f | PR-AUC=%.4f | ROC-AUC=%.4f | %.2fs",
            tier,
            model_name,
            tier_models[model_name]["f1_macro_mean"],
            tier_models[model_name]["f1_macro_std"],
            tier_models[model_name]["minority_recall_mean"],
            tier_models[model_name]["pr_auc_mean"],
            tier_models[model_name]["roc_auc_mean"],
            tier_models[model_name]["train_seconds_mean"],
        )

    learning_curve: List[Dict[str, Any]] = []
    if run_learning_curve:
        pos_idx = np.where(y_train_full == 1)[0]
        neg_idx = np.where(y_train_full == 0)[0]
        for frac in FRACTIONS:
            n_rows = int(round(len(X_train_full) * frac))
            for model_name in ("RandomForest", "XGBoost"):
                runs = []
                for seed in SEEDS:
                    rng = np.random.RandomState(seed)
                    sub_idx = np.concatenate(
                        [
                            rng.choice(pos_idx, size=max(10, int(round(len(pos_idx) * frac))), replace=False),
                            rng.choice(neg_idx, size=max(10, int(round(len(neg_idx) * frac))), replace=False),
                        ]
                    )
                    runs.append(_fit_eval(X_train_full.iloc[sub_idx], y_train_full[sub_idx], model_name, seed))
                learning_curve.append(
                    {
                        "fraction_pct": int(frac * 100),
                        "train_rows": n_rows,
                        "model": model_name,
                        "f1_macro_mean": round(float(np.mean([r["f1_macro"] for r in runs])), 4),
                        "f1_macro_std": round(float(np.std([r["f1_macro"] for r in runs])), 4),
                        "minority_recall_mean": round(float(np.mean([r["malicious_recall"] for r in runs])), 4),
                        "minority_recall_std": round(float(np.std([r["malicious_recall"] for r in runs])), 4),
                        "pr_auc_mean": round(float(np.mean([r["pr_auc"] for r in runs])), 4),
                        "pr_auc_std": round(float(np.std([r["pr_auc"] for r in runs])), 4),
                        "train_seconds_mean": round(float(np.mean([r["train_seconds"] for r in runs])), 2),
                    }
                )
        logger.info("Completed 10/25/50/75/100%% learning curve over 3 seeds (%d rows).", len(learning_curve))

    return {
        "train_rows": int(len(X_train_full)),
        "test_rows": int(len(X_test)),
        "models": tier_models,
        "learning_curve": learning_curve,
    }


def run_phase7_comparison() -> Dict[str, Any]:
    p_small = config.DATA_DIR / "processed" / "8gb" / "flows.parquet"
    p_large = config.DATA_DIR / "processed" / "20gb" / "flows.parquet"
    summary_file = config.PROJECT_ROOT / "docs" / "phase7_extraction_summary.json"
    out_dir = config.PROJECT_ROOT / "reports" / "phase7"
    out_dir.mkdir(parents=True, exist_ok=True)

    ext = json.loads(summary_file.read_text(encoding="utf-8"))
    fixed_test = ext["fixed_test_scenarios"]

    # Run identical benchmarks on 8gb (65k / 10 scenarios) and 20gb (353k / 23 scenarios)
    m_small = _benchmark_mongodb_tier("8gb", p_small)
    n_small = _benchmark_neo4j_tier("8gb", m_small["db_name"])
    r_small = _benchmark_redis_tier("8gb", p_small)
    ml_small = _eval_ml_tier("8gb", p_small, fixed_test, run_learning_curve=False)
    ram_small = _get_peak_rss_mb()

    m_large = _benchmark_mongodb_tier("20gb", p_large)
    n_large = _benchmark_neo4j_tier("20gb", m_large["db_name"])
    r_large = _benchmark_redis_tier("20gb", p_large)
    ml_large = _eval_ml_tier("20gb", p_large, fixed_test, run_learning_curve=True)
    ram_large = _get_peak_rss_mb()

    # Build the exact Page 6–7 Comparison Table
    rf_s, rf_l = ml_small["models"]["RandomForest"], ml_large["models"]["RandomForest"]
    xgb_s, xgb_l = ml_small["models"]["XGBoost"], ml_large["models"]["XGBoost"]

    def _ratio(a: float, b: float) -> str:
        return f"{b / a:.2f}x" if a else "—"

    table_rows = [
        {
            "Metric": "Rows (flows)",
            "8 GB Tier (10 scenarios)": f"{m_small['rows']:,}",
            "20 GB Tier (All 23 scenarios)": f"{m_large['rows']:,}",
            "Gain / cost": _ratio(m_small["rows"], m_large["rows"]),
        },
        {
            "Metric": "Scenarios / detailed labels covered",
            "8 GB Tier (10 scenarios)": f"{len(ext['small_tier']['scenarios'])} / {len(ext['small_tier']['labels'])}",
            "20 GB Tier (All 23 scenarios)": f"{len(ext['large_tier']['scenarios'])} / {len(ext['large_tier']['labels'])}",
            "Gain / cost": f"+{len(ext['large_tier']['scenarios']) - len(ext['small_tier']['scenarios'])} scenarios, +{len(ext['large_tier']['labels']) - len(ext['small_tier']['labels'])} rare labels",
        },
        {
            "Metric": "MongoDB load + index time",
            "8 GB Tier (10 scenarios)": f"{m_small['load_seconds']}s + {m_small['index_seconds']}s",
            "20 GB Tier (All 23 scenarios)": f"{m_large['load_seconds']}s + {m_large['index_seconds']}s",
            "Gain / cost": _ratio(m_small["load_seconds"] + m_small["index_seconds"], m_large["load_seconds"] + m_large["index_seconds"]),
        },
        {
            "Metric": "MongoDB data + index size",
            "8 GB Tier (10 scenarios)": f"{m_small['data_size_mb']} MB + {m_small['index_size_mb']} MB",
            "20 GB Tier (All 23 scenarios)": f"{m_large['data_size_mb']} MB + {m_large['index_size_mb']} MB",
            "Gain / cost": _ratio(m_small["data_size_mb"] + m_small["index_size_mb"], m_large["data_size_mb"] + m_large["index_size_mb"]),
        },
        {
            "Metric": "Query latency p50 / p95",
            "8 GB Tier (10 scenarios)": f"{m_small['query_p50_ms']} ms / {m_small['query_p95_ms']} ms",
            "20 GB Tier (All 23 scenarios)": f"{m_large['query_p50_ms']} ms / {m_large['query_p95_ms']} ms",
            "Gain / cost": f"p50 {_ratio(m_small['query_p50_ms'], m_large['query_p50_ms'])}",
        },
        {
            "Metric": "Neo4j nodes / edges",
            "8 GB Tier (10 scenarios)": f"{n_small['nodes']:,} / {n_small['edges']:,}",
            "20 GB Tier (All 23 scenarios)": f"{n_large['nodes']:,} / {n_large['edges']:,}",
            "Gain / cost": f"edges {_ratio(n_small['edges'], n_large['edges'])}",
        },
        {
            "Metric": "Graph load time",
            "8 GB Tier (10 scenarios)": f"{n_small['load_seconds']} s",
            "20 GB Tier (All 23 scenarios)": f"{n_large['load_seconds']} s",
            "Gain / cost": _ratio(n_small["load_seconds"], n_large["load_seconds"]),
        },
        {
            "Metric": "Redis replay throughput (events/s)",
            "8 GB Tier (10 scenarios)": f"{r_small['throughput_events_per_sec']:,.0f}",
            "20 GB Tier (All 23 scenarios)": f"{r_large['throughput_events_per_sec']:,.0f}",
            "Gain / cost": _ratio(r_small["throughput_events_per_sec"], r_large["throughput_events_per_sec"]),
        },
        {
            "Metric": "Peak RAM (local benchmark / Colab ETL)",
            "8 GB Tier (10 scenarios)": f"{ram_small} MB (Colab: {ext['peak_ram_mb']} MB)",
            "20 GB Tier (All 23 scenarios)": f"{ram_large} MB (Colab: {ext['peak_ram_mb']} MB)",
            "Gain / cost": _ratio(ram_small, ram_large) if ram_small else "flat",
        },
        {
            "Metric": "RF: macro F1 / malicious recall (3 seeds)",
            "8 GB Tier (10 scenarios)": f"{rf_s['f1_macro_mean']:.4f}±{rf_s['f1_macro_std']:.4f} / {rf_s['minority_recall_mean']:.4f}",
            "20 GB Tier (All 23 scenarios)": f"{rf_l['f1_macro_mean']:.4f}±{rf_l['f1_macro_std']:.4f} / {rf_l['minority_recall_mean']:.4f}",
            "Gain / cost": f"F1 {rf_l['f1_macro_mean'] - rf_s['f1_macro_mean']:+.4f}",
        },
        {
            "Metric": "XGBoost: macro F1 / malicious recall (3 seeds)",
            "8 GB Tier (10 scenarios)": f"{xgb_s['f1_macro_mean']:.4f}±{xgb_s['f1_macro_std']:.4f} / {xgb_s['minority_recall_mean']:.4f}",
            "20 GB Tier (All 23 scenarios)": f"{xgb_l['f1_macro_mean']:.4f}±{xgb_l['f1_macro_std']:.4f} / {xgb_l['minority_recall_mean']:.4f}",
            "Gain / cost": f"F1 {xgb_l['f1_macro_mean'] - xgb_s['f1_macro_mean']:+.4f}",
        },
        {
            "Metric": "Training time (RF / XGBoost)",
            "8 GB Tier (10 scenarios)": f"{rf_s['train_seconds_mean']}s / {xgb_s['train_seconds_mean']}s",
            "20 GB Tier (All 23 scenarios)": f"{rf_l['train_seconds_mean']}s / {xgb_l['train_seconds_mean']}s",
            "Gain / cost": f"RF {_ratio(rf_s['train_seconds_mean'], rf_l['train_seconds_mean'])}, XGB {_ratio(xgb_s['train_seconds_mean'], xgb_l['train_seconds_mean'])}",
        },
    ]

    # Save CSV, Markdown, Learning Curve, and full JSON
    with (out_dir / "comparison_table.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(table_rows[0].keys()))
        w.writeheader()
        w.writerows(table_rows)

    with (out_dir / "learning_curve.csv").open("w", newline="", encoding="utf-8") as fh:
        lc = ml_large["learning_curve"]
        w = csv.DictWriter(fh, fieldnames=list(lc[0].keys()))
        w.writeheader()
        w.writerows(lc)

    md_lines = [
        "# Phase 7 Comparison: 8 GB Tier (10 Scenarios) vs 20 GB Tier (All 23 Scenarios)",
        "",
        f"- **Generated At (UTC):** `{datetime.now(timezone.utc).isoformat()}`",
        f"- **Fixed Held-Out Test Set (identical for both tiers):** `{ml_small['test_rows']:,}` rows across `{len(fixed_test)}` scenarios ({', '.join(fixed_test)})",
        f"- **Seeds:** `{SEEDS}`",
        "",
        "| Metric | 8 GB Tier (10 scenarios) | 20 GB Tier (All 23 scenarios) | Gain / cost |",
        "| --- | --- | --- | --- |",
    ]
    for row in table_rows:
        md_lines.append(
            f"| {row['Metric']} | {row['8 GB Tier (10 scenarios)']} | {row['20 GB Tier (All 23 scenarios)']} | {row['Gain / cost']} |"
        )
    (out_dir / "comparison_table.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    full_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fixed_test_scenarios": fixed_test,
        "small_8gb": {"mongo": m_small, "neo4j": n_small, "redis": r_small, "ml": ml_small, "peak_ram_mb": ram_small},
        "large_20gb": {"mongo": m_large, "neo4j": n_large, "redis": r_large, "ml": ml_large, "peak_ram_mb": ram_large},
        "table": table_rows,
    }
    (out_dir / "phase7_full_results.json").write_text(json.dumps(full_payload, indent=2), encoding="utf-8")
    logger.info("Phase 7 comparison complete! Saved reports to %s", out_dir)
    return full_payload


if __name__ == "__main__":
    run_phase7_comparison()
