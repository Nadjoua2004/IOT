"""Feature engineering and strict leakage removal for IoT-23 ML (Phase 6)."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd

from src import config
from src.utils.logging_utils import get_logger

logger = get_logger("phase6.ml.features")

# Columns that MUST NEVER enter the model (capture/identity leakage!)
LEAKAGE_COLUMNS = [
    "_id",
    "uid",
    "ts",
    "ts_epoch",
    "src_ip",
    "dst_ip",
    "source_file",
    "scenario_id",
    "line_number",
    "ingestion_run_id",
    "ingested_at",
    "parser_version",
    "label_binary",
    "label_detailed",
    "label_raw",
    "detailed_label_raw",
    "tunnel_parents",
    "local_orig",
    "local_resp",
]

CATEGORICAL_FEATURES = ["proto", "service", "conn_state", "history"]

NUMERIC_FEATURES = [
    "src_port",
    "dst_port",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "missed_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "duration_missing",
    "bytes_missing",
    "total_bytes",
    "total_pkts",
    "bytes_ratio",
    "pkts_ratio",
    "bytes_per_sec",
    "scan_like_flag",
]

OPTIONAL_GRAPH_FEATURES = [
    "src_in_degree",
    "src_out_degree",
    "src_distinct_peers",
    "src_pagerank",
]


def build_feature_dataframe(
    parquet_path: Path | None = None,
    graph_features_path: Path | None = None,
    min_multiclass_count: int = 10,
) -> Tuple[pd.DataFrame, List[str], List[str], Dict[str, object]]:
    """Build clean behavioral feature table with leakage columns separated from X.

    Returns:
      - full_df: DataFrame containing features + `scenario_id`, `y_binary`, `y_multiclass`
      - num_cols: numeric feature column names
      - cat_cols: categorical feature column names
      - metadata: info about merged rare classes & whether graph features were attached
    """
    parquet_path = parquet_path or (config.PROCESSED_DIR / "flows.parquet")
    if not parquet_path.exists():
        raise FileNotFoundError(f"Cleaned Parquet not found: {parquet_path}. Run Phase 2 ETL first.")

    df = pd.read_parquet(parquet_path)

    # Derived behavioral features (no IP/time/scenario leakage)
    dur = df["duration"].astype(float)
    ob = df["orig_bytes"].astype(float)
    rb = df["resp_bytes"].astype(float)
    op = df["orig_pkts"].fillna(0).astype(float)
    rp = df["resp_pkts"].fillna(0).astype(float)

    df["duration_missing"] = dur.isna().astype(int)
    df["bytes_missing"] = (ob.isna() | rb.isna()).astype(int)
    df["duration"] = dur.fillna(0.0)
    df["orig_bytes"] = ob.fillna(0.0)
    df["resp_bytes"] = rb.fillna(0.0)
    df["missed_bytes"] = df["missed_bytes"].fillna(0).astype(float)
    df["orig_pkts"] = op
    df["resp_pkts"] = rp
    df["orig_ip_bytes"] = df["orig_ip_bytes"].fillna(0).astype(float)
    df["resp_ip_bytes"] = df["resp_ip_bytes"].fillna(0).astype(float)

    df["total_bytes"] = df["orig_bytes"] + df["resp_bytes"]
    df["total_pkts"] = df["orig_pkts"] + df["resp_pkts"]
    df["bytes_ratio"] = df["orig_bytes"] / (df["total_bytes"] + 1.0)
    df["pkts_ratio"] = df["orig_pkts"] / (df["total_pkts"] + 1.0)
    df["bytes_per_sec"] = df["total_bytes"] / (df["duration"] + 1e-3)
    df["scan_like_flag"] = ((df["history"].fillna("") == "S") & (df["resp_pkts"] == 0)).astype(int)

    # Clean categoricals
    for col in CATEGORICAL_FEATURES:
        df[col] = df[col].fillna("missing").astype(str)

    num_cols = list(NUMERIC_FEATURES)
    cat_cols = list(CATEGORICAL_FEATURES)

    # Optionally join Neo4j host graph features if available
    graph_features_path = graph_features_path or (config.PROCESSED_DIR / "host_graph_features.parquet")
    graph_attached = False
    if graph_features_path.exists():
        gdf = pd.read_parquet(graph_features_path)[
            ["ip", "in_degree", "out_degree", "distinct_peers", "pagerank"]
        ].rename(
            columns={
                "ip": "src_ip",
                "in_degree": "src_in_degree",
                "out_degree": "src_out_degree",
                "distinct_peers": "src_distinct_peers",
                "pagerank": "src_pagerank",
            }
        )
        df = df.merge(gdf, on="src_ip", how="left")
        for gcol in OPTIONAL_GRAPH_FEATURES:
            df[gcol] = df[gcol].fillna(0.0).astype(float)
        num_cols.extend(OPTIONAL_GRAPH_FEATURES)
        graph_attached = True
        logger.info("Attached %d Neo4j host graph features to ML feature table.", len(OPTIONAL_GRAPH_FEATURES))

    # Binary target (1 = malicious, 0 = benign)
    df["y_binary"] = (df["label_binary"] == "malicious").astype(int)

    # Multi-class target (merge very rare classes < min_multiclass_count into 'other')
    counts = df["label_detailed"].value_counts()
    rare_classes = sorted(counts[counts < min_multiclass_count].index.tolist())
    df["y_multiclass"] = np.where(df["label_detailed"].isin(rare_classes), "other", df["label_detailed"])

    keep_cols = num_cols + cat_cols + ["scenario_id", "y_binary", "y_multiclass"]
    out_df = df[keep_cols].copy()

    # Safety assertion: zero leakage columns in feature list
    feature_set = set(num_cols + cat_cols)
    leaked = feature_set.intersection(LEAKAGE_COLUMNS)
    assert not leaked, f"Leakage columns detected in feature set: {leaked}"

    meta = {
        "rows": len(out_df),
        "numeric_features": num_cols,
        "categorical_features": cat_cols,
        "graph_features_attached": graph_attached,
        "leakage_columns_excluded": LEAKAGE_COLUMNS,
        "rare_multiclass_merged_into_other": rare_classes,
        "min_multiclass_count": min_multiclass_count,
        "binary_class_counts": {
            "benign": int((out_df["y_binary"] == 0).sum()),
            "malicious": int((out_df["y_binary"] == 1).sum()),
        },
        "multiclass_counts": out_df["y_multiclass"].value_counts().to_dict(),
    }
    return out_df, num_cols, cat_cols, meta
