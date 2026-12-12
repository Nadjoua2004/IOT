"""MongoDB document mapping helpers for IoT-23 flows (Phase 3)."""

from __future__ import annotations

import math
from typing import Any, Dict

import pandas as pd


def _clean_val(val: Any) -> Any:
    """Convert pandas NA / NaN / Timestamp into native BSON-compatible Python types."""
    if val is None:
        return None
    if isinstance(val, pd.Timestamp):
        return val.to_pydatetime()
    if isinstance(val, float) and math.isnan(val):
        return None
    if pd.isna(val):
        return None
    if hasattr(val, "item"):
        return val.item()
    return val


def row_to_flow_document(row: Dict[str, Any]) -> Dict[str, Any]:
    """Convert one cleaned Parquet row dict into the Phase 3 MongoDB flow document."""
    return {
        "_id": _clean_val(row["_id"]),
        "ts": _clean_val(row["ts"]),
        "ts_epoch": _clean_val(row["ts_epoch"]),
        "uid": _clean_val(row["uid"]),
        "src": {
            "ip": _clean_val(row["src_ip"]),
            "port": _clean_val(row["src_port"]),
        },
        "dst": {
            "ip": _clean_val(row["dst_ip"]),
            "port": _clean_val(row["dst_port"]),
        },
        "proto": _clean_val(row["proto"]),
        "service": _clean_val(row["service"]),
        "conn_state": _clean_val(row["conn_state"]),
        "history": _clean_val(row["history"]),
        "stats": {
            "duration": _clean_val(row["duration"]),
            "orig_bytes": _clean_val(row["orig_bytes"]),
            "resp_bytes": _clean_val(row["resp_bytes"]),
            "missed_bytes": _clean_val(row["missed_bytes"]),
            "orig_pkts": _clean_val(row["orig_pkts"]),
            "orig_ip_bytes": _clean_val(row["orig_ip_bytes"]),
            "resp_pkts": _clean_val(row["resp_pkts"]),
            "resp_ip_bytes": _clean_val(row["resp_ip_bytes"]),
        },
        "label": {
            "binary": _clean_val(row["label_binary"]),
            "detailed": _clean_val(row["label_detailed"]),
            "raw": _clean_val(row["label_raw"]),
            "detailed_raw": _clean_val(row["detailed_label_raw"]),
        },
        "meta": {
            "scenario": _clean_val(row["scenario_id"]),
            "source_file": _clean_val(row["source_file"]),
            "line_number": _clean_val(row["line_number"]),
            "run_id": _clean_val(row["ingestion_run_id"]),
            "ingested_at": _clean_val(row["ingested_at"]),
            "parser_version": _clean_val(row["parser_version"]),
        },
    }
