"""Replay cleaned IoT-23 flows in timestamp order through Redis Streams (Phase 5)."""

from __future__ import annotations

import time
from typing import Any, Dict

import pandas as pd

from src import config
from src.redis.keys import get_redis_client, key_alerts, key_stream
from src.utils.logging_utils import get_logger

logger = get_logger("phase5.redis.replay")


def replay_flows_to_stream(
    speed_factor: str | float = "max",
    maxlen: int = 50_000,
    max_events: int | None = None,
    clean_first: bool = True,
) -> Dict[str, Any]:
    """Produce flows into Redis Stream in ts order with optional replay speed & MAXLEN trimming."""
    parquet_path = config.PROCESSED_DIR / "flows.parquet"
    if not parquet_path.exists():
        raise FileNotFoundError(f"Cleaned Parquet not found: {parquet_path}. Run Phase 2 ETL first.")

    df = pd.read_parquet(
        parquet_path,
        columns=[
            "_id",
            "ts_epoch",
            "src_ip",
            "dst_ip",
            "dst_port",
            "proto",
            "orig_ip_bytes",
            "label_binary",
            "label_detailed",
            "scenario_id",
        ],
    ).sort_values("ts_epoch", ascending=True)

    if max_events is not None:
        df = df.head(max_events)

    r = get_redis_client()
    stream_name = key_stream()
    alerts_name = key_alerts()

    if clean_first:
        r.delete(stream_name, alerts_name)

    mem_before = r.info("memory").get("used_memory", 0)
    t0 = time.perf_counter()
    produced = 0
    prev_ts: float | None = None

    pipe = r.pipeline(transaction=False)
    batch_flush = 500 if speed_factor == "max" else 1

    for row in df.rename(columns={"_id": "flow_id"}).itertuples(index=False):
        ts_val = float(row.ts_epoch)
        if speed_factor != "max" and prev_ts is not None:
            factor = float(speed_factor)
            if factor > 0:
                delta = max(0.0, ts_val - prev_ts) / factor
                if delta > 0:
                    time.sleep(min(delta, 0.25))  # cap per-gap sleep for demo responsiveness
        prev_ts = ts_val

        event = {
            "flow_id": str(row.flow_id),
            "ts_epoch": f"{ts_val:.6f}",
            "src_ip": str(row.src_ip),
            "dst_ip": str(row.dst_ip),
            "dst_port": str(int(row.dst_port)),
            "proto": str(row.proto),
            "orig_ip_bytes": str(int(row.orig_ip_bytes or 0)),
            "label_binary": str(row.label_binary),
            "label_detailed": str(row.label_detailed),
            "scenario_id": str(row.scenario_id),
            "produced_at": f"{time.time():.6f}",
        }
        pipe.xadd(stream_name, event, maxlen=maxlen, approximate=True)
        produced += 1
        if produced % batch_flush == 0:
            pipe.execute()

    if produced % batch_flush != 0:
        pipe.execute()

    elapsed = max(time.perf_counter() - t0, 1e-6)
    mem_after = r.info("memory").get("used_memory", 0)
    stream_len = r.xlen(stream_name)

    metrics = {
        "stream_name": stream_name,
        "speed_factor": str(speed_factor),
        "maxlen": maxlen,
        "events_produced": produced,
        "stream_length_after_maxlen": stream_len,
        "trimmed_events": max(0, produced - stream_len),
        "produce_seconds": round(elapsed, 4),
        "events_per_sec_produced": round(produced / elapsed, 2),
        "memory_before_bytes": mem_before,
        "memory_after_bytes": mem_after,
    }
    logger.info(
        "Redis replay produced %d events in %.3fs (%.0f events/s, xlen=%d)",
        produced,
        elapsed,
        metrics["events_per_sec_produced"],
        stream_len,
    )
    return metrics


if __name__ == "__main__":
    replay_flows_to_stream(speed_factor="max", clean_first=True)
