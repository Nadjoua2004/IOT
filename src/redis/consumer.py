"""Redis Streams consumer: counters, 60s sliding windows, HyperLogLog, 2 alert rules & scoring (Phase 5)."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List

import redis

from src import config
from src.redis.keys import (
    ALERT_TTL_SECONDS,
    COUNTER_TTL_SECONDS,
    WINDOW_TTL_SECONDS,
    get_redis_client,
    key_alerts,
    key_cnt_bytes,
    key_cnt_flows,
    key_cnt_malicious,
    key_cnt_proto,
    key_hll_dsts,
    key_hll_ports,
    key_sliding_window,
    key_stream,
    minute_bucket,
)
from src.redis.replay import replay_flows_to_stream
from src.utils.logging_utils import get_logger

logger = get_logger("phase5.redis.consumer")


def _pr_f1(tp: int, fp: int, fn: int) -> Dict[str, float | int]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def consume_stream_and_evaluate(
    group_name: str = "iot23_detectors",
    consumer_name: str = "worker_1",
    batch_size: int = 200,
    port_scan_threshold: int = 8,
    dst_scan_threshold: int = 10,
    burst_60s_threshold: int = 20,
    window_seconds: float = 60.0,
) -> Dict[str, Any]:
    """Read stream via XREADGROUP + XACK, update counters/ZSET/HLL, evaluate 2 alert rules & score them."""
    r = get_redis_client()
    stream_name = key_stream()
    alerts_key = key_alerts()

    # Reset consumer group from start of stream (idempotent replay evaluation)
    try:
        r.xgroup_destroy(stream_name, group_name)
    except redis.ResponseError:
        pass
    r.xgroup_create(stream_name, group_name, id="0", mkstream=True)

    # Clean previous counters/windows/alerts for clean measurement
    for pattern in ("cnt:*", "win:*", "hll:*"):
        for k in r.scan_iter(match=pattern, count=500):
            r.delete(k)
    r.delete(alerts_key)

    consumed = 0
    latencies_ms: List[float] = []
    # Confusion trackers for Rule 1 (scan), Rule 2 (burst), and Combined
    stats = {
        "rule1_scan": {"tp": 0, "fp": 0, "fn": 0},
        "rule2_burst": {"tp": 0, "fp": 0, "fn": 0},
        "combined": {"tp": 0, "fp": 0, "fn": 0},
    }
    alerts_triggered = 0
    t0 = time.perf_counter()

    while True:
        response = r.xreadgroup(
            groupname=group_name,
            consumername=consumer_name,
            streams={stream_name: ">"},
            count=batch_size,
            block=200,
        )
        if not response:
            break

        ack_ids: List[str] = []
        for _sname, messages in response:
            for msg_id, fields in messages:
                ack_ids.append(msg_id)
                consumed += 1

                ts_epoch = float(fields["ts_epoch"])
                produced_at = float(fields.get("produced_at", time.time()))
                latencies_ms.append(max(0.0, (time.time() - produced_at) * 1000.0))

                scenario = fields["scenario_id"]
                src_ip = fields["src_ip"]
                dst_ip = fields["dst_ip"]
                dst_port = fields["dst_port"]
                proto = fields["proto"]
                ip_bytes = int(fields["orig_ip_bytes"])
                is_malicious = fields["label_binary"] == "malicious"
                mb = minute_bucket(ts_epoch)

                # 1. Minute counters (INCR / INCRBY / HINCRBY + TTL)
                k_flows = key_cnt_flows(scenario, mb)
                k_bytes = key_cnt_bytes(scenario, mb)
                k_proto = key_cnt_proto(scenario, mb)

                pipe = r.pipeline(transaction=False)
                pipe.incr(k_flows)
                pipe.expire(k_flows, COUNTER_TTL_SECONDS)
                pipe.incrby(k_bytes, ip_bytes)
                pipe.expire(k_bytes, COUNTER_TTL_SECONDS)
                pipe.hincrby(k_proto, proto, 1)
                pipe.expire(k_proto, COUNTER_TTL_SECONDS)
                if is_malicious:
                    k_mal = key_cnt_malicious(scenario, mb)
                    pipe.incr(k_mal)
                    pipe.expire(k_mal, COUNTER_TTL_SECONDS)

                # 2. 60-second sliding window (Sorted Set)
                k_win = key_sliding_window(src_ip)
                pipe.zadd(k_win, {f"{fields['flow_id']}:{msg_id}": ts_epoch})
                pipe.zremrangebyscore(k_win, "-inf", ts_epoch - window_seconds)
                pipe.zcard(k_win)
                pipe.expire(k_win, WINDOW_TTL_SECONDS)

                # 3. HyperLogLog distinct ports & distinct destination IPs
                k_hll_p = key_hll_ports(src_ip, mb)
                k_hll_d = key_hll_dsts(src_ip, mb)
                pipe.pfadd(k_hll_p, dst_port)
                pipe.expire(k_hll_p, WINDOW_TTL_SECONDS)
                pipe.pfcount(k_hll_p)
                pipe.pfadd(k_hll_d, dst_ip)
                pipe.expire(k_hll_d, WINDOW_TTL_SECONDS)
                pipe.pfcount(k_hll_d)

                res = pipe.execute()
                # Extract ZCARD, PFCOUNT(ports), PFCOUNT(dsts) from end of pipeline response
                distinct_dsts = int(res[-1])
                distinct_ports = int(res[-4])
                win_flows_60s = int(res[-8])

                # 4. Evaluate 2 Alert Rules
                rule1_hit = (distinct_ports >= port_scan_threshold) or (distinct_dsts >= dst_scan_threshold)
                rule2_hit = win_flows_60s >= burst_60s_threshold
                any_hit = rule1_hit or rule2_hit

                for key_name, hit in (
                    ("rule1_scan", rule1_hit),
                    ("rule2_burst", rule2_hit),
                    ("combined", any_hit),
                ):
                    if hit and is_malicious:
                        stats[key_name]["tp"] += 1
                    elif hit and not is_malicious:
                        stats[key_name]["fp"] += 1
                    elif not hit and is_malicious:
                        stats[key_name]["fn"] += 1

                if any_hit:
                    alerts_triggered += 1
                    reasons = []
                    if rule1_hit:
                        reasons.append(f"SCAN(ports={distinct_ports},dsts={distinct_dsts})")
                    if rule2_hit:
                        reasons.append(f"BURST(flows_60s={win_flows_60s})")
                    alert_doc = {
                        "flow_id": fields["flow_id"],
                        "ts_epoch": ts_epoch,
                        "scenario": scenario,
                        "src_ip": src_ip,
                        "rules": reasons,
                        "true_label": fields["label_binary"],
                        "detailed_label": fields["label_detailed"],
                    }
                    r.rpush(alerts_key, json.dumps(alert_doc))
                    r.expire(alerts_key, ALERT_TTL_SECONDS)

        if ack_ids:
            r.xack(stream_name, group_name, *ack_ids)

    elapsed = max(time.perf_counter() - t0, 1e-6)
    mem_info = r.info("memory")
    lat_sorted = sorted(latencies_ms) if latencies_ms else [0.0]
    p50_lat = lat_sorted[len(lat_sorted) // 2]
    p95_lat = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95))]

    metrics = {
        "events_consumed": consumed,
        "consume_seconds": round(elapsed, 4),
        "events_per_sec_consumed": round(consumed / elapsed, 2),
        "latency_p50_ms": round(p50_lat, 2),
        "latency_p95_ms": round(p95_lat, 2),
        "alerts_triggered": alerts_triggered,
        "rule_thresholds": {
            "port_scan_threshold": port_scan_threshold,
            "dst_scan_threshold": dst_scan_threshold,
            "burst_60s_threshold": burst_60s_threshold,
            "window_seconds": window_seconds,
        },
        "alert_scores": {name: _pr_f1(v["tp"], v["fp"], v["fn"]) for name, v in stats.items()},
        "redis_used_memory_bytes": mem_info.get("used_memory", 0),
        "redis_used_memory_human": mem_info.get("used_memory_human", "0B"),
        "redis_peak_memory_human": mem_info.get("used_memory_peak_human", "0B"),
    }
    return metrics


def run_redis_pipeline(speed_factor: str | float = "max", maxlen: int = 50_000) -> Dict[str, Any]:
    """Run full Phase 5 replay + consumer + save combined Redis metrics report."""
    prod_metrics = replay_flows_to_stream(speed_factor=speed_factor, maxlen=maxlen, clean_first=True)
    cons_metrics = consume_stream_and_evaluate()

    # Also measure MAXLEN trimming effect on a tight cap (e.g., maxlen=200)
    trim_test = replay_flows_to_stream(speed_factor="max", maxlen=200, clean_first=False)
    # Restore full stream for dashboard inspection
    replay_flows_to_stream(speed_factor="max", maxlen=maxlen, clean_first=True)
    consume_stream_and_evaluate()

    report = {
        "dataset_size": config.DATASET_SIZE,
        "producer": prod_metrics,
        "consumer": cons_metrics,
        "maxlen_trimming_check": {
            "requested_maxlen": 200,
            "events_pushed": trim_test["events_produced"],
            "resulting_stream_len": trim_test["stream_length_after_maxlen"],
        },
    }
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = config.REPORTS_DIR / "redis_metrics.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    logger.info(
        "Redis pipeline done: produced=%.0f ev/s, consumed=%.0f ev/s, combined F1=%.4f, mem=%s",
        prod_metrics["events_per_sec_produced"],
        cons_metrics["events_per_sec_consumed"],
        cons_metrics["alert_scores"]["combined"]["f1"],
        cons_metrics["redis_used_memory_human"],
    )
    return report


if __name__ == "__main__":
    run_redis_pipeline()
