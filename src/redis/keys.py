"""Redis connection helper and documented key naming builders (Phase 5)."""

from __future__ import annotations

from datetime import datetime, timezone

import redis

from src import config
from src.utils.logging_utils import get_logger, retry_connection

logger = get_logger("phase5.redis.keys")

COUNTER_TTL_SECONDS = 86_400  # 24 hours
WINDOW_TTL_SECONDS = 3_600    # 1 hour
ALERT_TTL_SECONDS = 86_400    # 24 hours


def get_redis_client() -> redis.Redis:
    def _connect() -> redis.Redis:
        client = redis.Redis(
            host=config.REDIS_HOST,
            port=config.REDIS_PORT,
            password=config.REDIS_PASSWORD,
            decode_responses=True,
            socket_connect_timeout=5,
        )
        client.ping()
        return client

    return retry_connection(_connect, "Redis", logger=logger)


def minute_bucket(ts_epoch: float) -> str:
    """Convert Unix epoch seconds into YYYYMMDDHHMM UTC minute bucket."""
    return datetime.fromtimestamp(ts_epoch, tz=timezone.utc).strftime("%Y%m%d%H%M")


def key_cnt_flows(scenario: str, minute: str) -> str:
    return f"cnt:{scenario}:flows:{minute}"


def key_cnt_bytes(scenario: str, minute: str) -> str:
    return f"cnt:{scenario}:bytes:{minute}"


def key_cnt_malicious(scenario: str, minute: str) -> str:
    return f"cnt:{scenario}:malicious:{minute}"


def key_cnt_proto(scenario: str, minute: str) -> str:
    return f"cnt:{scenario}:proto:{minute}"


def key_sliding_window(src_ip: str) -> str:
    return f"win:host:flows:{src_ip}"


def key_hll_ports(src_ip: str, minute: str) -> str:
    return f"hll:host:ports:{src_ip}:{minute}"


def key_hll_dsts(src_ip: str, minute: str) -> str:
    return f"hll:host:dsts:{src_ip}:{minute}"


def key_stream(dataset_size: str | None = None) -> str:
    ds = dataset_size or config.DATASET_SIZE
    return f"stream:iot23:flows:{ds}"


def key_alerts(dataset_size: str | None = None) -> str:
    ds = dataset_size or config.DATASET_SIZE
    return f"alerts:iot23:{ds}"
