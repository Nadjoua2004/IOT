"""Validation rules and duplicate detection for IoT-23 flows (Phase 2)."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
from typing import Any, Dict, Optional, Set

VALID_PROTOS = {"tcp", "udp", "icmp"}

VALID_ZEEK_CONN_STATES = {
    "S0",
    "S1",
    "SF",
    "REJ",
    "S2",
    "S3",
    "RSTO",
    "RSTR",
    "RSTOS0",
    "RSTRH",
    "SH",
    "SHR",
    "OTH",
}

VALID_BINARY_LABELS = {"benign", "malicious"}

# IoT-23 captures were recorded between 2018 and 2019 (allow 2017–2022 UTC buffer)
CAPTURE_MIN_TS = datetime(2017, 1, 1, tzinfo=timezone.utc)
CAPTURE_MAX_TS = datetime(2022, 1, 1, tzinfo=timezone.utc)


def _is_valid_ip(value: Optional[str]) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_record(
    record: Dict[str, Any],
    seen_uids: Optional[Set[str]] = None,
) -> Optional[str]:
    """Validate one parsed flow record.

    Returns None if valid, or a machine-readable reason_code if invalid.
    """
    conv_errors = record.get("_conversion_errors") or []
    if conv_errors:
        return conv_errors[0]

    # 1. Timestamp inside capture period
    ts = record.get("ts")
    if ts is None or not (CAPTURE_MIN_TS <= ts <= CAPTURE_MAX_TS):
        return "TS_OUT_OF_RANGE"

    # 2. UID required and unique inside a capture
    uid = record.get("uid")
    if not uid:
        return "MISSING_UID"
    if seen_uids is not None:
        if uid in seen_uids:
            return "DUPLICATE_UID"
        seen_uids.add(uid)

    # 3. Valid IPv4 / IPv6 addresses
    if not _is_valid_ip(record.get("src_ip")):
        return "INVALID_SRC_IP"
    if not _is_valid_ip(record.get("dst_ip")):
        return "INVALID_DST_IP"

    # 4. Ports 0–65535
    src_port = record.get("src_port")
    dst_port = record.get("dst_port")
    if src_port is None or not (0 <= src_port <= 65535):
        return "INVALID_SRC_PORT"
    if dst_port is None or not (0 <= dst_port <= 65535):
        return "INVALID_DST_PORT"

    # 5. Protocol in tcp/udp/icmp
    if record.get("proto") not in VALID_PROTOS:
        return "INVALID_PROTO"

    # 6. Zeek conn_state list
    if record.get("conn_state") not in VALID_ZEEK_CONN_STATES:
        return "INVALID_CONN_STATE"

    # 7. Non-negative numeric metrics (when present)
    for field, code in (
        ("duration", "NEGATIVE_DURATION"),
        ("orig_bytes", "NEGATIVE_ORIG_BYTES"),
        ("resp_bytes", "NEGATIVE_RESP_BYTES"),
        ("missed_bytes", "NEGATIVE_MISSED_BYTES"),
        ("orig_pkts", "NEGATIVE_ORIG_PKTS"),
        ("orig_ip_bytes", "NEGATIVE_ORIG_IP_BYTES"),
        ("resp_pkts", "NEGATIVE_RESP_PKTS"),
        ("resp_ip_bytes", "NEGATIVE_RESP_IP_BYTES"),
    ):
        val = record.get(field)
        if val is not None and val < 0:
            return code

    # 8. orig_ip_bytes >= orig_bytes (when both present)
    orig_bytes = record.get("orig_bytes")
    orig_ip_bytes = record.get("orig_ip_bytes")
    if orig_bytes is not None and orig_ip_bytes is not None and orig_ip_bytes < orig_bytes:
        return "ORIG_IP_BYTES_LT_ORIG_BYTES"

    # 9. Valid normalized binary label
    if record.get("label_binary") not in VALID_BINARY_LABELS:
        return "INVALID_LABEL"

    return None
