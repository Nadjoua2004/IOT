"""Raw IoT-23 Zeek conn.log.labeled parser with glued-field splitting & provenance (Phase 2)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Dict, Optional, Tuple

NULL_TOKENS = {"-", "(empty)", ""}

# Standardize known IoT-23 detailed-label variants while keeping original raw value
DETAILED_LABEL_MAP = {
    "partofahorizontalportscan": "PartOfAHorizontalPortScan",
    "partofahorizontalportscan-attack": "PartOfAHorizontalPortScan-Attack",
    "okiru": "Okiru",
    "okiru-attack": "Okiru-Attack",
    "ddos": "DDoS",
    "c&c": "C&C",
    "c&c-heartbeat": "C&C-HeartBeat",
    "c&c-heartbeat-attack": "C&C-HeartBeat-Attack",
    "c&c-heartbeat-filedownload": "C&C-HeartBeat-FileDownload",
    "c&c-filedownload": "C&C-FileDownload",
    "c&c-torii": "C&C-Torii",
    "c&c-mirai": "C&C-Mirai",
    "c&c-partofahorizontalportscan": "C&C-PartOfAHorizontalPortScan",
    "attack": "Attack",
    "filedownload": "FileDownload",
}


def _clean_str(value: str) -> Optional[str]:
    v = value.strip()
    return None if v in NULL_TOKENS else v


def _parse_int(value: str) -> Tuple[Optional[int], bool]:
    """Return (int_or_none, parse_ok)."""
    v = value.strip()
    if v in NULL_TOKENS:
        return None, True
    try:
        return int(v), True
    except ValueError:
        return None, False


def _parse_float(value: str) -> Tuple[Optional[float], bool]:
    """Return (float_or_none, parse_ok)."""
    v = value.strip()
    if v in NULL_TOKENS:
        return None, True
    try:
        return float(v), True
    except ValueError:
        return None, False


def _parse_bool(value: str) -> Tuple[Optional[bool], bool]:
    v = value.strip()
    if v in NULL_TOKENS:
        return None, True
    if v in ("T", "true", "True", "1"):
        return True, True
    if v in ("F", "false", "False", "0"):
        return False, True
    return None, False


def normalize_binary_label(raw_label: Optional[str]) -> Optional[str]:
    if raw_label is None:
        return None
    low = raw_label.strip().lower()
    if low == "benign":
        return "benign"
    if low.startswith("malicious"):
        return "malicious"
    return None


def normalize_detailed_label(raw_detailed: Optional[str], binary_label: Optional[str]) -> str:
    if binary_label == "benign":
        return "Benign"
    if raw_detailed is None:
        return "Malicious-Unspecified"
    cleaned = re.sub(r"\s+", "-", raw_detailed.strip())
    key = cleaned.lower()
    return DETAILED_LABEL_MAP.get(key, cleaned)


def compute_deterministic_id(scenario_id: str, uid: str, ts_raw: str) -> str:
    """Deterministic SHA-256 _id from (scenario + uid + ts) for idempotent re-runs."""
    payload = f"{scenario_id}|{uid}|{ts_raw}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:32]


def parse_zeek_line(
    raw_line: str,
    *,
    source_file: str,
    scenario_id: str,
    line_number: int,
    ingestion_run_id: str,
    ingested_at: str,
    parser_version: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Parse one raw Zeek conn.log.labeled line.

    Returns (record_dict, error_reason_code). If structural parsing fails,
    record_dict is None and error_reason_code describes why for quarantine.
    """
    tab_parts = raw_line.split("\t")

    # Standard IoT-23 raw Zeek has 21 tab-separated parts where part[20] glues
    # (tunnel_parents, label, detailed-label) using spaces. Also handle 23 tab parts
    # gracefully in case a capture uses tabs for the final 3 columns.
    if len(tab_parts) == 21:
        tail_tokens = tab_parts[20].strip().split()
        if len(tail_tokens) < 2:
            return None, "MALFORMED_GLUED_TAIL"
        tunnel_raw = tail_tokens[0]
        label_raw = tail_tokens[1]
        detailed_raw = " ".join(tail_tokens[2:]) if len(tail_tokens) >= 3 else "-"
        fields = tab_parts[:20] + [tunnel_raw, label_raw, detailed_raw]
    elif len(tab_parts) == 23:
        fields = tab_parts
    else:
        return None, f"BAD_COLUMN_COUNT_{len(tab_parts)}"

    (
        ts_raw,
        uid_raw,
        orig_h_raw,
        orig_p_raw,
        resp_h_raw,
        resp_p_raw,
        proto_raw,
        service_raw,
        duration_raw,
        orig_bytes_raw,
        resp_bytes_raw,
        conn_state_raw,
        local_orig_raw,
        local_resp_raw,
        missed_bytes_raw,
        history_raw,
        orig_pkts_raw,
        orig_ip_bytes_raw,
        resp_pkts_raw,
        resp_ip_bytes_raw,
        tunnel_parents_raw,
        label_raw,
        detailed_label_raw,
    ) = fields

    conversion_errors: list[str] = []

    ts_epoch, ok = _parse_float(ts_raw)
    if not ok or ts_epoch is None:
        conversion_errors.append("INVALID_TS")
        ts_utc = None
    else:
        try:
            ts_utc = datetime.fromtimestamp(ts_epoch, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            conversion_errors.append("INVALID_TS")
            ts_utc = None

    orig_p, ok = _parse_int(orig_p_raw)
    if not ok:
        conversion_errors.append("INVALID_ORIG_PORT_TYPE")
    resp_p, ok = _parse_int(resp_p_raw)
    if not ok:
        conversion_errors.append("INVALID_RESP_PORT_TYPE")

    duration, ok = _parse_float(duration_raw)
    if not ok:
        conversion_errors.append("INVALID_DURATION_TYPE")

    orig_bytes, ok = _parse_int(orig_bytes_raw)
    if not ok:
        conversion_errors.append("INVALID_ORIG_BYTES_TYPE")
    resp_bytes, ok = _parse_int(resp_bytes_raw)
    if not ok:
        conversion_errors.append("INVALID_RESP_BYTES_TYPE")
    missed_bytes, ok = _parse_int(missed_bytes_raw)
    if not ok:
        conversion_errors.append("INVALID_MISSED_BYTES_TYPE")

    orig_pkts, ok = _parse_int(orig_pkts_raw)
    if not ok:
        conversion_errors.append("INVALID_ORIG_PKTS_TYPE")
    orig_ip_bytes, ok = _parse_int(orig_ip_bytes_raw)
    if not ok:
        conversion_errors.append("INVALID_ORIG_IP_BYTES_TYPE")
    resp_pkts, ok = _parse_int(resp_pkts_raw)
    if not ok:
        conversion_errors.append("INVALID_RESP_PKTS_TYPE")
    resp_ip_bytes, ok = _parse_int(resp_ip_bytes_raw)
    if not ok:
        conversion_errors.append("INVALID_RESP_IP_BYTES_TYPE")

    local_orig, ok = _parse_bool(local_orig_raw)
    if not ok:
        conversion_errors.append("INVALID_LOCAL_ORIG_TYPE")
    local_resp, ok = _parse_bool(local_resp_raw)
    if not ok:
        conversion_errors.append("INVALID_LOCAL_RESP_TYPE")

    uid = _clean_str(uid_raw)
    orig_h = _clean_str(orig_h_raw)
    resp_h = _clean_str(resp_h_raw)
    proto = _clean_str(proto_raw)
    proto_norm = proto.lower() if proto else None
    service = _clean_str(service_raw)
    conn_state = _clean_str(conn_state_raw)
    history = _clean_str(history_raw)
    tunnel_parents = _clean_str(tunnel_parents_raw)

    label_raw_clean = _clean_str(label_raw)
    detailed_raw_clean = _clean_str(detailed_label_raw)
    label_binary = normalize_binary_label(label_raw_clean)
    label_detailed = normalize_detailed_label(detailed_raw_clean, label_binary)

    record: Dict[str, Any] = {
        "_id": compute_deterministic_id(scenario_id, uid or "", ts_raw.strip()),
        "ts": ts_utc,
        "ts_epoch": ts_epoch,
        "uid": uid,
        "src_ip": orig_h,
        "src_port": orig_p,
        "dst_ip": resp_h,
        "dst_port": resp_p,
        "proto": proto_norm,
        "service": service,
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "conn_state": conn_state,
        "local_orig": local_orig,
        "local_resp": local_resp,
        "missed_bytes": missed_bytes,
        "history": history,
        "orig_pkts": orig_pkts,
        "orig_ip_bytes": orig_ip_bytes,
        "resp_pkts": resp_pkts,
        "resp_ip_bytes": resp_ip_bytes,
        "tunnel_parents": tunnel_parents,
        "label_binary": label_binary,
        "label_detailed": label_detailed,
        "label_raw": label_raw_clean,
        "detailed_label_raw": detailed_raw_clean,
        # Provenance metadata
        "source_file": source_file,
        "scenario_id": scenario_id,
        "line_number": line_number,
        "ingestion_run_id": ingestion_run_id,
        "ingested_at": ingested_at,
        "parser_version": parser_version,
        # Audit helper for validator
        "_conversion_errors": conversion_errors,
    }

    return record, None
