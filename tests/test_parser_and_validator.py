"""Phase 8 unit tests for raw Zeek parser, validator, idempotency, and ML leakage safety."""

from __future__ import annotations

import pytest

from src.ingest.parser import compute_deterministic_id, parse_zeek_line
from src.validate.rules import validate_record

VALID_RAW_LINE = (
    "1525879831.015811\tCUmrqr4svHuSXJy5z7\t192.168.100.103\t51524\t"
    "65.127.233.163\t23\ttcp\t-\t2.999051\t0\t0\tS0\t-\t-\t0\tS\t3\t180\t0\t0\t"
    "(empty)   Malicious   PartOfAHorizontalPortScan"
)


def _parse(line: str):
    return parse_zeek_line(
        line,
        source_file="test.log.labeled",
        scenario_id="CTU-IoT-Malware-Capture-1-1",
        line_number=9,
        ingestion_run_id="test_run",
        ingested_at="2026-12-10T00:00:00+00:00",
        parser_version="1.0.0",
    )


def test_parse_valid_glued_tail_and_null_markers():
    rec, err = _parse(VALID_RAW_LINE)
    assert err is None
    assert rec is not None
    assert validate_record(rec, seen_uids=set()) is None
    assert rec["service"] is None
    assert rec["tunnel_parents"] is None
    assert rec["label_binary"] == "malicious"
    assert rec["label_detailed"] == "PartOfAHorizontalPortScan"
    assert rec["src_port"] == 51524
    assert rec["dst_port"] == 23
    assert rec["duration"] == pytest.approx(2.999051)


def test_dash_missing_numeric_fields_parse_to_none():
    line = VALID_RAW_LINE.replace("\t2.999051\t0\t0\t", "\t-\t-\t-\t")
    rec, err = _parse(line)
    assert err is None
    assert rec["duration"] is None
    assert rec["orig_bytes"] is None
    assert rec["resp_bytes"] is None
    assert validate_record(rec, seen_uids=set()) is None


def test_benign_glued_tail_normalization():
    line = VALID_RAW_LINE.replace(
        "(empty)   Malicious   PartOfAHorizontalPortScan",
        "(empty)   Benign   -",
    )
    rec, err = _parse(line)
    assert err is None
    assert rec["label_binary"] == "benign"
    assert rec["label_detailed"] == "Benign"
    assert rec["detailed_label_raw"] is None
    assert validate_record(rec, seen_uids=set()) is None


def test_invalid_port_rejected():
    line_high = VALID_RAW_LINE.replace("\t23\t", "\t70000\t")
    rec, err = _parse(line_high)
    assert err is None
    assert validate_record(rec, seen_uids=set()) == "INVALID_DST_PORT"

    line_neg = VALID_RAW_LINE.replace("\t51524\t", "\t-5\t")
    rec2, err2 = _parse(line_neg)
    assert err2 is None
    assert validate_record(rec2, seen_uids=set()) == "INVALID_SRC_PORT"


def test_malformed_glued_last_field_rejected():
    line = VALID_RAW_LINE.replace("(empty)   Malicious   PartOfAHorizontalPortScan", "only_one_token")
    rec, err = _parse(line)
    assert rec is None
    assert err == "MALFORMED_GLUED_TAIL"


def test_duplicate_uid_detected():
    seen = set()
    rec1, _ = _parse(VALID_RAW_LINE)
    rec2, _ = _parse(VALID_RAW_LINE)
    assert validate_record(rec1, seen_uids=seen) is None
    assert validate_record(rec2, seen_uids=seen) == "DUPLICATE_UID"


def test_bad_timestamp_rejected():
    line_nan = VALID_RAW_LINE.replace("1525879831.015811", "not_a_timestamp")
    rec, err = _parse(line_nan)
    assert err is None
    assert validate_record(rec, seen_uids=set()) == "INVALID_TS"

    line_old = VALID_RAW_LINE.replace("1525879831.015811", "100000.0")
    rec2, err2 = _parse(line_old)
    assert err2 is None
    assert validate_record(rec2, seen_uids=set()) == "TS_OUT_OF_RANGE"


def test_orig_ip_bytes_less_than_orig_bytes_rejected():
    # orig_bytes=500, orig_ip_bytes=180 -> invalid
    line = VALID_RAW_LINE.replace("\t2.999051\t0\t0\t", "\t2.999051\t500\t0\t")
    rec, err = _parse(line)
    assert err is None
    assert validate_record(rec, seen_uids=set()) == "ORIG_IP_BYTES_LT_ORIG_BYTES"


def test_invalid_ip_proto_and_conn_state_rejected():
    bad_ip = VALID_RAW_LINE.replace("192.168.100.103", "999.999.999.999")
    rec_ip, _ = _parse(bad_ip)
    assert validate_record(rec_ip, seen_uids=set()) == "INVALID_SRC_IP"

    bad_proto = VALID_RAW_LINE.replace("\ttcp\t", "\tfoobar\t")
    rec_proto, _ = _parse(bad_proto)
    assert validate_record(rec_proto, seen_uids=set()) == "INVALID_PROTO"

    bad_state = VALID_RAW_LINE.replace("\tS0\t", "\tINVALID_STATE\t")
    rec_state, _ = _parse(bad_state)
    assert validate_record(rec_state, seen_uids=set()) == "INVALID_CONN_STATE"


def test_deterministic_id_idempotency():
    id1 = compute_deterministic_id("CTU-1-1", "uid123", "1525879831.0")
    id2 = compute_deterministic_id("CTU-1-1", "uid123", "1525879831.0")
    id3 = compute_deterministic_id("CTU-1-1", "uid999", "1525879831.0")
    assert id1 == id2
    assert id1 != id3
