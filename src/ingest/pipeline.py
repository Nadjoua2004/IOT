"""End-to-end streaming ETL pipeline for Phase 2 (Ingestion, Validation, Cleaning, Quality Report)."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Dict, List
import uuid

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from src import config
from src.ingest.parser import parse_zeek_line
from src.ingest.reader import discover_log_files, extract_scenario_id, stream_log_chunks
from src.utils.logging_utils import get_logger
from src.validate.rules import validate_record

logger = get_logger("phase2.etl")

PARQUET_SCHEMA = pa.schema(
    [
        ("_id", pa.string()),
        ("ts", pa.timestamp("us", tz="UTC")),
        ("ts_epoch", pa.float64()),
        ("uid", pa.string()),
        ("src_ip", pa.string()),
        ("src_port", pa.int32()),
        ("dst_ip", pa.string()),
        ("dst_port", pa.int32()),
        ("proto", pa.string()),
        ("service", pa.string()),
        ("duration", pa.float64()),
        ("orig_bytes", pa.int64()),
        ("resp_bytes", pa.int64()),
        ("conn_state", pa.string()),
        ("local_orig", pa.bool_()),
        ("local_resp", pa.bool_()),
        ("missed_bytes", pa.int64()),
        ("history", pa.string()),
        ("orig_pkts", pa.int64()),
        ("orig_ip_bytes", pa.int64()),
        ("resp_pkts", pa.int64()),
        ("resp_ip_bytes", pa.int64()),
        ("tunnel_parents", pa.string()),
        ("label_binary", pa.string()),
        ("label_detailed", pa.string()),
        ("label_raw", pa.string()),
        ("detailed_label_raw", pa.string()),
        ("source_file", pa.string()),
        ("scenario_id", pa.string()),
        ("line_number", pa.int64()),
        ("ingestion_run_id", pa.string()),
        ("ingested_at", pa.string()),
        ("parser_version", pa.string()),
    ]
)

NULLABLE_REPORT_COLS = [
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "local_orig",
    "local_resp",
    "history",
    "tunnel_parents",
    "detailed_label_raw",
]


def _write_markdown_quality_report(report: Dict[str, Any], out_path: Path) -> None:
    lines = [
        f"# Data Quality Report (`DATASET_SIZE={report['dataset_size']}`)",
        "",
        f"- **Ingestion Run ID:** `{report['ingestion_run_id']}`",
        f"- **Generated At (UTC):** `{report['generated_at']}`",
        f"- **Parser Version:** `{report['parser_version']}`",
        f"- **Elapsed Time:** `{report['elapsed_seconds']:.2f} s` (`{report['rows_per_second']:.0f} rows/s`)",
        "",
        "## 1. Before vs After Cleaning",
        "",
        "| Metric | Count | Rate |",
        "| --- | ---: | ---: |",
        f"| Rows Read (raw data lines) | {report['totals']['rows_read']:,} | 100.00% |",
        f"| Rows Accepted (cleaned) | {report['totals']['rows_accepted']:,} | {report['totals']['acceptance_rate_pct']:.2f}% |",
        f"| Rows Rejected (quarantined) | {report['totals']['rows_rejected']:,} | {report['totals']['rejection_rate_pct']:.2f}% |",
        f"| Duplicate UIDs Quarantined | {report['totals']['duplicate_uids']:,} | — |",
        "",
        "## 2. Per-File & Per-Scenario Summary",
        "",
        "| Scenario | Source File | Read | Accepted | Rejected | Benign | Malicious |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for f in report["per_file"]:
        lines.append(
            f"| `{f['scenario_id']}` | `{f['source_file']}` | {f['rows_read']:,} | "
            f"{f['rows_accepted']:,} | {f['rows_rejected']:,} | {f['benign']:,} | {f['malicious']:,} |"
        )

    lines.extend(["", "## 3. Rejections by Rule", ""])
    if report["rejections_by_rule"]:
        lines.append("| Reason Code | Count | Share of Total Read |")
        lines.append("| --- | ---: | ---: |")
        for code, cnt in report["rejections_by_rule"].items():
            pct = (cnt / report["totals"]["rows_read"] * 100.0) if report["totals"]["rows_read"] else 0.0
            lines.append(f"| `{code}` | {cnt:,} | {pct:.3f}% |")
    else:
        lines.append("_No rejected rows on this dataset._")

    lines.extend(["", "## 4. Missing Values (%) per Nullable Column (Accepted Rows)", ""])
    lines.append("| Column | Missing Count | Missing % |")
    lines.append("| --- | ---: | ---: |")
    for col, info in report["missing_per_column"].items():
        lines.append(f"| `{col}` | {info['missing_count']:,} | {info['missing_pct']:.2f}% |")

    lines.extend(["", "## 5. Detailed Label Distribution (Accepted Rows)", ""])
    lines.append("| Detailed Label | Count |")
    lines.append("| --- | ---: |")
    for lbl, cnt in report["detailed_label_counts"].items():
        lines.append(f"| `{lbl}` | {cnt:,} |")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_etl(
    raw_dir: Path | None = None,
    processed_dir: Path | None = None,
    rejects_dir: Path | None = None,
    reports_dir: Path | None = None,
    dataset_size: str | None = None,
    resume: bool = False,
) -> Dict[str, Any]:
    """Run streaming ETL, write cleaned Parquet, quarantine rejects, and output quality report."""
    dataset_size = dataset_size or config.DATASET_SIZE
    raw_dir = raw_dir or config.RAW_DATA_DIR
    processed_dir = processed_dir or config.PROCESSED_DIR
    rejects_dir = rejects_dir or config.REJECTS_DIR
    reports_dir = reports_dir or config.REPORTS_DIR

    for d in (processed_dir, rejects_dir, reports_dir):
        d.mkdir(parents=True, exist_ok=True)

    log_files = discover_log_files(raw_dir)
    if not log_files:
        raise FileNotFoundError(f"No *.log.labeled files found under {raw_dir}")

    checkpoint_path = processed_dir / "checkpoint.json"
    parquet_path = processed_dir / "flows.parquet"
    rejects_path = rejects_dir / "rejects.jsonl"

    completed_files: set[str] = set()
    if resume and checkpoint_path.exists():
        cp = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        completed_files = set(cp.get("completed_files", []))
        logger.info("Resuming ETL with %d already checkpointed files.", len(completed_files))

    ingestion_run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
    ingested_at = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()

    total_read = 0
    total_accepted = 0
    total_rejected = 0
    rejection_counts: Counter[str] = Counter()
    missing_counts: Counter[str] = Counter()
    detailed_label_counts: Counter[str] = Counter()
    per_file_stats: List[Dict[str, Any]] = []
    scenario_balance: Dict[str, Dict[str, int]] = defaultdict(lambda: {"benign": 0, "malicious": 0})

    writer: pq.ParquetWriter | None = None
    rejects_mode = "a" if (resume and rejects_path.exists()) else "w"

    try:
        with rejects_path.open(rejects_mode, encoding="utf-8") as rejects_fh:
            for file_path in log_files:
                rel_name = file_path.name
                scenario_id = extract_scenario_id(file_path)

                if resume and rel_name in completed_files:
                    logger.info("Skipping checkpointed file: %s", rel_name)
                    continue

                logger.info("Streaming file: %s (scenario=%s)", rel_name, scenario_id)
                file_read = 0
                file_accepted = 0
                file_rejected = 0
                file_benign = 0
                file_malicious = 0
                seen_uids: set[str] = set()

                for chunk in stream_log_chunks(file_path, chunk_size=config.CHUNK_SIZE):
                    valid_rows: List[Dict[str, Any]] = []

                    for line_number, raw_line in chunk:
                        file_read += 1
                        record, parse_err = parse_zeek_line(
                            raw_line,
                            source_file=rel_name,
                            scenario_id=scenario_id,
                            line_number=line_number,
                            ingestion_run_id=ingestion_run_id,
                            ingested_at=ingested_at,
                            parser_version=config.PARSER_VERSION,
                        )
                        if parse_err is not None or record is None:
                            reason = parse_err or "UNKNOWN_PARSE_ERROR"
                            file_rejected += 1
                            rejection_counts[reason] += 1
                            rejects_fh.write(
                                json.dumps(
                                    {
                                        "reason_code": reason,
                                        "source_file": rel_name,
                                        "scenario_id": scenario_id,
                                        "line_number": line_number,
                                        "ingestion_run_id": ingestion_run_id,
                                        "raw_line": raw_line,
                                    }
                                )
                                + "\n"
                            )
                            continue

                        val_err = validate_record(record, seen_uids=seen_uids)
                        if val_err is not None:
                            file_rejected += 1
                            rejection_counts[val_err] += 1
                            rejects_fh.write(
                                json.dumps(
                                    {
                                        "reason_code": val_err,
                                        "source_file": rel_name,
                                        "scenario_id": scenario_id,
                                        "line_number": line_number,
                                        "ingestion_run_id": ingestion_run_id,
                                        "raw_line": raw_line,
                                    }
                                )
                                + "\n"
                            )
                            continue

                        record.pop("_conversion_errors", None)
                        valid_rows.append(record)
                        file_accepted += 1
                        if record["label_binary"] == "benign":
                            file_benign += 1
                            scenario_balance[scenario_id]["benign"] += 1
                        else:
                            file_malicious += 1
                            scenario_balance[scenario_id]["malicious"] += 1

                        detailed_label_counts[record["label_detailed"]] += 1
                        for col in NULLABLE_REPORT_COLS:
                            if record[col] is None:
                                missing_counts[col] += 1

                    if valid_rows:
                        df_chunk = pd.DataFrame(valid_rows)
                        table = pa.Table.from_pandas(df_chunk, schema=PARQUET_SCHEMA, preserve_index=False)
                        if writer is None:
                            writer = pq.ParquetWriter(parquet_path, PARQUET_SCHEMA, compression="snappy")
                        writer.write_table(table)

                total_read += file_read
                total_accepted += file_accepted
                total_rejected += file_rejected

                per_file_stats.append(
                    {
                        "scenario_id": scenario_id,
                        "source_file": rel_name,
                        "rows_read": file_read,
                        "rows_accepted": file_accepted,
                        "rows_rejected": file_rejected,
                        "benign": file_benign,
                        "malicious": file_malicious,
                    }
                )

                completed_files.add(rel_name)
                checkpoint_path.write_text(
                    json.dumps(
                        {
                            "ingestion_run_id": ingestion_run_id,
                            "dataset_size": dataset_size,
                            "updated_at": datetime.now(timezone.utc).isoformat(),
                            "completed_files": sorted(completed_files),
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
    finally:
        if writer is not None:
            writer.close()

    elapsed = max(time.perf_counter() - t0, 1e-6)
    report: Dict[str, Any] = {
        "ingestion_run_id": ingestion_run_id,
        "dataset_size": dataset_size,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "parser_version": config.PARSER_VERSION,
        "elapsed_seconds": round(elapsed, 4),
        "rows_per_second": round(total_read / elapsed, 2),
        "output_parquet": str(parquet_path),
        "rejects_file": str(rejects_path),
        "totals": {
            "files_processed": len(per_file_stats),
            "rows_read": total_read,
            "rows_accepted": total_accepted,
            "rows_rejected": total_rejected,
            "duplicate_uids": rejection_counts.get("DUPLICATE_UID", 0),
            "acceptance_rate_pct": round((total_accepted / total_read * 100.0) if total_read else 0.0, 4),
            "rejection_rate_pct": round((total_rejected / total_read * 100.0) if total_read else 0.0, 4),
        },
        "per_file": per_file_stats,
        "class_balance_per_scenario": dict(scenario_balance),
        "rejections_by_rule": dict(rejection_counts.most_common()),
        "missing_per_column": {
            col: {
                "missing_count": missing_counts[col],
                "missing_pct": round((missing_counts[col] / total_accepted * 100.0) if total_accepted else 0.0, 2),
            }
            for col in NULLABLE_REPORT_COLS
        },
        "detailed_label_counts": dict(detailed_label_counts.most_common()),
    }

    report_json_path = reports_dir / "data_quality_report.json"
    report_md_path = reports_dir / "data_quality_report.md"
    report_json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _write_markdown_quality_report(report, report_md_path)

    logger.info(
        "ETL complete: read=%d, accepted=%d, rejected=%d (%.0f rows/s). Parquet=%s",
        total_read,
        total_accepted,
        total_rejected,
        report["rows_per_second"],
        parquet_path,
    )
    return report


if __name__ == "__main__":
    run_etl()
