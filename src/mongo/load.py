"""Bulk-load cleaned Parquet flows, rejects, quality reports & scenarios into MongoDB (Phase 3)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Dict

import pyarrow.parquet as pq
from pymongo.errors import BulkWriteError

from src import config
from src.mongo.indexes import create_flow_indexes, get_mongo_client
from src.mongo.schema import row_to_flow_document
from src.utils.logging_utils import get_logger

logger = get_logger("phase3.mongo.load")


def load_to_mongodb(
    batch_size: int = 20_000,
    build_indexes_after: bool = True,
    clean_first: bool = False,
) -> Dict[str, Any]:
    """Stream cleaned Parquet into MongoDB using unordered insert_many batches."""
    parquet_path = config.PROCESSED_DIR / "flows.parquet"
    rejects_path = config.REJECTS_DIR / "rejects.jsonl"
    quality_path = config.REPORTS_DIR / "data_quality_report.json"

    if not parquet_path.exists():
        raise FileNotFoundError(f"Cleaned Parquet not found: {parquet_path}. Run Phase 2 ETL first.")

    client = get_mongo_client()
    try:
        db = client[config.MONGO_DB]
        flows_col = db["flows"]

        if clean_first:
            for col_name in ("flows", "hosts", "scenarios", "ingestion_runs", "quality_reports", "rejects"):
                db[col_name].drop()
            logger.info("Cleared existing collections in %s.", config.MONGO_DB)

        t0 = time.perf_counter()
        inserted = 0
        duplicates_skipped = 0

        pf = pq.ParquetFile(parquet_path)
        for batch in pf.iter_batches(batch_size=batch_size):
            records = batch.to_pylist()
            docs = [row_to_flow_document(r) for r in records]
            if not docs:
                continue
            try:
                res = flows_col.insert_many(docs, ordered=False)
                inserted += len(res.inserted_ids)
            except BulkWriteError as bwe:
                inserted += bwe.details.get("nInserted", 0)
                dup_errs = [e for e in bwe.details.get("writeErrors", []) if e.get("code") == 11000]
                other_errs = [e for e in bwe.details.get("writeErrors", []) if e.get("code") != 11000]
                duplicates_skipped += len(dup_errs)
                if other_errs:
                    raise

        load_elapsed = max(time.perf_counter() - t0, 1e-6)
        rows_per_sec = round((inserted + duplicates_skipped) / load_elapsed, 2)

        # Load rejects collection
        rejects_inserted = 0
        if rejects_path.exists():
            reject_docs = []
            with rejects_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        reject_docs.append(json.loads(line))
            if reject_docs:
                db["rejects"].delete_many({})
                db["rejects"].insert_many(reject_docs, ordered=False)
                rejects_inserted = len(reject_docs)

        # Load quality_reports, ingestion_runs, and scenarios metadata
        if quality_path.exists():
            q_report = json.loads(quality_path.read_text(encoding="utf-8"))
            db["quality_reports"].replace_one(
                {"ingestion_run_id": q_report["ingestion_run_id"]},
                q_report,
                upsert=True,
            )
            db["ingestion_runs"].replace_one(
                {"ingestion_run_id": q_report["ingestion_run_id"]},
                {
                    "ingestion_run_id": q_report["ingestion_run_id"],
                    "dataset_size": config.DATASET_SIZE,
                    "loaded_at": datetime.now(timezone.utc).isoformat(),
                    "flows_inserted": inserted,
                    "duplicates_skipped": duplicates_skipped,
                    "mongo_load_seconds": round(load_elapsed, 4),
                    "mongo_rows_per_sec": rows_per_sec,
                },
                upsert=True,
            )
            for item in q_report.get("per_file", []):
                db["scenarios"].replace_one(
                    {"_id": item["scenario_id"]},
                    {"_id": item["scenario_id"], **item},
                    upsert=True,
                )

        index_timings: Dict[str, float] = {}
        if build_indexes_after:
            index_timings = create_flow_indexes(db)

        stats = db.command("collStats", "flows")
        summary = {
            "database": config.MONGO_DB,
            "flows_inserted": inserted,
            "duplicates_skipped": duplicates_skipped,
            "total_flows_in_db": flows_col.count_documents({}),
            "rejects_loaded": rejects_inserted,
            "load_seconds": round(load_elapsed, 4),
            "rows_per_second": rows_per_sec,
            "index_timings": index_timings,
            "data_size_bytes": stats.get("size", 0),
            "storage_size_bytes": stats.get("storageSize", 0),
            "total_index_size_bytes": stats.get("totalIndexSize", 0),
        }
        config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        (config.REPORTS_DIR / "mongo_load_summary.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
        logger.info(
            "MongoDB load complete: total_flows=%d, rate=%.0f rows/s, time=%.2fs",
            summary["total_flows_in_db"],
            rows_per_sec,
            load_elapsed,
        )
        return summary
    finally:
        client.close()


if __name__ == "__main__":
    load_to_mongodb(clean_first=True)
