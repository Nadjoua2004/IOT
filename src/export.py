"""Phase 10: Export reusable ML feature dataset (Parquet + CSV) & report CSVs."""

from __future__ import annotations

import json
import shutil
from typing import Dict

from src import config
from src.ml.features import build_feature_dataframe
from src.utils.logging_utils import get_logger

logger = get_logger("phase10.export")


def export_all() -> Dict[str, str]:
    """Export clean ML features (Parquet + CSV) and copy report CSVs into data/exports/<DATASET_SIZE>/."""
    config.EXPORTS_DIR.mkdir(parents=True, exist_ok=True)

    feat_df, num_cols, cat_cols, meta = build_feature_dataframe()
    parquet_out = config.EXPORTS_DIR / "features.parquet"
    csv_out = config.EXPORTS_DIR / "features.csv"

    feat_df.to_parquet(parquet_out, index=False)
    feat_df.to_csv(csv_out, index=False)

    meta_out = config.EXPORTS_DIR / "features_metadata.json"
    meta_out.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    # Copy key report CSVs into exports/ for self-contained submission
    copied = []
    for fname in (
        "ml_metrics.csv",
        "learning_curve.csv",
        "mongo_explain_benchmarks.csv",
        "benchmarks.csv",
    ):
        src_file = config.REPORTS_DIR / fname
        if src_file.exists():
            shutil.copy2(src_file, config.EXPORTS_DIR / fname)
            copied.append(fname)

    logger.info(
        "Exported %d rows (%d features) to %s and %s; copied report CSVs: %s",
        len(feat_df),
        len(num_cols) + len(cat_cols),
        parquet_out,
        csv_out,
        copied,
    )
    return {
        "features_parquet": str(parquet_out),
        "features_csv": str(csv_out),
        "metadata_json": str(meta_out),
    }


if __name__ == "__main__":
    export_all()
