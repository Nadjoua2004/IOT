"""Phase 7: Learning curve (10/25/50/75/100%) over 3 seeds on identical held-out test set."""

from __future__ import annotations

import csv
import json
import time
from typing import Any, Dict, List

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, f1_score, recall_score
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

from src import config
from src.ml.features import build_feature_dataframe
from src.ml.train import _build_preprocessor, make_honest_scenario_split
from src.utils.logging_utils import get_logger

logger = get_logger("phase7.scaling")

FRACTIONS = [0.10, 0.25, 0.50, 0.75, 1.00]
SEEDS = [42, 102, 202]


def run_learning_curve_study() -> Dict[str, Any]:
    """Train RF and XGBoost on 10/25/50/75/100% of training rows across 3 seeds using ONE fixed test set."""
    df, num_cols, cat_cols, _ = build_feature_dataframe()
    feature_cols = num_cols + cat_cols

    # Fixed held-out scenario test set (MUST be identical across all subsets)
    train_idx, test_idx, train_scens, test_scens = make_honest_scenario_split(df, random_seed=config.RANDOM_SEED)
    X_train_full = df.iloc[train_idx][feature_cols].reset_index(drop=True)
    y_train_full = df.iloc[train_idx]["y_binary"].values
    X_test = df.iloc[test_idx][feature_cols]
    y_test = df.iloc[test_idx]["y_binary"].values

    results: List[Dict[str, Any]] = []

    for frac in FRACTIONS:
        n_rows = max(20, int(round(len(X_train_full) * frac)))

        for model_name in ("RandomForest", "XGBoost"):
            f1s, recalls, pr_aucs, times = [], [], [], []

            for seed in SEEDS:
                rng = np.random.RandomState(seed)
                # Stratified subsample of training indices so both classes stay present at 10%
                pos_idx = np.where(y_train_full == 1)[0]
                neg_idx = np.where(y_train_full == 0)[0]
                n_pos = max(2, int(round(len(pos_idx) * frac)))
                n_neg = max(2, int(round(len(neg_idx) * frac)))
                sub_idx = np.concatenate(
                    [
                        rng.choice(pos_idx, size=min(n_pos, len(pos_idx)), replace=False),
                        rng.choice(neg_idx, size=min(n_neg, len(neg_idx)), replace=False),
                    ]
                )
                X_sub = X_train_full.iloc[sub_idx]
                y_sub = y_train_full[sub_idx]

                if model_name == "RandomForest":
                    clf = RandomForestClassifier(
                        n_estimators=100,
                        max_depth=12,
                        class_weight="balanced",
                        random_state=seed,
                        n_jobs=-1,
                    )
                else:
                    spw = float((y_sub == 0).sum() / max((y_sub == 1).sum(), 1))
                    clf = XGBClassifier(
                        n_estimators=100,
                        max_depth=5,
                        learning_rate=0.1,
                        scale_pos_weight=spw,
                        eval_metric="logloss",
                        random_state=seed,
                        n_jobs=1,
                    )

                pipe = Pipeline([("prep", _build_preprocessor(num_cols, cat_cols)), ("clf", clf)])
                t0 = time.perf_counter()
                pipe.fit(X_sub, y_sub)
                elapsed = time.perf_counter() - t0

                y_pred = pipe.predict(X_test)
                y_score = pipe.predict_proba(X_test)[:, 1]
                f1s.append(float(f1_score(y_test, y_pred, average="macro", zero_division=0)))
                recalls.append(float(recall_score(y_test, y_pred, zero_division=0)))
                pr_aucs.append(float(average_precision_score(y_test, y_score)))
                times.append(elapsed)

            results.append(
                {
                    "fraction_pct": int(frac * 100),
                    "train_rows": int(n_rows),
                    "model": model_name,
                    "f1_macro_mean": round(float(np.mean(f1s)), 4),
                    "f1_macro_std": round(float(np.std(f1s)), 4),
                    "minority_recall_mean": round(float(np.mean(recalls)), 4),
                    "minority_recall_std": round(float(np.std(recalls)), 4),
                    "pr_auc_mean": round(float(np.mean(pr_aucs)), 4),
                    "pr_auc_std": round(float(np.std(pr_aucs)), 4),
                    "train_seconds_mean": round(float(np.mean(times)), 4),
                }
            )

    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = config.REPORTS_DIR / "learning_curve.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    payload = {
        "dataset_size": config.DATASET_SIZE,
        "seeds": SEEDS,
        "fixed_test_scenarios": test_scens,
        "fixed_test_rows": int(len(X_test)),
        "train_scenarios": train_scens,
        "curve": results,
    }
    (config.REPORTS_DIR / "learning_curve.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    logger.info("Saved Phase 7 learning curve (%d points) to %s", len(results), csv_path)
    return payload


if __name__ == "__main__":
    run_learning_curve_study()
