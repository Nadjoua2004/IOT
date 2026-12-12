"""Train & evaluate baselines, Random Forest, and XGBoost on honest scenario-based splits (Phase 6)."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import RandomizedSearchCV, StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from src import config
from src.ml.features import build_feature_dataframe
from src.utils.logging_utils import get_logger

logger = get_logger("phase6.ml.train")


def make_honest_scenario_split(
    df: pd.DataFrame, random_seed: int = config.RANDOM_SEED
) -> Tuple[np.ndarray, np.ndarray, List[str], List[str]]:
    """Hold out entire scenarios so train & test share ZERO scenarios while both have 2 classes."""
    groups = df["scenario_id"].values
    y = df["y_binary"].values
    unique_scenarios = sorted(df["scenario_id"].unique().tolist())

    if len(unique_scenarios) < 2:
        raise ValueError("Need at least 2 distinct scenarios for an honest scenario-based split.")

    # Use StratifiedGroupKFold to find a split where BOTH train and test contain benign & malicious
    n_splits = min(len(unique_scenarios), 5)
    for k in range(n_splits, 1, -1):
        sgkf = StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=random_seed)
        for train_idx, test_idx in sgkf.split(df, y, groups):
            if len(np.unique(y[train_idx])) == 2 and len(np.unique(y[test_idx])) == 2:
                train_scens = sorted(df.iloc[train_idx]["scenario_id"].unique().tolist())
                test_scens = sorted(df.iloc[test_idx]["scenario_id"].unique().tolist())
                assert set(train_scens).isdisjoint(set(test_scens)), "Scenario leakage detected!"
                return train_idx, test_idx, train_scens, test_scens

    # Fallback: deterministic scenario-level split pairing one benign-rich & one malicious-rich scenario in test
    scen_stats = df.groupby("scenario_id")["y_binary"].agg(["count", "mean"]).reset_index()
    mal_scens = scen_stats[scen_stats["mean"] > 0].sort_values("count")["scenario_id"].tolist()
    ben_scens = scen_stats[scen_stats["mean"] == 0].sort_values("count")["scenario_id"].tolist()
    test_scens = []
    if mal_scens:
        test_scens.append(mal_scens[0])
    if ben_scens:
        test_scens.append(ben_scens[0])
    test_mask = df["scenario_id"].isin(test_scens).values
    train_idx = np.where(~test_mask)[0]
    test_idx = np.where(test_mask)[0]
    train_scens = sorted(df.iloc[train_idx]["scenario_id"].unique().tolist())
    return train_idx, test_idx, train_scens, sorted(test_scens)


def _build_preprocessor(num_cols: List[str], cat_cols: List[str]) -> ColumnTransformer:
    return ColumnTransformer(
        transformers=[
            ("num", "passthrough", num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), cat_cols),
        ]
    )


def _evaluate_binary_model(
    name: str,
    model: Pipeline,
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    train_seconds: float,
    model_path: Path | None = None,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    y_pred = model.predict(X_test)
    inf_elapsed = max(time.perf_counter() - t0, 1e-6)

    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X_test)
        y_score = proba[:, 1] if proba.shape[1] == 2 else np.zeros(len(y_test))
    else:
        y_score = y_pred.astype(float)

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist()
    roc_auc = float(roc_auc_score(y_test, y_score)) if len(np.unique(y_test)) == 2 else 0.0
    pr_auc = float(average_precision_score(y_test, y_score)) if len(np.unique(y_test)) == 2 else 0.0
    per_class_f1 = f1_score(y_test, y_pred, average=None, labels=[0, 1], zero_division=0)

    size_kb = round(model_path.stat().st_size / 1024.0, 2) if (model_path and model_path.exists()) else 0.0

    return {
        "model": name,
        "precision_malicious": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall_malicious": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "f1_benign": round(float(per_class_f1[0]), 4),
        "f1_malicious": round(float(per_class_f1[1]), 4),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "confusion_matrix": cm,
        "train_seconds": round(train_seconds, 4),
        "inference_flows_per_sec": round(len(X_test) / inf_elapsed, 2),
        "model_size_kb": size_kb,
    }


def _extract_feature_importance(pipe: Pipeline, top_k: int = 15) -> List[Dict[str, Any]]:
    prep = pipe.named_steps["prep"]
    clf = pipe.named_steps["clf"]
    if not hasattr(clf, "feature_importances_"):
        return []
    names = list(prep.get_feature_names_out())
    importances = clf.feature_importances_
    order = np.argsort(importances)[::-1][:top_k]
    return [
        {"feature": str(names[i]), "importance": round(float(importances[i]), 6)}
        for i in order
    ]


def train_and_evaluate(random_seed: int = config.RANDOM_SEED) -> Dict[str, Any]:
    """Run full Phase 6 training: baselines + tuned RF & XGBoost + multi-class + metadata export."""
    df, num_cols, cat_cols, feat_meta = build_feature_dataframe()
    feature_cols = num_cols + cat_cols

    train_idx, test_idx, train_scens, test_scens = make_honest_scenario_split(df, random_seed=random_seed)
    X_train = df.iloc[train_idx][feature_cols]
    y_train = df.iloc[train_idx]["y_binary"].values
    g_train = df.iloc[train_idx]["scenario_id"].values
    X_test = df.iloc[test_idx][feature_cols]
    y_test = df.iloc[test_idx]["y_binary"].values

    logger.info(
        "Honest scenario split: train=%d rows (%s) | test=%d rows (%s)",
        len(X_train),
        train_scens,
        len(X_test),
        test_scens,
    )

    # Class imbalance ratio computed STRICTLY on training fold
    n_benign = int((y_train == 0).sum())
    n_malicious = int((y_train == 1).sum())
    scale_pos_weight = float(n_benign / max(n_malicious, 1))

    models_dir = config.EXPORTS_DIR / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    binary_results: List[Dict[str, Any]] = []
    feature_importances: Dict[str, List[Dict[str, Any]]] = {}

    # 1. Majority-class baseline
    t0 = time.perf_counter()
    dummy_pipe = Pipeline(
        [("prep", _build_preprocessor(num_cols, cat_cols)), ("clf", DummyClassifier(strategy="most_frequent"))]
    )
    dummy_pipe.fit(X_train, y_train)
    binary_results.append(
        _evaluate_binary_model("MajorityBaseline", dummy_pipe, X_test, y_test, time.perf_counter() - t0)
    )

    # 2. Decision Tree baseline
    t0 = time.perf_counter()
    dt_pipe = Pipeline(
        [
            ("prep", _build_preprocessor(num_cols, cat_cols)),
            ("clf", DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=random_seed)),
        ]
    )
    dt_pipe.fit(X_train, y_train)
    binary_results.append(
        _evaluate_binary_model("DecisionTreeBaseline", dt_pipe, X_test, y_test, time.perf_counter() - t0)
    )

    # Determine inner CV strategy for RandomizedSearchCV (GroupKFold / StratifiedGroupKFold)
    n_train_groups = len(np.unique(g_train))
    cv_splits = None
    if n_train_groups >= 2:
        sgkf = StratifiedGroupKFold(n_splits=min(3, n_train_groups))
        valid_folds = [
            (tr, va)
            for tr, va in sgkf.split(X_train, y_train, g_train)
            if len(np.unique(y_train[tr])) == 2 and len(np.unique(y_train[va])) == 2
        ]
        if valid_folds:
            cv_splits = valid_folds

    # 3. Random Forest (with RandomizedSearchCV when valid group CV folds exist)
    rf_base = Pipeline(
        [
            ("prep", _build_preprocessor(num_cols, cat_cols)),
            ("clf", RandomForestClassifier(class_weight="balanced", random_state=random_seed, n_jobs=-1)),
        ]
    )
    t0 = time.perf_counter()
    if cv_splits:
        rf_search = RandomizedSearchCV(
            rf_base,
            param_distributions={
                "clf__n_estimators": [50, 100, 150],
                "clf__max_depth": [6, 10, 16, None],
                "clf__min_samples_leaf": [1, 2, 5],
            },
            n_iter=6,
            scoring="f1_macro",
            cv=cv_splits,
            random_state=random_seed,
            n_jobs=1,
        )
        rf_search.fit(X_train, y_train)
        rf_best = rf_search.best_estimator_
        rf_params = rf_search.best_params_
    else:
        rf_base.set_params(clf__n_estimators=100, clf__max_depth=12, clf__min_samples_leaf=2)
        rf_base.fit(X_train, y_train)
        rf_best = rf_base
        rf_params = {"clf__n_estimators": 100, "clf__max_depth": 12, "clf__min_samples_leaf": 2}
    rf_train_sec = time.perf_counter() - t0

    rf_path = models_dir / "random_forest.joblib"
    joblib.dump(rf_best, rf_path)
    rf_metrics = _evaluate_binary_model("RandomForest", rf_best, X_test, y_test, rf_train_sec, rf_path)
    binary_results.append(rf_metrics)
    feature_importances["RandomForest"] = _extract_feature_importance(rf_best)
    (models_dir / "random_forest_metadata.json").write_text(
        json.dumps(
            {
                "model_name": "RandomForest",
                "dataset_size": config.DATASET_SIZE,
                "parser_version": config.PARSER_VERSION,
                "random_seed": random_seed,
                "trained_at": datetime.now(timezone.utc).isoformat(),
                "features": feature_cols,
                "train_scenarios": train_scens,
                "test_scenarios": test_scens,
                "best_params": rf_params,
                "metrics": rf_metrics,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 4. XGBoost (same features & split, scale_pos_weight from train set only)
    xgb_base = Pipeline(
        [
            ("prep", _build_preprocessor(num_cols, cat_cols)),
            (
                "clf",
                XGBClassifier(
                    scale_pos_weight=scale_pos_weight,
                    eval_metric="logloss",
                    random_state=random_seed,
                    n_jobs=1,
                ),
            ),
        ]
    )
    t0 = time.perf_counter()
    if cv_splits:
        xgb_search = RandomizedSearchCV(
            xgb_base,
            param_distributions={
                "clf__n_estimators": [50, 100, 150],
                "clf__max_depth": [3, 5, 7],
                "clf__learning_rate": [0.05, 0.1, 0.2],
                "clf__subsample": [0.8, 1.0],
            },
            n_iter=6,
            scoring="f1_macro",
            cv=cv_splits,
            random_state=random_seed,
            n_jobs=1,
        )
        xgb_search.fit(X_train, y_train)
        xgb_best = xgb_search.best_estimator_
        xgb_params = xgb_search.best_params_
    else:
        xgb_base.set_params(clf__n_estimators=100, clf__max_depth=5, clf__learning_rate=0.1)
        xgb_base.fit(X_train, y_train)
        xgb_best = xgb_base
        xgb_params = {"clf__n_estimators": 100, "clf__max_depth": 5, "clf__learning_rate": 0.1}
    xgb_train_sec = time.perf_counter() - t0

    xgb_path = models_dir / "xgboost.joblib"
    joblib.dump(xgb_best, xgb_path)
    xgb_metrics = _evaluate_binary_model("XGBoost", xgb_best, X_test, y_test, xgb_train_sec, xgb_path)
    binary_results.append(xgb_metrics)
    feature_importances["XGBoost"] = _extract_feature_importance(xgb_best)
    (models_dir / "xgboost_metadata.json").write_text(
        json.dumps(
            {
                "model_name": "XGBoost",
                "dataset_size": config.DATASET_SIZE,
                "parser_version": config.PARSER_VERSION,
                "random_seed": random_seed,
                "trained_at": datetime.now(timezone.utc).isoformat(),
                "features": feature_cols,
                "train_scenarios": train_scens,
                "test_scenarios": test_scens,
                "best_params": xgb_params,
                "scale_pos_weight": round(scale_pos_weight, 4),
                "metrics": xgb_metrics,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 5. Multi-class evaluation (detailed_label) using RandomForest + XGBoost
    le = LabelEncoder()
    y_mc_all = le.fit_transform(df["y_multiclass"].values)
    y_mc_train = y_mc_all[train_idx]
    y_mc_test = y_mc_all[test_idx]
    multiclass_summary: Dict[str, Any] = {
        "classes": le.classes_.tolist(),
        "train_classes_present": le.inverse_transform(np.unique(y_mc_train)).tolist(),
        "test_classes_present": le.inverse_transform(np.unique(y_mc_test)).tolist(),
    }
    if len(np.unique(y_mc_train)) >= 2:
        rf_mc = Pipeline(
            [
                ("prep", _build_preprocessor(num_cols, cat_cols)),
                ("clf", RandomForestClassifier(n_estimators=100, max_depth=12, class_weight="balanced", random_state=random_seed)),
            ]
        )
        rf_mc.fit(X_train, y_mc_train)
        pred_mc = rf_mc.predict(X_test)
        multiclass_summary["rf_macro_f1"] = round(float(f1_score(y_mc_test, pred_mc, average="macro", zero_division=0)), 4)
        multiclass_summary["note"] = (
            "In a strict leave-scenarios-out split, malware families unique to a held-out scenario "
            "cannot be seen during training; binary detection still tests generalization to unseen attacks."
        )

    full_report = {
        "dataset_size": config.DATASET_SIZE,
        "random_seed": random_seed,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "feature_metadata": feat_meta,
        "split": {
            "strategy": "StratifiedGroupKFold (leave-entire-scenarios-out)",
            "train_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
            "train_scenarios": train_scens,
            "test_scenarios": test_scens,
            "train_class_counts": {"benign": n_benign, "malicious": n_malicious},
            "test_class_counts": {
                "benign": int((y_test == 0).sum()),
                "malicious": int((y_test == 1).sum()),
            },
            "scale_pos_weight": round(scale_pos_weight, 4),
        },
        "binary_models": binary_results,
        "multiclass_summary": multiclass_summary,
        "feature_importances": feature_importances,
    }

    (config.REPORTS_DIR / "ml_metrics.json").write_text(json.dumps(full_report, indent=2), encoding="utf-8")

    csv_fields = [
        "model",
        "precision_malicious",
        "recall_malicious",
        "f1_macro",
        "f1_benign",
        "f1_malicious",
        "pr_auc",
        "roc_auc",
        "train_seconds",
        "inference_flows_per_sec",
        "model_size_kb",
    ]
    with (config.REPORTS_DIR / "ml_metrics.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields)
        writer.writeheader()
        for row in binary_results:
            writer.writerow({k: row[k] for k in csv_fields})

    logger.info("ML training complete. Saved results to %s", config.REPORTS_DIR / "ml_metrics.json")
    for r in binary_results:
        logger.info(
            "  %-20s | F1_macro=%.4f | Recall_mal=%.4f | PR-AUC=%.4f | ROC-AUC=%.4f | %.3fs",
            r["model"],
            r["f1_macro"],
            r["recall_malicious"],
            r["pr_auc"],
            r["roc_auc"],
            r["train_seconds"],
        )
    return full_report


if __name__ == "__main__":
    train_and_evaluate()
