"""Training pipeline for three diverse Random Forest classifiers on NSL-KDD."""

import json
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from backend.src.dataset import prepare_dataset
from backend.src.preprocessing import (
    build_preprocessor,
    create_stratified_split,
    fit_preprocessor,
    save_preprocessor,
    transform_data,
)

# Diverse hyperparameters and subsampling configurations for 3 agents
MODEL_CONFIGS: Dict[str, Dict[str, Any]] = {
    "model_a": {
        "agent_name": "Agent 1 — Model A",
        "subsample_ratio": 0.75,
        "subsample_seed": 42,
        "classifier_params": {
            "n_estimators": 100,
            "max_depth": 15,
            "min_samples_split": 4,
            "min_samples_leaf": 1,
            "max_features": "sqrt",
            "random_state": 101,
            "n_jobs": -1,
        },
    },
    "model_b": {
        "agent_name": "Agent 2 — Model B",
        "subsample_ratio": 0.75,
        "subsample_seed": 101,
        "classifier_params": {
            "n_estimators": 100,
            "max_depth": 15,
            "min_samples_split": 8,
            "min_samples_leaf": 2,
            "max_features": "sqrt",
            "random_state": 202,
            "n_jobs": -1,
        },
    },
    "model_c": {
        "agent_name": "Agent 3 — Model C",
        "subsample_ratio": 0.75,
        "subsample_seed": 202,
        "classifier_params": {
            "n_estimators": 100,
            "max_depth": 15,
            "min_samples_split": 6,
            "min_samples_leaf": 3,
            "max_features": "log2",
            "random_state": 303,
            "n_jobs": -1,
        },
    },
}


def train_models(
    train_data_path: str = "backend/data/KDDTrain+.txt",
    models_dir: str = "backend/models",
    val_size: float = 0.2,
    split_seed: int = 42,
) -> Dict[str, Any]:
    """Train three independent Random Forest classifiers with diverse subsets and seeds.

    Args:
        train_data_path: Path to KDDTrain+.txt.
        models_dir: Directory to persist model and preprocessor artifacts.
        val_size: Validation split fraction from KDDTrain+.txt (default 0.2).
        split_seed: Random seed for train/val split.

    Returns:
        Summary dict containing training metadata and validation scores.
    """
    models_path = Path(models_dir)
    models_path.mkdir(parents=True, exist_ok=True)

    print(f"Loading training data from: {train_data_path}")
    X_raw, y_raw = prepare_dataset(train_data_path, is_train=True)

    # 1. Split training data into train_full and validation (NEVER touching test data)
    X_train_full, X_val, y_train_full, y_val = create_stratified_split(
        X_raw, y_raw, val_size=val_size, random_state=split_seed
    )
    print(
        f"Train partition: {len(X_train_full)} records | Validation partition: {len(X_val)} records"
    )

    # 2. Fit preprocessor strictly on X_train_full (prevents leakage)
    print("Fitting ColumnTransformer on training partition...")
    preprocessor = build_preprocessor()
    fit_preprocessor(preprocessor, X_train_full)
    preprocessor_path = models_path / "preprocessor.joblib"
    save_preprocessor(preprocessor, preprocessor_path)
    print(f"Saved fitted preprocessor to: {preprocessor_path}")

    # 3. Transform partitions
    X_train_full_trans = transform_data(preprocessor, X_train_full)
    X_val_trans = transform_data(preprocessor, X_val)

    trained_summary: Dict[str, Any] = {
        "train_records_total": len(X_raw),
        "train_split_records": len(X_train_full),
        "val_split_records": len(X_val),
        "feature_count_raw": X_raw.shape[1],
        "feature_count_encoded": X_train_full_trans.shape[1],
        "models": {},
    }

    n_train = len(X_train_full)
    indices = np.arange(n_train)
    y_train_full_arr = np.asarray(y_train_full)

    # 4. Train each model on its designated stratified subset and hyperparameter config
    for model_key, cfg in MODEL_CONFIGS.items():
        agent_name = cfg["agent_name"]
        ratio = cfg["subsample_ratio"]
        sub_seed = cfg["subsample_seed"]
        params = cfg["classifier_params"]

        print(f"\n--- Training {agent_name} [{model_key}] ---")
        sub_idx, _, _, _ = train_test_split(
            indices,
            y_train_full_arr,
            train_size=ratio,
            stratify=y_train_full_arr,
            random_state=sub_seed,
        )

        X_sub = X_train_full_trans[sub_idx]
        y_sub = y_train_full_arr[sub_idx]

        clf = RandomForestClassifier(**params)
        clf.fit(X_sub, y_sub)

        # Validation evaluation
        val_preds = clf.predict(X_val_trans)
        val_acc = float(accuracy_score(y_val, val_preds))
        val_prec = float(precision_score(y_val, val_preds, pos_label=1))
        val_rec = float(recall_score(y_val, val_preds, pos_label=1))
        val_f1 = float(f1_score(y_val, val_preds, pos_label=1))

        print(
            f"Validation Results: Acc={val_acc:.4f}, Prec={val_prec:.4f}, Rec={val_rec:.4f}, F1={val_f1:.4f}"
        )

        # Persist model
        model_file = models_path / f"{model_key}.joblib"
        joblib.dump(clf, model_file)
        print(f"Saved {agent_name} artifact to: {model_file}")

        trained_summary["models"][model_key] = {
            "agent_name": agent_name,
            "artifact": str(model_file.name),
            "subsample_size": len(sub_idx),
            "subsample_seed": sub_seed,
            "classifier_params": params,
            "validation_metrics": {
                "accuracy": round(val_acc, 6),
                "precision": round(val_prec, 6),
                "recall": round(val_rec, 6),
                "f1_score": round(val_f1, 6),
            },
        }

    # Persist metadata
    meta_path = models_path / "metadata.json"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(trained_summary, f, indent=2)
    print(f"\nSaved training metadata to: {meta_path}")

    return trained_summary


if __name__ == "__main__":
    train_models()

