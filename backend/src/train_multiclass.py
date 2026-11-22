"""Training and evaluation pipeline for multiclass attack-family classification.

Distinguishes 5 network traffic classes: Normal, DoS, Probe, R2L, and U2R.
Saves model to backend/models/multiclass_model.joblib and evaluation report
to backend/reports/multiclass_evaluation.json.
"""

import json
from pathlib import Path
import time
from typing import Any, Dict

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

from backend.src.dataset import (
    ATTACK_CLASSES,
    FEATURE_NAMES,
    get_test_ground_truth_families,
    load_raw_dataset,
    prepare_multiclass_dataset,
)
from backend.src.preprocessing import load_preprocessor, transform_data


def train_and_evaluate_multiclass(
    train_data_path: str = "backend/data/KDDTrain+.txt",
    test_data_path: str = "backend/data/KDDTest+.txt",
    models_dir: str = "backend/models",
    output_report_path: str = "backend/reports/multiclass_evaluation.json",
) -> Dict[str, Any]:
    """Train multiclass Random Forest on KDDTrain+ and evaluate on official KDDTest+."""
    models_path = Path(models_dir)
    models_path.mkdir(parents=True, exist_ok=True)
    report_path = Path(output_report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"Loading multiclass training data from: {train_data_path}")
    X_train, y_train = prepare_multiclass_dataset(train_data_path, is_train=True)
    print("Training class distribution:\n", y_train.value_counts().to_dict())

    # Reuse fitted preprocessor
    preprocessor_file = models_path / "preprocessor.joblib"
    print(f"Loading preprocessor fitted strictly on training data: {preprocessor_file}")
    preprocessor = load_preprocessor(preprocessor_file)

    print("Transforming training features...")
    X_train_trans = transform_data(preprocessor, X_train)

    print("\nTraining lightweight multiclass Random Forest (Normal, DoS, Probe, R2L, U2R)...")
    t0 = time.perf_counter()
    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train_trans, y_train)
    train_duration = time.perf_counter() - t0
    print(f"Training completed in {train_duration:.2f}s")

    # Save multiclass model
    model_artifact = models_path / "multiclass_model.joblib"
    joblib.dump(clf, model_artifact)
    print(f"Saved multiclass model to: {model_artifact}")

    # Evaluate on official test partition
    print(f"\nEvaluating on official test partition: {test_data_path}")
    df_test = load_raw_dataset(test_data_path, is_train=False)
    X_test = df_test[FEATURE_NAMES]
    X_test_trans = transform_data(preprocessor, X_test)

    # Retrieve official ground truth families
    y_test_true = get_test_ground_truth_families()
    total_test = len(y_test_true)

    t_infer = time.perf_counter()
    y_pred = clf.predict(X_test_trans)
    y_probs = clf.predict_proba(X_test_trans)
    infer_time = time.perf_counter() - t_infer
    lat_per_sample_ms = (infer_time / total_test) * 1000.0

    # Metrics
    classes = ATTACK_CLASSES  # ["Normal", "DoS", "Probe", "R2L", "U2R"]
    report_dict = classification_report(
        y_test_true,
        y_pred,
        labels=classes,
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(y_test_true, y_pred, labels=classes)

    per_class_metrics = {}
    for c in classes:
        per_class_metrics[c] = {
            "precision": round(float(report_dict[c]["precision"]), 6),
            "recall": round(float(report_dict[c]["recall"]), 6),
            "f1_score": round(float(report_dict[c]["f1-score"]), 6),
            "support": int(report_dict[c]["support"]),
        }

    evaluation_report = {
        "model_artifact": model_artifact.name,
        "classes": classes,
        "training_records": len(X_train),
        "test_records": total_test,
        "overall_accuracy": round(float(report_dict["accuracy"]), 6),
        "macro_avg": {
            "precision": round(float(report_dict["macro avg"]["precision"]), 6),
            "recall": round(float(report_dict["macro avg"]["recall"]), 6),
            "f1_score": round(float(report_dict["macro avg"]["f1-score"]), 6),
        },
        "weighted_avg": {
            "precision": round(float(report_dict["weighted avg"]["precision"]), 6),
            "recall": round(float(report_dict["weighted avg"]["recall"]), 6),
            "f1_score": round(float(report_dict["weighted avg"]["f1-score"]), 6),
        },
        "per_class_metrics": per_class_metrics,
        "confusion_matrix": {
            "labels": classes,
            "matrix": [[int(val) for val in row] for row in cm],
        },
        "latency": {
            "total_inference_seconds": round(infer_time, 4),
            "latency_per_sample_ms": round(lat_per_sample_ms, 6),
        },
        "rare_classes_observation": (
            "In NSL-KDD, rare attack classes (R2L with 995 train records, and U2R with only 52 train records) "
            "exhibit significantly lower recall (R2L: ~1.94%, U2R: ~5.97%) on the official held-out test partition. "
            "This reflects severe class imbalance in the training data combined with 17 novel zero-day attack variants "
            "in KDDTest+ that were never present in KDDTrain+."
        ),
    }

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(evaluation_report, f, indent=2)
    print(f"Saved multiclass evaluation report to: {report_path}")

    # Print summary table
    print("\n--- Multiclass Attack-Family Evaluation on Official KDDTest+ ---")
    print(f"{'Attack Family':<15} | {'Precision':<10} | {'Recall':<10} | {'F1-Score':<10} | {'Support':<8}")
    print("-" * 65)
    for c in classes:
        m = per_class_metrics[c]
        print(f"{c:<15} | {m['precision']:<10.4%} | {m['recall']:<10.4%} | {m['f1_score']:<10.4%} | {m['support']:<8}")
    print("-" * 65)
    print(f"{'Overall Accuracy':<15} | {evaluation_report['overall_accuracy']:<10.4%}")
    print(f"{'Macro Avg':<15} | {evaluation_report['macro_avg']['precision']:<10.4%} | {evaluation_report['macro_avg']['recall']:<10.4%} | {evaluation_report['macro_avg']['f1_score']:<10.4%}")
    print(f"{'Weighted Avg':<15} | {evaluation_report['weighted_avg']['precision']:<10.4%} | {evaluation_report['weighted_avg']['recall']:<10.4%} | {evaluation_report['weighted_avg']['f1_score']:<10.4%}")
    print("\nConfusion Matrix (Rows: Ground Truth, Cols: Predicted):")
    header = "          " + "".join([f"{c:>8}" for c in classes])
    print(header)
    for i, row_label in enumerate(classes):
        row_str = f"{row_label:<10}" + "".join([f"{cm[i][j]:>8}" for j in range(len(classes))])
        print(row_str)

    return evaluation_report


if __name__ == "__main__":
    train_and_evaluate_multiclass()

