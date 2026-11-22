"""Evaluation pipeline for the three trained Random Forest models on official held-out NSL-KDD test data."""

import json
import time
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from backend.src.dataset import prepare_dataset
from backend.src.preprocessing import load_preprocessor, transform_data


def evaluate_models(
    test_data_path: str = "backend/data/KDDTest+.txt",
    models_dir: str = "backend/models",
    output_report_path: str = "backend/reports/model_evaluation.json",
) -> Dict[str, Any]:
    """Evaluate Models A, B, and C on official held-out test data.

    Calculates accuracy, precision, recall, F1, false-positive rate,
    confusion matrix, and prediction latency for each model.
    """
    models_path = Path(models_dir)
    report_path = Path(output_report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"Loading official held-out test dataset: {test_data_path}")
    X_test, y_test = prepare_dataset(test_data_path, is_train=False)
    y_test_arr = np.asarray(y_test)
    total_test_records = len(y_test_arr)

    preprocessor_file = models_path / "preprocessor.joblib"
    print(f"Loading fitted preprocessor: {preprocessor_file}")
    preprocessor = load_preprocessor(preprocessor_file)

    print("Transforming test dataset using preprocessor fitted on training split...")
    X_test_trans = transform_data(preprocessor, X_test)

    eval_results: Dict[str, Any] = {
        "evaluation_dataset": {
            "file": str(test_data_path),
            "total_records": total_test_records,
            "normal_records": int((y_test_arr == 0).sum()),
            "malicious_records": int((y_test_arr == 1).sum()),
            "positive_class": "1 (Malicious)",
            "negative_class": "0 (Normal)",
        },
        "models": {},
    }

    model_files = {
        "model_a": ("Agent 1 — Model A", models_path / "model_a.joblib"),
        "model_b": ("Agent 2 — Model B", models_path / "model_b.joblib"),
        "model_c": ("Agent 3 — Model C", models_path / "model_c.joblib"),
    }

    for key, (agent_name, file_path) in model_files.items():
        if not file_path.is_file():
            raise FileNotFoundError(f"Model artifact not found: {file_path}")

        print(f"\nEvaluating {agent_name} from {file_path}...")
        clf = joblib.load(file_path)

        # Measure latency
        start_time = time.perf_counter()
        y_pred = clf.predict(X_test_trans)
        elapsed_time = time.perf_counter() - start_time
        latency_per_sample_ms = (elapsed_time / total_test_records) * 1000.0

        # Also measure probability prediction latency
        start_prob = time.perf_counter()
        _ = clf.predict_proba(X_test_trans)
        elapsed_prob = time.perf_counter() - start_prob
        prob_latency_per_sample_ms = (elapsed_prob / total_test_records) * 1000.0

        cm = confusion_matrix(y_test_arr, y_pred)
        tn, fp, fn, tp = cm.ravel()

        acc = float(accuracy_score(y_test_arr, y_pred))
        prec = float(precision_score(y_test_arr, y_pred, pos_label=1))
        rec = float(recall_score(y_test_arr, y_pred, pos_label=1))
        f1 = float(f1_score(y_test_arr, y_pred, pos_label=1))
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

        print(f"Results for {agent_name}:")
        print(f"  Accuracy:            {acc:.4%}")
        print(f"  Precision:           {prec:.4%}")
        print(f"  Recall:              {rec:.4%}")
        print(f"  F1-Score:            {f1:.4%}")
        print(f"  False Positive Rate: {fpr:.4%}")
        print(f"  Confusion Matrix:    TN={tn}, FP={fp}, FN={fn}, TP={tp}")
        print(f"  Batch Latency:       {elapsed_time:.4f}s ({latency_per_sample_ms:.4f} ms/sample)")

        eval_results["models"][key] = {
            "agent_name": agent_name,
            "artifact": file_path.name,
            "metrics": {
                "accuracy": round(acc, 6),
                "precision": round(prec, 6),
                "recall": round(rec, 6),
                "f1_score": round(f1, 6),
                "false_positive_rate": round(fpr, 6),
            },
            "confusion_matrix": {
                "tn": int(tn),
                "fp": int(fp),
                "fn": int(fn),
                "tp": int(tp),
                "matrix_2x2": [[int(tn), int(fp)], [int(fn), int(tp)]],
            },
            "latency": {
                "total_predict_seconds": round(elapsed_time, 6),
                "average_latency_per_sample_ms": round(latency_per_sample_ms, 6),
                "prob_latency_per_sample_ms": round(prob_latency_per_sample_ms, 6),
            },
        }

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(eval_results, f, indent=2)

    print(f"\nSaved evaluation report to: {report_path}")
    return eval_results


if __name__ == "__main__":
    evaluate_models()

