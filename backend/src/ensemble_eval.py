"""Ensemble Evaluation comparing standalone models vs. 3-agent majority voting consensus."""

import json
import time
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from backend.src.dataset import prepare_dataset
from backend.src.preprocessing import load_preprocessor, transform_data


def run_ensemble_evaluation(
    test_data_path: str = "backend/data/KDDTest+.txt",
    models_dir: str = "backend/models",
    output_report_path: str = "backend/reports/ensemble_evaluation.json",
) -> Dict[str, Any]:
    """Evaluate individual models vs. three-agent consensus on official held-out test data."""
    models_path = Path(models_dir)
    report_path = Path(output_report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"Loading official held-out test data: {test_data_path}")
    X_test, y_test = prepare_dataset(test_data_path, is_train=False)
    y_test_arr = np.asarray(y_test)
    n_samples = len(y_test_arr)

    preprocessor = load_preprocessor(models_path / "preprocessor.joblib")
    X_test_trans = transform_data(preprocessor, X_test)

    # Load trained models
    model_keys = [
        ("model_a", "Agent 1 — Model A"),
        ("model_b", "Agent 2 — Model B"),
        ("model_c", "Agent 3 — Model C"),
    ]
    models = {k: joblib.load(models_path / f"{k}.joblib") for k, _ in model_keys}

    # Generate individual predictions and measure model inference latency
    preds: Dict[str, np.ndarray] = {}
    probs: Dict[str, np.ndarray] = {}
    inference_latencies: Dict[str, float] = {}

    for k, name in model_keys:
        clf = models[k]
        t0 = time.perf_counter()
        p = clf.predict(X_test_trans)
        lat = (time.perf_counter() - t0) * 1000.0 / n_samples
        pr = clf.predict_proba(X_test_trans)
        preds[k] = p
        mal_idx = list(clf.classes_).index(1) if 1 in clf.classes_ else 1
        probs[k] = pr[:, mal_idx]
        inference_latencies[k] = lat

    # Compute consensus majority vote (strict 2-of-3 threshold)
    t_cons_start = time.perf_counter()
    vote_matrix = np.column_stack([preds["model_a"], preds["model_b"], preds["model_c"]])
    malicious_vote_counts = np.sum(vote_matrix == 1, axis=1)
    majority_vote_preds = (malicious_vote_counts >= 2).astype(int)
    consensus_calc_latency_ms = ((time.perf_counter() - t_cons_start) * 1000.0) / n_samples

    # Calculate disagreement rate among agents
    # Disagreement occurs when votes are not unanimously 3-0 or 0-3 (i.e. votes are 1 or 2)
    disagreed_samples = (malicious_vote_counts == 1) | (malicious_vote_counts == 2)
    disagreement_count = int(np.sum(disagreed_samples))
    disagreement_rate = float(disagreement_count / n_samples)

    def calculate_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
        acc = float(accuracy_score(y_true, y_pred))
        prec = float(precision_score(y_true, y_pred, pos_label=1))
        rec = float(recall_score(y_true, y_pred, pos_label=1))
        f1 = float(f1_score(y_true, y_pred, pos_label=1))
        cm = confusion_matrix(y_true, y_pred)
        tn, fp, fn, tp = [int(v) for v in cm.ravel()]
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        return {
            "accuracy": round(acc, 6),
            "precision": round(prec, 6),
            "recall": round(rec, 6),
            "f1_score": round(f1, 6),
            "false_positive_rate": round(fpr, 6),
            "confusion_matrix": {
                "tn": tn,
                "fp": fp,
                "fn": fn,
                "tp": tp,
                "matrix_2x2": [[tn, fp], [fn, tp]],
            },
        }

    report: Dict[str, Any] = {
        "evaluation_summary": {
            "test_file": str(test_data_path),
            "total_records": n_samples,
            "normal_records": int((y_test_arr == 0).sum()),
            "malicious_records": int((y_test_arr == 1).sum()),
            "configured_agents": 3,
            "consensus_rule": "Strict 2-of-3 configured-agent majority voting",
            "disagreement_count": disagreement_count,
            "disagreement_rate": round(disagreement_rate, 6),
            "consensus_latency_ms_per_sample": round(consensus_calc_latency_ms, 6),
        },
        "individual_models": {
            "model_a": {
                "agent_name": "Agent 1 — Model A",
                "metrics": calculate_metrics(y_test_arr, preds["model_a"]),
                "inference_latency_ms_per_sample": round(inference_latencies["model_a"], 6),
            },
            "model_b": {
                "agent_name": "Agent 2 — Model B",
                "metrics": calculate_metrics(y_test_arr, preds["model_b"]),
                "inference_latency_ms_per_sample": round(inference_latencies["model_b"], 6),
            },
            "model_c": {
                "agent_name": "Agent 3 — Model C",
                "metrics": calculate_metrics(y_test_arr, preds["model_c"]),
                "inference_latency_ms_per_sample": round(inference_latencies["model_c"], 6),
            },
        },
        "multi_agent_consensus": {
            "ensemble_name": "Three-Agent Majority Voting (Threshold: >=2)",
            "metrics": calculate_metrics(y_test_arr, majority_vote_preds),
            "consensus_overhead_latency_ms": round(consensus_calc_latency_ms, 6),
        },
        "comparative_observations": [
            f"Agent disagreement was observed in {disagreement_count} / {n_samples} records ({disagreement_rate:.2%}).",
            "Multi-agent consensus eliminates individual classifier outliers and requires verified multi-agent agreement.",
            f"Consensus aggregation latency is negligible at {consensus_calc_latency_ms:.6f} ms per sample.",
        ],
    }

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n--- Comparative Evaluation Results (Held-Out KDDTest+) ---")
    print(f"{'Classifier':<35} | {'Acc':<8} | {'Prec':<8} | {'Rec':<8} | {'F1':<8} | {'FPR':<8}")
    print("-" * 85)
    for k, name in model_keys:
        m = report["individual_models"][k]["metrics"]
        print(
            f"{name:<35} | {m['accuracy']:<8.4%} | {m['precision']:<8.4%} | {m['recall']:<8.4%} | {m['f1_score']:<8.4%} | {m['false_positive_rate']:<8.4%}"
        )
    ens_m = report["multi_agent_consensus"]["metrics"]
    print(
        f"{'Three-Agent Consensus (2-of-3)':<35} | {ens_m['accuracy']:<8.4%} | {ens_m['precision']:<8.4%} | {ens_m['recall']:<8.4%} | {ens_m['f1_score']:<8.4%} | {ens_m['false_positive_rate']:<8.4%}"
    )
    print("-" * 85)
    print(f"Agent Disagreement Rate: {disagreement_rate:.4%} ({disagreement_count} records)")
    print(f"Saved ensemble evaluation report to: {report_path}")

    return report


if __name__ == "__main__":
    run_ensemble_evaluation()

