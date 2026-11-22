"""Reusable prediction interface for multi-agent threat detection.

Provides independent predictions and malicious probabilities from Models A, B, and C
without coupling to FastAPI, React, or consensus voting logic.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple, Union

import joblib
import numpy as np
import pandas as pd

from backend.src.dataset import (
    CATEGORICAL_FEATURES,
    FEATURE_NAMES,
    NUMERICAL_FEATURES,
)
from backend.src.preprocessing import load_preprocessor, transform_data


class ThreatDetectionEngine:
    """Independent multi-model prediction engine for NSL-KDD traffic records."""

    def __init__(
        self,
        models_dir: Union[str, Path] = "backend/models",
        lazy_load: bool = False,
    ):
        """Initialize the detection engine.

        Args:
            models_dir: Directory containing preprocessor.joblib and model_*.joblib files.
            lazy_load: If True, delays loading artifacts until first prediction.
        """
        self.models_dir = Path(models_dir)
        self.preprocessor = None
        self.models: Dict[str, Any] = {}
        self._is_loaded = False

        if not lazy_load:
            self.load()

    def load(self) -> None:
        """Load fitted preprocessor and trained model artifacts."""
        preprocessor_file = self.models_dir / "preprocessor.joblib"
        if not preprocessor_file.is_file():
            raise FileNotFoundError(
                f"Preprocessor artifact missing at: {preprocessor_file}. Run training first."
            )
        self.preprocessor = load_preprocessor(preprocessor_file)

        model_keys = ["model_a", "model_b", "model_c"]
        for key in model_keys:
            model_file = self.models_dir / f"{key}.joblib"
            if not model_file.is_file():
                raise FileNotFoundError(
                    f"Model artifact missing at: {model_file}. Run training first."
                )
            self.models[key] = joblib.load(model_file)

        self._is_loaded = True

    @property
    def is_loaded(self) -> bool:
        """Return True if all artifacts are loaded."""
        return self._is_loaded

    def _normalize_single_record(
        self, record: Union[Dict[str, Any], pd.Series, List[Any], Tuple[Any, ...]]
    ) -> pd.DataFrame:
        """Validate and convert any supported record representation into a 1-row DataFrame

        with canonical feature names.
        """
        if isinstance(record, dict):
            missing = [f for f in FEATURE_NAMES if f not in record]
            if missing:
                raise ValueError(
                    f"Input record is missing {len(missing)} required features: {missing[:5]}..."
                )
            # Create 1-row DataFrame preserving order
            df = pd.DataFrame([{f: record[f] for f in FEATURE_NAMES}])
        elif isinstance(record, pd.Series):
            missing = [f for f in FEATURE_NAMES if f not in record.index]
            if missing:
                raise ValueError(
                    f"Input series is missing {len(missing)} required features: {missing[:5]}..."
                )
            df = pd.DataFrame([record[FEATURE_NAMES].to_dict()])
        elif isinstance(record, (list, tuple)):
            if len(record) < len(FEATURE_NAMES):
                raise ValueError(
                    f"Input sequence length ({len(record)}) is smaller than required 41 features."
                )
            # Take exactly the first 41 items (ignoring trailing label/difficulty score if present)
            row_dict = {
                FEATURE_NAMES[i]: record[i] for i in range(len(FEATURE_NAMES))
            }
            df = pd.DataFrame([row_dict])
        else:
            raise TypeError(
                f"Unsupported record type: {type(record)}. Expected dict, pd.Series, or list/tuple."
            )

        # Validate numerical types
        for col in NUMERICAL_FEATURES:
            try:
                df[col] = pd.to_numeric(df[col], errors="raise")
            except (ValueError, TypeError) as e:
                raise ValueError(
                    f"Invalid non-numerical value in numerical feature '{col}': {df[col].iloc[0]}"
                ) from e

        # Ensure categorical features are strings
        for col in CATEGORICAL_FEATURES:
            df[col] = df[col].astype(str)

        return df[FEATURE_NAMES]

    def _normalize_batch(
        self,
        records: Union[pd.DataFrame, List[Dict[str, Any]], List[List[Any]]],
    ) -> pd.DataFrame:
        """Normalize a collection of records into a valid DataFrame with canonical features."""
        if isinstance(records, pd.DataFrame):
            missing = [f for f in FEATURE_NAMES if f not in records.columns]
            if missing:
                raise ValueError(
                    f"DataFrame is missing required features: {missing[:5]}..."
                )
            df = records[FEATURE_NAMES].copy()
        elif isinstance(records, list):
            if not records:
                raise ValueError("Batch records list cannot be empty.")
            first = records[0]
            if isinstance(first, dict):
                df = pd.DataFrame(records)[FEATURE_NAMES]
            elif isinstance(first, (list, tuple)):
                df = pd.DataFrame(
                    [r[: len(FEATURE_NAMES)] for r in records],
                    columns=FEATURE_NAMES,
                )
            else:
                raise TypeError(f"Unsupported record elements in list: {type(first)}")
        else:
            raise TypeError(f"Unsupported batch type: {type(records)}")

        # Validate types
        for col in NUMERICAL_FEATURES:
            df[col] = pd.to_numeric(df[col], errors="coerce")
            if df[col].isnull().any():
                raise ValueError(
                    f"Batch contains invalid non-numeric values in feature '{col}'."
                )

        for col in CATEGORICAL_FEATURES:
            df[col] = df[col].astype(str)

        return df[FEATURE_NAMES]

    def predict_record(
        self,
        record: Union[Dict[str, Any], pd.Series, List[Any], Tuple[Any, ...]],
    ) -> Dict[str, Any]:
        """Classify a single traffic record across Models A, B, and C independently.

        Returns:
            Dict mapping each model key to its prediction (0=Normal, 1=Malicious),
            human-readable label, and malicious class probability.
        """
        if not self._is_loaded:
            self.load()

        df_input = self._normalize_single_record(record)
        X_trans = transform_data(self.preprocessor, df_input)

        results: Dict[str, Any] = {}
        for key in ["model_a", "model_b", "model_c"]:
            clf = self.models[key]
            pred = int(clf.predict(X_trans)[0])
            probs = clf.predict_proba(X_trans)[0]

            # In binary classification, probability of malicious class (index 1)
            # Check classes_ order
            classes = list(clf.classes_)
            malicious_idx = classes.index(1) if 1 in classes else 1
            malicious_prob = float(probs[malicious_idx])

            results[key] = {
                "prediction": pred,
                "label": "Malicious" if pred == 1 else "Normal",
                "malicious_probability": round(malicious_prob, 6),
            }

        return results

    def predict_batch(
        self,
        records: Union[pd.DataFrame, List[Dict[str, Any]], List[List[Any]]],
    ) -> List[Dict[str, Any]]:
        """Classify multiple traffic records across all three models."""
        if not self._is_loaded:
            self.load()

        df_batch = self._normalize_batch(records)
        X_trans = transform_data(self.preprocessor, df_batch)

        batch_size = len(df_batch)
        model_predictions: Dict[str, np.ndarray] = {}
        model_probabilities: Dict[str, np.ndarray] = {}

        for key in ["model_a", "model_b", "model_c"]:
            clf = self.models[key]
            preds = clf.predict(X_trans)
            probs = clf.predict_proba(X_trans)
            classes = list(clf.classes_)
            mal_idx = classes.index(1) if 1 in classes else 1
            model_predictions[key] = preds
            model_probabilities[key] = probs[:, mal_idx]

        results = []
        for i in range(batch_size):
            item: Dict[str, Any] = {}
            for key in ["model_a", "model_b", "model_c"]:
                p = int(model_predictions[key][i])
                item[key] = {
                    "prediction": p,
                    "label": "Malicious" if p == 1 else "Normal",
                    "malicious_probability": round(
                        float(model_probabilities[key][i]), 6
                    ),
                }
            results.append(item)

        return results
