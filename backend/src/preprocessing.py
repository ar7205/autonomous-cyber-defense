"""Preprocessing pipeline and utilities for NSL-KDD network traffic data."""

from pathlib import Path
from typing import Tuple, Union

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OneHotEncoder

from backend.src.dataset import (
    CATEGORICAL_FEATURES,
    FEATURE_NAMES,
    NUMERICAL_FEATURES,
)


def build_preprocessor() -> ColumnTransformer:
    """Construct Scikit-Learn ColumnTransformer for NSL-KDD features.

    - Categorical features (protocol_type, service, flag): OneHotEncoder(handle_unknown='ignore', sparse_output=False).
    - Numerical features (38 features): 'passthrough' without scaling (suitable for tree-based models like Random Forest).
    - Remainder: 'drop'.
    """
    transformer = ColumnTransformer(
        transformers=[
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL_FEATURES,
            ),
            (
                "num",
                "passthrough",
                NUMERICAL_FEATURES,
            ),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )
    return transformer


def fit_preprocessor(
    preprocessor: ColumnTransformer,
    X_train: pd.DataFrame,
) -> ColumnTransformer:
    """Fit ColumnTransformer exclusively on training data to prevent data leakage."""
    # Ensure X_train contains the canonical feature names in correct order
    X_canonical = X_train[FEATURE_NAMES]
    preprocessor.fit(X_canonical)
    return preprocessor


def transform_data(
    preprocessor: ColumnTransformer,
    X: Union[pd.DataFrame, np.ndarray],
) -> np.ndarray:
    """Transform dataset using a previously fitted ColumnTransformer.

    Maintains canonical feature column ordering if DataFrame is provided.
    """
    if isinstance(X, pd.DataFrame):
        X_input = X[FEATURE_NAMES]
    else:
        X_input = pd.DataFrame(X, columns=FEATURE_NAMES)

    return preprocessor.transform(X_input)


def create_stratified_split(
    X: pd.DataFrame,
    y: pd.Series,
    val_size: float = 0.2,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    """Create a reproducible stratified train/validation split strictly from training data."""
    X_train, X_val, y_train, y_val = train_test_split(
        X,
        y,
        test_size=val_size,
        stratify=y,
        random_state=random_state,
    )
    return X_train, X_val, y_train, y_val


def save_preprocessor(
    preprocessor: ColumnTransformer,
    output_path: Union[str, Path],
) -> Path:
    """Serialize fitted preprocessor using joblib."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(preprocessor, path)
    return path


def load_preprocessor(input_path: Union[str, Path]) -> ColumnTransformer:
    """Deserialize fitted preprocessor using joblib."""
    path = Path(input_path)
    if not path.is_file():
        raise FileNotFoundError(f"Preprocessor artifact not found: {path}")
    return joblib.load(path)

