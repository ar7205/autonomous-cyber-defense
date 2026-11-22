"""Automated tests for preprocessing, transformer fitting, and leakage prevention."""

from pathlib import Path
import numpy as np

from backend.src.dataset import (
    FEATURE_NAMES,
    NUMERICAL_FEATURES,
    prepare_dataset,
)
from backend.src.preprocessing import (
    build_preprocessor,
    create_stratified_split,
    fit_preprocessor,
    transform_data,
)

TRAIN_PATH = Path("backend/data/KDDTrain+.txt")
TEST_PATH = Path("backend/data/KDDTest+.txt")


def test_preprocessor_fitting_and_transformation():
    """Verify that ColumnTransformer produces expected dense feature output."""
    X_train, y_train = prepare_dataset(TRAIN_PATH)
    preprocessor = build_preprocessor()
    fit_preprocessor(preprocessor, X_train.iloc[:1000])

    X_transformed = transform_data(preprocessor, X_train.iloc[:50])
    assert isinstance(X_transformed, np.ndarray)
    assert X_transformed.shape[0] == 50
    # Categorical one-hot + numerical features
    assert X_transformed.shape[1] > len(NUMERICAL_FEATURES)


def test_handle_unknown_categories_without_error():
    """Verify that unseen categories during inference are ignored rather than raising errors."""
    X_train, _ = prepare_dataset(TRAIN_PATH)
    preprocessor = build_preprocessor()
    fit_preprocessor(preprocessor, X_train.iloc[:1000])

    # Construct synthetic sample with novel category values
    novel_sample = X_train.iloc[0:1].copy()
    novel_sample["protocol_type"] = "novel_proto"
    novel_sample["service"] = "Attack4"
    novel_sample["flag"] = "UNKNOWN_FLAG"

    transformed = transform_data(preprocessor, novel_sample)
    assert transformed.shape == (1, preprocessor.transform(X_train.iloc[0:1]).shape[1])
    assert np.isfinite(transformed).all()


def test_stratified_split_prevents_leakage():
    """Verify that train/validation split is strictly disjoint and stratified."""
    X, y = prepare_dataset(TRAIN_PATH)
    X_train, X_val, y_train, y_val = create_stratified_split(X, y, val_size=0.2, random_state=42)

    assert len(X_train) + len(X_val) == len(X)
    assert set(X_train.index).isdisjoint(set(X_val.index))

    # Stratification check (class proportions should be nearly identical)
    train_ratio = (y_train == 1).mean()
    val_ratio = (y_val == 1).mean()
    assert abs(train_ratio - val_ratio) < 0.005


def test_feature_ordering_invariance():
    """Verify that DataFrame column reordering does not alter transformed output."""
    X_train, _ = prepare_dataset(TRAIN_PATH)
    preprocessor = build_preprocessor()
    fit_preprocessor(preprocessor, X_train.iloc[:500])

    sample = X_train.iloc[:5].copy()
    t1 = transform_data(preprocessor, sample)

    # Reverse columns
    reversed_cols = list(reversed(FEATURE_NAMES))
    sample_reordered = sample[reversed_cols]
    t2 = transform_data(preprocessor, sample_reordered)

    np.testing.assert_array_almost_equal(t1, t2)

