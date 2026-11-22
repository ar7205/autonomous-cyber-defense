"""Automated tests for dataset loading, validation, and labeling."""

from pathlib import Path
import numpy as np

from backend.src.dataset import (
    ALL_COLUMNS_TEST,
    ALL_COLUMNS_TRAIN,
    DIFFICULTY_COLUMN,
    FEATURE_NAMES,
    LABEL_COLUMN,
    NUMERICAL_FEATURES,
    encode_binary_labels,
    load_raw_dataset,
    prepare_dataset,
)

TRAIN_PATH = Path("backend/data/KDDTrain+.txt")
TEST_PATH = Path("backend/data/KDDTest+.txt")


def test_dataset_files_exist():
    """Verify that both NSL-KDD dataset files exist on disk."""
    assert TRAIN_PATH.is_file(), f"Missing train file: {TRAIN_PATH}"
    assert TEST_PATH.is_file(), f"Missing test file: {TEST_PATH}"


def test_dataset_column_counts_and_names():
    """Verify that train has 43 columns and test has 42 columns with official NSL-KDD names."""
    df_train = load_raw_dataset(TRAIN_PATH)
    assert df_train.shape[0] == 125973
    assert df_train.shape[1] == 43
    assert list(df_train.columns) == ALL_COLUMNS_TRAIN

    df_test = load_raw_dataset(TEST_PATH)
    assert df_test.shape[0] == 22544
    assert df_test.shape[1] == 42
    assert list(df_test.columns) == ALL_COLUMNS_TEST


def test_prepare_dataset_excludes_difficulty_score():
    """Verify that prepare_dataset returns strictly 41 traffic features and binary target."""
    X_train, y_train = prepare_dataset(TRAIN_PATH)
    assert X_train.shape == (125973, 41)
    assert list(X_train.columns) == FEATURE_NAMES
    assert DIFFICULTY_COLUMN not in X_train.columns
    assert LABEL_COLUMN not in X_train.columns
    assert len(y_train) == 125973
    assert set(np.unique(y_train)) == {0, 1}

    X_test, y_test = prepare_dataset(TEST_PATH)
    assert X_test.shape == (22544, 41)
    assert list(X_test.columns) == FEATURE_NAMES
    assert len(y_test) == 22544
    assert set(np.unique(y_test)) == {0, 1}


def test_encode_binary_labels():
    """Verify conversion of normal/attack labels to 0 and 1."""
    raw_labels = ["normal", "neptune", "satan", "Normal", "Attack", "warezclient", "normal "]
    binary = encode_binary_labels(raw_labels)
    assert list(binary) == [0, 1, 1, 0, 1, 1, 0]


def test_no_missing_values_or_infinite_numericals():
    """Verify that neither dataset contains NaNs or inf values in features."""
    X_train, _ = prepare_dataset(TRAIN_PATH)
    X_test, _ = prepare_dataset(TEST_PATH)

    assert X_train.isnull().sum().sum() == 0
    assert X_test.isnull().sum().sum() == 0

    for col in NUMERICAL_FEATURES:
        assert np.isfinite(X_train[col]).all()
        assert np.isfinite(X_test[col]).all()

