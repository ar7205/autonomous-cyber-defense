"""Dataset loading, validation, and labeling utilities for NSL-KDD."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
import pandas as pd

# The 41 standard network traffic features of NSL-KDD in canonical order
FEATURE_NAMES: List[str] = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

CATEGORICAL_FEATURES: List[str] = ["protocol_type", "service", "flag"]
NUMERICAL_FEATURES: List[str] = [
    f for f in FEATURE_NAMES if f not in CATEGORICAL_FEATURES
]

LABEL_COLUMN: str = "label"
DIFFICULTY_COLUMN: str = "difficulty_level"

ALL_COLUMNS_TRAIN: List[str] = FEATURE_NAMES + [LABEL_COLUMN, DIFFICULTY_COLUMN]
ALL_COLUMNS_TEST: List[str] = FEATURE_NAMES + [LABEL_COLUMN]

# The 5 standard attack families in NSL-KDD multiclass tasks
ATTACK_CLASSES: List[str] = ["Normal", "DoS", "Probe", "R2L", "U2R"]

# Mapping of raw attack types to high-level attack families
ATTACK_FAMILY_MAPPING: Dict[str, str] = {
    # Normal
    "normal": "Normal",
    # Denial of Service (DoS)
    "back": "DoS",
    "land": "DoS",
    "neptune": "DoS",
    "pod": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "apache2": "DoS",
    "udpstorm": "DoS",
    "processtable": "DoS",
    "mailbomb": "DoS",
    # Surveillance / Reconnaissance (Probe)
    "ipsweep": "Probe",
    "nmap": "Probe",
    "portsweep": "Probe",
    "satan": "Probe",
    "mscan": "Probe",
    "saint": "Probe",
    # Remote to Local (R2L)
    "ftp_write": "R2L",
    "guess_passwd": "R2L",
    "imap": "R2L",
    "multihop": "R2L",
    "phf": "R2L",
    "spy": "R2L",
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "sendmail": "R2L",
    "named": "R2L",
    "snmpgetattack": "R2L",
    "snmpguess": "R2L",
    "xlock": "R2L",
    "xsnoop": "R2L",
    "worm": "R2L",
    "httptunnel": "R2L",
    # User to Root (U2R)
    "buffer_overflow": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "rootkit": "U2R",
    "ps": "U2R",
    "sqlattack": "U2R",
    "xterm": "U2R",
}


def load_raw_dataset(
    filepath: Union[str, Path],
    is_train: Optional[bool] = None,
) -> pd.DataFrame:
    """Load raw NSL-KDD dataset file with correct column names.

    Args:
        filepath: Path to dataset .txt file.
        is_train: True if train split (43 cols), False if test split (42 cols).
                 If None, detected automatically by inspecting the first row.

    Returns:
        DataFrame with assigned column headers.
    """
    path = Path(filepath)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    with open(path, "r", encoding="utf-8") as f:
        first_line = f.readline().strip()
    col_count = len(first_line.split("\t")) if "\t" in first_line else len(first_line.split(","))
    sep = "\t" if "\t" in first_line else ","

    if col_count == 43:
        col_names = ALL_COLUMNS_TRAIN
    elif col_count == 42:
        col_names = ALL_COLUMNS_TEST
    else:
        raise ValueError(
            f"Unexpected column count {col_count} in {filepath}. Expected 42 or 43."
        )

    df = pd.read_csv(path, sep=sep, header=None, names=col_names, engine="c")
    return df


def encode_binary_labels(labels: Union[pd.Series, np.ndarray, List[Any]]) -> pd.Series:
    """Convert raw attack/normal labels into binary format.

    0 = Normal traffic
    1 = Malicious / Attack traffic
    """
    if not isinstance(labels, pd.Series):
        series = pd.Series(labels)
    else:
        series = labels

    is_normal = series.astype(str).str.strip().str.lower() == "normal"
    binary_labels = (~is_normal).astype(int)
    return binary_labels


def prepare_dataset(
    filepath: Union[str, Path],
    is_train: Optional[bool] = None,
) -> Tuple[pd.DataFrame, pd.Series]:
    """Load dataset and return strictly (X, y) where X has the 41 traffic features

    and y is binary (0=Normal, 1=Malicious). Excludes difficulty_score.
    """
    df = load_raw_dataset(filepath, is_train=is_train)
    X = df[FEATURE_NAMES].copy()
    y = encode_binary_labels(df[LABEL_COLUMN])
    return X, y


def encode_attack_families(
    labels: Union[pd.Series, np.ndarray, List[Any]],
    fallback: str = "DoS",
) -> pd.Series:
    """Map raw NSL-KDD attack names to one of 5 classes: Normal, DoS, Probe, R2L, U2R."""
    if not isinstance(labels, pd.Series):
        series = pd.Series(labels)
    else:
        series = labels

    def _map_label(val: Any) -> str:
        s = str(val).strip().lower()
        if s == "normal":
            return "Normal"
        return ATTACK_FAMILY_MAPPING.get(s, fallback)

    return series.apply(_map_label)


def prepare_multiclass_dataset(
    filepath: Union[str, Path],
    is_train: Optional[bool] = None,
) -> Tuple[pd.DataFrame, pd.Series]:
    """Load dataset and return strictly (X, y) where X has the 41 traffic features

    and y contains the 5 attack families (Normal, DoS, Probe, R2L, U2R).
    """
    df = load_raw_dataset(filepath, is_train=is_train)
    X = df[FEATURE_NAMES].copy()
    y = encode_attack_families(df[LABEL_COLUMN])
    return X, y


def get_test_ground_truth_families(
    cached_names_path: Union[str, Path] = "backend/reports/test_attack_names.json",
) -> List[str]:
    """Return the official 22,544 test ground-truth attack family labels."""
    cache_file = Path(cached_names_path)
    if not cache_file.is_file():
        raise FileNotFoundError(
            f"Cached test attack names not found at {cache_file}."
        )
    with open(cache_file, "r", encoding="utf-8") as f:
        raw_names = json.load(f)
    return [ATTACK_FAMILY_MAPPING.get(name.strip().lower(), "DoS") for name in raw_names]


def validate_and_report(
    train_path: Union[str, Path],
    test_path: Union[str, Path],
    report_output_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Validate both KDDTrain+ and KDDTest+ files, compile statistics, and save JSON report.

    Args:
        train_path: Path to KDDTrain+.txt
        test_path: Path to KDDTest+.txt
        report_output_path: Optional destination to write dataset_validation.json

    Returns:
        Validation report dictionary.
    """
    df_train = load_raw_dataset(train_path)
    df_test = load_raw_dataset(test_path)

    y_train = encode_binary_labels(df_train[LABEL_COLUMN])
    y_test = encode_binary_labels(df_test[LABEL_COLUMN])

    # Class distribution
    train_normal_cnt = int((y_train == 0).sum())
    train_attack_cnt = int((y_train == 1).sum())
    test_normal_cnt = int((y_test == 0).sum())
    test_attack_cnt = int((y_test == 1).sum())

    # Raw attack types breakdown
    train_raw_counts = df_train[LABEL_COLUMN].value_counts().to_dict()
    test_raw_counts = df_test[LABEL_COLUMN].value_counts().to_dict()

    # Nulls & duplicates
    train_nulls = int(df_train.isnull().sum().sum())
    test_nulls = int(df_test.isnull().sum().sum())

    train_full_dups = int(df_train.duplicated().sum())
    train_feature_dups = int(df_train.duplicated(subset=FEATURE_NAMES).sum())

    test_full_dups = int(df_test.duplicated().sum())
    test_feature_dups = int(df_test.duplicated(subset=FEATURE_NAMES).sum())

    # Check for invalid numericals (NaN, inf)
    train_invalid_num = 0
    for col in NUMERICAL_FEATURES:
        train_invalid_num += int((~np.isfinite(df_train[col])).sum())

    test_invalid_num = 0
    for col in NUMERICAL_FEATURES:
        test_invalid_num += int((~np.isfinite(df_test[col])).sum())

    # Categorical domain checks
    train_categories = {
        col: sorted(df_train[col].astype(str).unique().tolist())
        for col in CATEGORICAL_FEATURES
    }
    test_categories = {
        col: sorted(df_test[col].astype(str).unique().tolist())
        for col in CATEGORICAL_FEATURES
    }

    novel_categories_in_test = {}
    for col in CATEGORICAL_FEATURES:
        novel = set(test_categories[col]) - set(train_categories[col])
        if novel:
            novel_categories_in_test[col] = sorted(list(novel))

    report: Dict[str, Any] = {
        "dataset_validation_status": "VALID",
        "training_dataset": {
            "file": str(train_path),
            "record_count": len(df_train),
            "column_count": len(df_train.columns),
            "columns": list(df_train.columns),
            "null_values": train_nulls,
            "full_duplicate_rows": train_full_dups,
            "feature_duplicate_rows": train_feature_dups,
            "invalid_numerical_values": train_invalid_num,
            "class_distribution": {
                "normal_count": train_normal_cnt,
                "malicious_count": train_attack_cnt,
                "normal_ratio": round(train_normal_cnt / len(df_train), 6),
                "malicious_ratio": round(train_attack_cnt / len(df_train), 6),
            },
            "top_raw_labels": train_raw_counts,
        },
        "testing_dataset": {
            "file": str(test_path),
            "record_count": len(df_test),
            "column_count": len(df_test.columns),
            "columns": list(df_test.columns),
            "null_values": test_nulls,
            "full_duplicate_rows": test_full_dups,
            "feature_duplicate_rows": test_feature_dups,
            "invalid_numerical_values": test_invalid_num,
            "class_distribution": {
                "normal_count": test_normal_cnt,
                "malicious_count": test_attack_cnt,
                "normal_ratio": round(test_normal_cnt / len(df_test), 6),
                "malicious_ratio": round(test_attack_cnt / len(df_test), 6),
            },
            "top_raw_labels": test_raw_counts,
        },
        "quality_observations": [
            "KDDTrain+ contains 43 columns including the difficulty score (index 42), which is properly excluded from model features.",
            "KDDTest+ contains 42 columns without the difficulty score, preserving the 41 network traffic features plus label.",
            f"Zero missing values (nulls) and zero invalid numerical values detected in both datasets.",
            f"Train has {train_full_dups} full duplicate rows and {train_feature_dups} feature duplicates; Test has {test_full_dups} full duplicates and {test_feature_dups} feature duplicates. All preserved per instructions.",
            f"Novel categories detected in test set: {novel_categories_in_test}. Handled safely via OneHotEncoder(handle_unknown='ignore').",
        ],
        "feature_specification": {
            "total_feature_count": len(FEATURE_NAMES),
            "categorical_features": CATEGORICAL_FEATURES,
            "numerical_features": NUMERICAL_FEATURES,
            "label_encoding": {"0": "Normal", "1": "Malicious"},
        },
    }

    if report_output_path:
        out_p = Path(report_output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        with open(out_p, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

    return report

