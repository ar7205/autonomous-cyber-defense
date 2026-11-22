"""Automated tests for model loading, prediction engine, and inference validation."""

from pathlib import Path
import pytest

from backend.src.dataset import FEATURE_NAMES, load_raw_dataset
from backend.src.predict import ThreatDetectionEngine

MODELS_DIR = Path("backend/models")
TEST_DATA_PATH = Path("backend/data/KDDTest+.txt")


def test_models_and_preprocessor_exist():
    """Verify that all required model artifacts are persisted in backend/models/."""
    assert (MODELS_DIR / "preprocessor.joblib").is_file()
    assert (MODELS_DIR / "model_a.joblib").is_file()
    assert (MODELS_DIR / "model_b.joblib").is_file()
    assert (MODELS_DIR / "model_c.joblib").is_file()
    assert (MODELS_DIR / "metadata.json").is_file()


def test_engine_initialization_and_loading():
    """Verify ThreatDetectionEngine loads all models correctly."""
    engine = ThreatDetectionEngine(models_dir=MODELS_DIR)
    assert engine.is_loaded
    assert "model_a" in engine.models
    assert "model_b" in engine.models
    assert "model_c" in engine.models
    assert engine.preprocessor is not None


def test_prediction_output_structure():
    """Verify single record prediction returns expected keys, labels, and probability bounds."""
    engine = ThreatDetectionEngine(models_dir=MODELS_DIR)
    df_test = load_raw_dataset(TEST_DATA_PATH)

    rec = df_test.iloc[0].to_dict()
    res = engine.predict_record(rec)

    for key in ["model_a", "model_b", "model_c"]:
        assert key in res
        assert "prediction" in res[key]
        assert "label" in res[key]
        assert "malicious_probability" in res[key]

        pred = res[key]["prediction"]
        label = res[key]["label"]
        prob = res[key]["malicious_probability"]

        assert pred in (0, 1)
        assert label in ("Normal", "Malicious")
        assert 0.0 <= prob <= 1.0


def test_prediction_from_list_or_tuple():
    """Verify prediction works identically when passing a list/tuple of 41 feature values."""
    engine = ThreatDetectionEngine(models_dir=MODELS_DIR)
    df_test = load_raw_dataset(TEST_DATA_PATH)

    row_series = df_test.iloc[0]
    rec_dict = row_series.to_dict()
    rec_list = [row_series[col] for col in FEATURE_NAMES]

    res_dict = engine.predict_record(rec_dict)
    res_list = engine.predict_record(rec_list)

    for key in ["model_a", "model_b", "model_c"]:
        assert res_dict[key]["prediction"] == res_list[key]["prediction"]
        assert abs(res_dict[key]["malicious_probability"] - res_list[key]["malicious_probability"]) < 1e-5


def test_batch_prediction_consistency():
    """Verify that batch predictions match single-record predictions."""
    engine = ThreatDetectionEngine(models_dir=MODELS_DIR)
    df_test = load_raw_dataset(TEST_DATA_PATH).iloc[:5]

    batch_res = engine.predict_batch(df_test)
    assert len(batch_res) == 5

    for i in range(5):
        single_res = engine.predict_record(df_test.iloc[i].to_dict())
        for key in ["model_a", "model_b", "model_c"]:
            assert batch_res[i][key]["prediction"] == single_res[key]["prediction"]
            assert (
                abs(
                    batch_res[i][key]["malicious_probability"]
                    - single_res[key]["malicious_probability"]
                )
                < 1e-5
            )


def test_invalid_input_handling():
    """Verify that invalid inputs raise ValueError with informative messages."""
    engine = ThreatDetectionEngine(models_dir=MODELS_DIR)

    # Missing required features
    with pytest.raises(ValueError, match="missing .* required features"):
        engine.predict_record({"duration": 0, "protocol_type": "tcp"})

    # Sequence with fewer than 41 features
    with pytest.raises(ValueError, match="smaller than required 41 features"):
        engine.predict_record([0, "tcp", "http"])

    # Non-numeric value in numerical column
    df_test = load_raw_dataset(TEST_DATA_PATH)
    bad_rec = df_test.iloc[0].to_dict()
    bad_rec["src_bytes"] = "NOT_A_NUMBER"
    with pytest.raises(ValueError, match="Invalid non-numerical value"):
        engine.predict_record(bad_rec)


def test_prevention_of_test_data_leakage():
    """Verify that the preprocessor was strictly fitted on train data and never test data.

    Specifically, categories unique to test (such as 'Attack4') are not in preprocessor categories.
    """
    engine = ThreatDetectionEngine(models_dir=MODELS_DIR)
    preprocessor = engine.preprocessor

    # Find the OneHotEncoder transformer
    cat_transformer = preprocessor.named_transformers_["cat"]
    # Service is the 2nd categorical feature (index 1 in CATEGORICAL_FEATURES: ['protocol_type', 'service', 'flag'])
    service_categories = cat_transformer.categories_[1]

    # 'Attack4' exists only in KDDTest+ and NOT in KDDTrain+
    assert "Attack4" not in service_categories, "Data leakage detected! Test category found in fitted preprocessor."

