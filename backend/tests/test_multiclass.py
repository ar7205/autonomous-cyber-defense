"""Automated tests for multiclass attack-family classification and API integration."""

from pathlib import Path
from fastapi.testclient import TestClient

from backend.src.api import create_app
from backend.src.dataset import (
    ATTACK_CLASSES,
    ATTACK_FAMILY_MAPPING,
    encode_attack_families,
    load_raw_dataset,
)
from backend.src.simulation import SimulationController

MODELS_DIR = Path("backend/models")
TEST_DATA_PATH = Path("backend/data/KDDTest+.txt")
TRAIN_DATA_PATH = Path("backend/data/KDDTrain+.txt")


def test_multiclass_mapping_definitions():
    """Verify standard NSL-KDD attack families are defined and mapped properly."""
    assert ATTACK_CLASSES == ["Normal", "DoS", "Probe", "R2L", "U2R"]
    assert ATTACK_FAMILY_MAPPING["normal"] == "Normal"
    assert ATTACK_FAMILY_MAPPING["neptune"] == "DoS"
    assert ATTACK_FAMILY_MAPPING["smurf"] == "DoS"
    assert ATTACK_FAMILY_MAPPING["satan"] == "Probe"
    assert ATTACK_FAMILY_MAPPING["ipsweep"] == "Probe"
    assert ATTACK_FAMILY_MAPPING["guess_passwd"] == "R2L"
    assert ATTACK_FAMILY_MAPPING["buffer_overflow"] == "U2R"


def test_encode_attack_families():
    """Verify string attack names correctly map to high-level families."""
    raw = ["normal", "neptune", "satan", "guess_passwd", "buffer_overflow", "Normal "]
    families = encode_attack_families(raw)
    assert list(families) == ["Normal", "DoS", "Probe", "R2L", "U2R", "Normal"]


def test_multiclass_model_artifact_exists():
    """Verify saved multiclass model artifact is present in backend/models/."""
    artifact = MODELS_DIR / "multiclass_model.joblib"
    assert artifact.is_file(), f"Missing multiclass model artifact at {artifact}"


def test_simulation_controller_predict_attack_family():
    """Verify SimulationController.predict_attack_family produces valid 5-class predictions."""
    sim = SimulationController(models_dir=MODELS_DIR)
    assert sim.multiclass_model is not None

    df_test = load_raw_dataset(TEST_DATA_PATH, is_train=False)

    # Attack sample (row 0 is neptune / DoS)
    rec_attack = df_test.iloc[0].to_dict()
    fam_attack = sim.predict_attack_family(rec_attack)
    assert fam_attack is not None
    assert fam_attack["predicted_family"] in ATTACK_CLASSES
    assert 0.0 <= fam_attack["confidence"] <= 1.0
    assert set(fam_attack["probabilities"].keys()) == set(ATTACK_CLASSES)
    assert abs(sum(fam_attack["probabilities"].values()) - 1.0) < 1e-4

    # Normal sample (row 2 is normal)
    rec_norm = df_test.iloc[2].to_dict()
    fam_norm = sim.predict_attack_family(rec_norm)
    assert fam_norm is not None
    assert fam_norm["predicted_family"] in ATTACK_CLASSES
    assert 0.0 <= fam_norm["confidence"] <= 1.0


def test_attack_family_separated_from_binary_consensus():
    """Verify attack family classification runs alongside 3 binary agents without altering consensus."""
    sim = SimulationController(models_dir=MODELS_DIR)
    df_test = load_raw_dataset(TEST_DATA_PATH, is_train=False)

    rec = df_test.iloc[0].to_dict()
    result = sim.process_traffic(rec, source_id="sim-source-multi-01")

    # Binary consensus properties intact
    assert "consensus" in result
    assert result["consensus"]["total_configured_agents"] == 3
    assert result["consensus"]["required_threshold"] == 2
    assert result["action"] in ("MITIGATED", "PERMITTED")

    # Attack family is present as a distinct field
    assert "attack_family" in result
    assert result["attack_family"]["predicted_family"] in ATTACK_CLASSES
    assert "probabilities" in result["attack_family"]


def test_multiclass_evaluation_report_exists_and_valid():
    """Verify backend/reports/multiclass_evaluation.json contains per-class metrics and confusion matrix."""
    report_file = Path("backend/reports/multiclass_evaluation.json")
    assert report_file.is_file(), f"Missing evaluation report at {report_file}"

    import json
    with open(report_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert "overall_accuracy" in data
    assert "per_class_metrics" in data
    assert "confusion_matrix" in data

    for c in ATTACK_CLASSES:
        assert c in data["per_class_metrics"]
        m = data["per_class_metrics"][c]
        assert "precision" in m
        assert "recall" in m
        assert "f1_score" in m
        assert "support" in m

    cm = data["confusion_matrix"]
    assert cm["labels"] == ATTACK_CLASSES
    assert len(cm["matrix"]) == 5
    assert len(cm["matrix"][0]) == 5


def test_api_analyze_exposes_attack_family():
    """Verify FastAPI POST /api/analyze returns attack_family alongside binary consensus."""
    app = create_app(persist_audit=False, audit_log_path=None)
    with TestClient(app) as client:
        resp = client.post(
            "/api/analyze",
            json={"sample_id": "sample-00000", "source_id": "sim-source-test-multi"},
        )
        assert resp.status_code == 200
        data = resp.json()

        # Binary consensus
        assert "consensus_decision" in data
        assert "action" in data
        assert "malicious_votes" in data

        # Multiclass attack family
        assert "attack_family" in data
        assert data["attack_family"] is not None
        assert data["attack_family"]["predicted_family"] in ATTACK_CLASSES
        assert "probabilities" in data["attack_family"]


def test_api_metrics_includes_multiclass_evaluation():
    """Verify FastAPI GET /api/metrics exposes multiclass evaluation metrics."""
    app = create_app(persist_audit=False, audit_log_path=None)
    with TestClient(app) as client:
        resp = client.get("/api/metrics")
        assert resp.status_code == 200
        data = resp.json()
        assert "multiclass_evaluation" in data
        assert data["multiclass_evaluation"] is not None
        assert "per_class_metrics" in data["multiclass_evaluation"]

