"""Focused automated tests for AegisSOC Backend Traffic Replay Engine."""

import time
from fastapi.testclient import TestClient
import pytest

from backend.src.api import create_app
from backend.src.replay import ReplayController


@pytest.fixture(scope="module")
def client():
    """Create a test client with shared in-memory state."""
    app = create_app(persist_audit=False)
    with TestClient(app) as test_client:
        yield test_client


def test_replay_initial_status(client):
    """GET /api/replay/status should initially return IDLE status."""
    resp = client.get("/api/replay/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] in ("IDLE", "COMPLETED", "STOPPED")
    assert "records_processed" in data
    assert "total_requested" in data
    assert "recent_results" in data


def test_replay_start_and_completion(client):
    """POST /api/replay/start with fast interval should run and reach COMPLETED."""
    payload = {
        "count": 5,
        "interval_seconds": 0.02,
        "category": "mixed",
    }
    resp = client.post("/api/replay/start", json=payload)
    assert resp.status_code == 200
    init_data = resp.json()
    assert init_data["status"] == "RUNNING"
    assert init_data["total_requested"] == 5
    assert init_data["category"] == "mixed"

    # Poll status for completion (max 10 seconds)
    completed = False
    for _ in range(100):
        time.sleep(0.1)
        st = client.get("/api/replay/status").json()
        if st["status"] == "COMPLETED":
            completed = True
            break

    assert completed, f"Replay did not complete in time, status: {st.get('status')}"
    assert st["records_processed"] == 5
    assert st["progress_percentage"] == 100.0
    assert len(st["recent_results"]) == 5
    assert st["malicious_consensus_count"] + st["normal_consensus_count"] >= 0
    assert st["end_time"] is not None


def test_replay_duplicate_start_rejected(client):
    """Starting a replay when one is already running must return HTTP 409 Conflict."""
    payload = {
        "count": 30,
        "interval_seconds": 0.2,
        "category": "mixed",
    }
    resp1 = client.post("/api/replay/start", json=payload)
    assert resp1.status_code == 200

    # Second start while running
    resp2 = client.post("/api/replay/start", json=payload)
    assert resp2.status_code == 409
    assert "already running" in resp2.json()["detail"].lower()

    # Clean up by stopping
    stop_resp = client.post("/api/replay/stop")
    assert stop_resp.status_code == 200
    assert stop_resp.json()["status"] in ("STOPPED", "COMPLETED")


def test_replay_stop_functionality(client):
    """POST /api/replay/stop should stop replay before all records are processed."""
    payload = {
        "count": 25,
        "interval_seconds": 0.1,
        "category": "mixed",
    }
    start_resp = client.post("/api/replay/start", json=payload)
    assert start_resp.status_code == 200

    # Allow worker to process a couple records
    time.sleep(0.25)

    stop_resp = client.post("/api/replay/stop")
    assert stop_resp.status_code == 200
    stop_data = stop_resp.json()
    assert stop_data["status"] == "STOPPED"
    assert stop_data["records_processed"] < 25
    assert stop_data["records_processed"] > 0


def test_replay_source_id_uniqueness(client):
    """Each record in a replay session must have a unique synthetic source ID."""
    payload = {
        "count": 5,
        "interval_seconds": 0.02,
        "category": "mixed",
    }
    resp = client.post("/api/replay/start", json=payload)
    assert resp.status_code == 200

    for _ in range(100):
        time.sleep(0.1)
        st = client.get("/api/replay/status").json()
        if st["status"] == "COMPLETED":
            break

    assert st["status"] == "COMPLETED"
    source_ids = [r["source_id"] for r in st["recent_results"]]
    assert len(source_ids) == 5
    assert len(set(source_ids)) == 5, f"Duplicate source IDs found: {source_ids}"


def test_replay_category_filtering(client):
    """Verify category filtering ('normal' vs 'malicious')."""
    # Normal replay
    resp_n = client.post(
        "/api/replay/start",
        json={"count": 5, "interval_seconds": 0.02, "category": "normal"},
    )
    assert resp_n.status_code == 200
    for _ in range(100):
        time.sleep(0.1)
        st = client.get("/api/replay/status").json()
        if st["status"] == "COMPLETED":
            break
    assert st["status"] == "COMPLETED"
    for r in st["recent_results"]:
        assert r["ground_truth"] == "Normal"

    # Malicious replay
    resp_m = client.post(
        "/api/replay/start",
        json={"count": 5, "interval_seconds": 0.02, "category": "malicious"},
    )
    assert resp_m.status_code == 200
    for _ in range(100):
        time.sleep(0.1)
        st = client.get("/api/replay/status").json()
        if st["status"] == "COMPLETED":
            break
    assert st["status"] == "COMPLETED"
    for r in st["recent_results"]:
        assert r["ground_truth"] == "Malicious"


def test_replay_validation_limits(client):
    """Test boundary validation: count (5-50), interval (0.01-5.0), category."""
    # Count < 5
    resp = client.post("/api/replay/start", json={"count": 4, "interval_seconds": 0.5})
    assert resp.status_code == 422

    # Count > 50
    resp = client.post("/api/replay/start", json={"count": 51, "interval_seconds": 0.5})
    assert resp.status_code == 422

    # Interval < 0.01
    resp = client.post("/api/replay/start", json={"count": 10, "interval_seconds": 0.001})
    assert resp.status_code == 422

    # Interval > 5.0
    resp = client.post("/api/replay/start", json={"count": 10, "interval_seconds": 5.1})
    assert resp.status_code == 422

    # Invalid category
    resp = client.post("/api/replay/start", json={"count": 10, "category": "invalid"})
    assert resp.status_code == 422


def test_replay_worker_error_handling():
    """Worker errors must be captured into status and error_message rather than ignored."""
    def broken_feature_extractor(idx):
        raise RuntimeError("Simulated database read failure")

    def mock_sample_selector(cat, cnt):
        return [{"row_index": 0, "sample_id": "sample-00000", "ground_truth_label": "Normal"}]

    controller = ReplayController(
        simulation_controller=None,
        sample_selector=mock_sample_selector,
        feature_extractor=broken_feature_extractor,
    )

    controller.start(count=5, interval_seconds=0.01)

    for _ in range(20):
        time.sleep(0.05)
        st = controller.get_status()
        if st["status"] == "ERROR":
            break

    assert st["status"] == "ERROR"
    assert st["error_count"] == 1
    assert "Simulated database read failure" in st["error_message"]
