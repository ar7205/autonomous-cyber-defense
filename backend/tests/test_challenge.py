"""Automated tests for Agent Challenge Mode (Fault Injection).

Verifies:
- Scenario 'none' (baseline, zero perturbation)
- Scenario 'one_fault' (Agent 2 vote flip and tolerance verification)
- Scenario 'two_faults' (Agent 2 & 3 vote flip and threshold breaking)
- Proper fault tagging ('SIMULATED_FAULT')
- Strict read-only guarantee (no blocklist updates, no SQLite incidents, no audit records)
- Graceful error handling for invalid sample IDs and scenarios
- Resilience and fail-safe handling when agents are offline
"""

import pytest
from fastapi.testclient import TestClient

from backend.src.api import BackendState, create_app
from backend.src.database import IncidentRepository


@pytest.fixture(scope="module")
def challenge_backend_state() -> BackendState:
    """Load models and test dataset once for the test module."""
    return BackendState(
        persist_audit=False,
        audit_log_path=None,
    )


@pytest.fixture()
def client(challenge_backend_state: BackendState, tmp_path) -> TestClient:
    """Provide an isolated FastAPI TestClient with reset state for every test."""
    test_db = tmp_path / "test_challenge.db"
    repo = IncidentRepository(db_path=test_db)

    challenge_backend_state.controller.reset()
    challenge_backend_state.controller.mitigation_engine._audit_log.clear()
    challenge_backend_state.simulation_events.clear()
    challenge_backend_state.incident_repo = repo

    app = create_app(
        persist_audit=False,
        audit_log_path=None,
        db_path=test_db,
    )
    app.state.backend = challenge_backend_state

    with TestClient(app) as test_client:
        yield test_client


def test_challenge_none_scenario(client: TestClient):
    """Verify scenario 'none' returns identical baseline predictions without perturbations."""
    resp = client.post(
        "/api/challenge",
        json={"sample_id": "sample-00000", "scenario": "none"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["sample_id"] == "sample-00000"
    assert data["scenario"] == "none"
    assert data["is_dry_run"] is True
    assert data["affected_agents"] == []
    assert data["consensus_changed"] is False

    orig_p = data["original_predictions"]
    chal_p = data["challenge_predictions"]

    for agent_id in ["agent_1", "agent_2", "agent_3"]:
        assert orig_p[agent_id]["prediction"] == chal_p[agent_id]["prediction"]
        assert chal_p[agent_id]["is_fault_injected"] is False
        assert chal_p[agent_id]["fault_tag"] is None

    assert data["original_consensus"]["consensus_decision"] == data["challenge_consensus"]["consensus_decision"]
    assert data["original_consensus"]["malicious_votes"] == data["challenge_consensus"]["malicious_votes"]
    assert "Baseline run" in data["explanation"]


def test_challenge_one_fault_scenario(client: TestClient):
    """Verify scenario 'one_fault' flips Agent 2's vote and tags it with SIMULATED_FAULT."""
    resp = client.post(
        "/api/challenge",
        json={"sample_id": "sample-00000", "scenario": "one_fault"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["scenario"] == "one_fault"
    assert data["affected_agents"] == ["agent_2"]

    orig_p = data["original_predictions"]
    chal_p = data["challenge_predictions"]

    # Agent 1 and 3 unchanged
    assert orig_p["agent_1"]["prediction"] == chal_p["agent_1"]["prediction"]
    assert chal_p["agent_1"]["is_fault_injected"] is False
    assert chal_p["agent_1"]["fault_tag"] is None

    assert orig_p["agent_3"]["prediction"] == chal_p["agent_3"]["prediction"]
    assert chal_p["agent_3"]["is_fault_injected"] is False
    assert chal_p["agent_3"]["fault_tag"] is None

    # Agent 2 vote flipped
    assert chal_p["agent_2"]["is_fault_injected"] is True
    assert chal_p["agent_2"]["fault_tag"] == "SIMULATED_FAULT"
    assert chal_p["agent_2"]["prediction"] == 1 - orig_p["agent_2"]["prediction"]

    # Flipped label consistency
    expected_label = "Malicious" if chal_p["agent_2"]["prediction"] == 1 else "Normal"
    assert chal_p["agent_2"]["label"] == expected_label

    # Check explanation contains agent notice
    assert "Agent 2" in data["explanation"]
    assert "[SIMULATED_FAULT]" in data["explanation"]


def test_challenge_two_faults_scenario(client: TestClient):
    """Verify scenario 'two_faults' flips Agent 2 and Agent 3 votes, affecting consensus if threshold lost."""
    resp = client.post(
        "/api/challenge",
        json={"sample_id": "sample-00000", "scenario": "two_faults"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["scenario"] == "two_faults"
    assert sorted(data["affected_agents"]) == ["agent_2", "agent_3"]

    orig_p = data["original_predictions"]
    chal_p = data["challenge_predictions"]

    # Agent 1 unchanged
    assert orig_p["agent_1"]["prediction"] == chal_p["agent_1"]["prediction"]
    assert chal_p["agent_1"]["is_fault_injected"] is False

    # Agents 2 and 3 flipped
    for ag in ["agent_2", "agent_3"]:
        assert chal_p[ag]["is_fault_injected"] is True
        assert chal_p[ag]["fault_tag"] == "SIMULATED_FAULT"
        assert chal_p[ag]["prediction"] == 1 - orig_p[ag]["prediction"]


def test_challenge_strict_read_only_guarantee(client: TestClient, challenge_backend_state: BackendState):
    """Verify Challenge Mode never modifies blocklist, never records SQLite incidents, and creates no audit logs."""
    # Record baseline state
    initial_blocklist = challenge_backend_state.controller.mitigation_engine.get_blocklist()
    initial_audit_log_len = len(challenge_backend_state.controller.mitigation_engine.get_audit_log())
    initial_incidents_resp = client.get("/api/incidents")
    assert initial_incidents_resp.status_code == 200
    assert initial_incidents_resp.json()["total"] == 0

    # Run multiple challenge calls
    client.post("/api/challenge", json={"sample_id": "sample-00000", "scenario": "none"})
    client.post("/api/challenge", json={"sample_id": "sample-00000", "scenario": "one_fault"})
    client.post("/api/challenge", json={"sample_id": "sample-00001", "scenario": "two_faults"})

    # Assert blocklist unchanged
    current_blocklist = challenge_backend_state.controller.mitigation_engine.get_blocklist()
    assert current_blocklist == initial_blocklist
    assert len(current_blocklist) == 0

    # Assert audit log unchanged
    current_audit_log = challenge_backend_state.controller.mitigation_engine.get_audit_log()
    assert len(current_audit_log) == initial_audit_log_len

    # Assert SQLite incidents endpoint still reports 0 incidents
    current_incidents_resp = client.get("/api/incidents")
    assert current_incidents_resp.status_code == 200
    assert current_incidents_resp.json()["total"] == 0


def test_challenge_invalid_sample_id(client: TestClient):
    """Verify non-existent sample ID returns 404."""
    resp = client.post(
        "/api/challenge",
        json={"sample_id": "sample-99999", "scenario": "one_fault"},
    )
    assert resp.status_code == 404
    assert "out of range" in resp.json()["detail"].lower()


def test_challenge_invalid_scenario(client: TestClient):
    """Verify unapproved scenario string is rejected by Pydantic validation (422)."""
    resp = client.post(
        "/api/challenge",
        json={"sample_id": "sample-00000", "scenario": "three_faults"},
    )
    assert resp.status_code == 422


def test_challenge_with_offline_agent(client: TestClient):
    """Verify offline agents are handled gracefully: they cannot be flipped and fail-safe logic persists."""
    # Take agent_2 offline
    toggle_resp = client.patch(
        "/api/agents/agent_2/status",
        json={"is_online": False},
    )
    assert toggle_resp.status_code == 200

    # Request one_fault (which targets agent_2)
    resp = client.post(
        "/api/challenge",
        json={"sample_id": "sample-00000", "scenario": "one_fault"},
    )
    assert resp.status_code == 200
    data = resp.json()

    # Agent 2 is offline, so it could not be flipped
    assert data["affected_agents"] == []
    assert data["challenge_predictions"]["agent_2"]["is_online"] is False
    assert data["challenge_predictions"]["agent_2"]["is_fault_injected"] is False
    assert "offline" in data["explanation"].lower()
