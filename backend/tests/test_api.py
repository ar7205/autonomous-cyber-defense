"""Automated REST API tests for Phase 3 FastAPI backend."""

import pytest
from fastapi.testclient import TestClient

from backend.src.api import BackendState, create_app


@pytest.fixture(scope="module")
def shared_backend_state() -> BackendState:
    """Load models and test dataset once for the test module with disk audit persistence disabled."""
    return BackendState(
        persist_audit=False,
        audit_log_path=None,
    )


@pytest.fixture()
def client(shared_backend_state: BackendState) -> TestClient:
    """Provide an isolated FastAPI TestClient with clean state for every test."""
    # Reset agent availability, blocklist, and in-memory logs before each test
    shared_backend_state.controller.reset()
    shared_backend_state.controller.mitigation_engine._audit_log.clear()
    shared_backend_state.simulation_events.clear()

    app = create_app(persist_audit=False, audit_log_path=None)
    app.state.backend = shared_backend_state

    with TestClient(app) as test_client:
        yield test_client


# 1. API health endpoint
def test_api_health_endpoint(client: TestClient):
    """Verify GET /api/health returns operational state and model readiness."""
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["models_loaded"] is True
    assert data["configured_agents"] == 3
    assert data["online_agents"] == 3
    assert data["required_consensus_threshold"] == 2
    assert data["simulation_mode"] == "SINGLE_PROCESS_IN_MEMORY"
    assert data["dataset_samples_available"] == 22544


# 2. Agent listing
def test_get_agents_endpoint(client: TestClient):
    """Verify GET /api/agents lists all three configured agents and their models."""
    resp = client.get("/api/agents")
    assert resp.status_code == 200
    data = resp.json()
    assert data["configured_agents"] == 3
    assert data["online_agents"] == 3
    assert data["consensus_capable"] is True

    agents = data["agents"]
    assert len(agents) == 3
    assert [a["agent_id"] for a in agents] == ["agent_1", "agent_2", "agent_3"]
    assert [a["model_key"] for a in agents] == ["model_a", "model_b", "model_c"]
    assert all(a["is_online"] is True for a in agents)


# 3. Agent online/offline toggling
def test_toggle_agent_status_endpoint(client: TestClient):
    """Verify PATCH /api/agents/{agent_id}/status toggles agent availability."""
    resp_off = client.patch("/api/agents/agent_2/status", json={"is_online": False})
    assert resp_off.status_code == 200
    data_off = resp_off.json()
    assert data_off["agent"]["agent_id"] == "agent_2"
    assert data_off["agent"]["is_online"] is False
    assert data_off["agent"]["status"] == "OFFLINE"
    assert data_off["online_agents"] == 2
    assert data_off["consensus_capable"] is True

    # Restore online
    resp_on = client.patch("/api/agents/agent_2/status", json={"is_online": True})
    assert resp_on.status_code == 200
    data_on = resp_on.json()
    assert data_on["agent"]["is_online"] is True
    assert data_on["online_agents"] == 3


# 4. Traffic sample retrieval
def test_traffic_samples_retrieval(client: TestClient):
    """Verify GET /api/traffic/samples supports category filtering and limits."""
    resp_mixed = client.get("/api/traffic/samples?category=mixed&limit=6")
    assert resp_mixed.status_code == 200
    data_mixed = resp_mixed.json()
    assert data_mixed["category"] == "mixed"
    assert data_mixed["count"] == 6
    assert len(data_mixed["samples"]) == 6

    labels_mixed = {s["ground_truth_label"] for s in data_mixed["samples"]}
    assert labels_mixed == {"Normal", "Malicious"}

    # Check normal filter
    resp_norm = client.get("/api/traffic/samples?category=normal&limit=5")
    assert resp_norm.status_code == 200
    assert all(s["ground_truth_label"] == "Normal" for s in resp_norm.json()["samples"])

    # Check malicious filter
    resp_mal = client.get("/api/traffic/samples?category=malicious&limit=5")
    assert resp_mal.status_code == 200
    assert all(s["ground_truth_label"] == "Malicious" for s in resp_mal.json()["samples"])


# 5. Valid traffic analysis (Normal vs Malicious)
def test_valid_traffic_analysis(client: TestClient):
    """Verify POST /api/analyze processes normal and malicious samples accurately."""
    # Sample 2 is a known Normal record in KDDTest+
    resp_norm = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00002", "source_id": "sim-source-norm-01"},
    )
    assert resp_norm.status_code == 200
    d_norm = resp_norm.json()
    assert d_norm["sample_id"] == "sample-00002"
    assert d_norm["source_id"] == "sim-source-norm-01"
    assert d_norm["ground_truth"]["label"] == "Normal"
    assert d_norm["action"] == "PERMITTED"
    assert d_norm["consensus_decision"] == "NORMAL"
    assert d_norm["was_already_blocked"] is False
    assert d_norm["total_processing_latency_ms"] >= 0

    # Sample 0 is a known Malicious record in KDDTest+
    resp_mal = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "sim-source-mal-01"},
    )
    assert resp_mal.status_code == 200
    d_mal = resp_mal.json()
    assert d_mal["sample_id"] == "sample-00000"
    assert d_mal["ground_truth"]["label"] == "Malicious"
    assert d_mal["action"] == "MITIGATED"
    assert d_mal["consensus_decision"] == "MALICIOUS"
    assert d_mal["malicious_votes"] == 3
    assert len(d_mal["agent_predictions"]) == 3


# 6. Majority-voting results on split-vote sample
def test_majority_voting_split_vote_sample(client: TestClient):
    """Verify 2-of-3 consensus works on a split-vote record (sample-00564 has 2 malicious votes, 1 normal)."""
    resp = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00564", "source_id": "sim-source-split-564"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["malicious_votes"] == 2
    assert data["normal_votes"] == 1
    assert data["required_threshold"] == 2
    assert data["consensus_decision"] == "MALICIOUS"
    assert data["action"] == "MITIGATED"


# 7. One-agent-offline behavior
def test_one_agent_offline_behavior(client: TestClient):
    """Verify that with 1 agent offline, the remaining 2 online agents must both vote malicious."""
    client.patch("/api/agents/agent_1/status", json={"is_online": False})

    resp = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "sim-source-offline-1"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["online_agents"] == 2
    assert data["agent_predictions"]["agent_1"]["status"] == "OFFLINE"
    assert data["agent_predictions"]["agent_1"]["prediction"] is None
    assert data["malicious_votes"] == 2
    assert data["consensus_decision"] == "MALICIOUS"
    assert data["action"] == "MITIGATED"


# 8. Insufficient-agent handling
def test_insufficient_agent_handling(client: TestClient):
    """Verify that when fewer than 2 agents are online, the API returns FAIL_SAFE without mitigation."""
    client.patch("/api/agents/agent_1/status", json={"is_online": False})
    client.patch("/api/agents/agent_2/status", json={"is_online": False})

    # Check health reflects degraded fail-safe status
    health = client.get("/api/health").json()
    assert health["status"] == "degraded_fail_safe"
    assert health["online_agents"] == 1

    # Analyze malicious sample with only 1 agent online
    resp = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "sim-source-failsafe"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["online_agents"] == 1
    assert data["consensus_decision"] == "INSUFFICIENT_AGENTS"
    assert data["consensus_status"] == "FAIL_SAFE"
    assert data["action"] == "PERMITTED"
    assert data["mitigation"] is None
    assert data["security_warning"] is not None
    assert "FAIL_SAFE" in data["security_warning"]


# 9. Virtual mitigation and blocklist retrieval
def test_virtual_mitigation_and_blocklist_retrieval(client: TestClient):
    """Verify GET /api/mitigation/blocked reflects sources blocked after malicious consensus."""
    assert client.get("/api/mitigation/blocked").json()["total_blocked"] == 0

    client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "sim-source-attacker-99"},
    )

    blocked_resp = client.get("/api/mitigation/blocked")
    assert blocked_resp.status_code == 200
    b_data = blocked_resp.json()
    assert b_data["total_blocked"] == 1
    assert "sim-source-attacker-99" in b_data["blocked_ids"]
    assert b_data["blocked_sources"][0]["source_id"] == "sim-source-attacker-99"


# 10. Already-blocked source behavior
def test_already_blocked_source_behavior(client: TestClient):
    """Verify repeated traffic from a blocked synthetic source is dropped immediately."""
    # First request triggers mitigation
    r1 = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "sim-source-repeat"},
    )
    assert r1.json()["action"] == "MITIGATED"
    assert r1.json()["was_already_blocked"] is False

    # Second request from same source is dropped at pre-mitigation filter
    r2 = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00002", "source_id": "sim-source-repeat"},
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["action"] == "DROPPED"
    assert d2["status"] == "ALREADY_BLOCKED"
    assert d2["was_already_blocked"] is True
    assert d2["pipeline_stage"] == "TRAFFIC_FILTER"
    assert d2["agent_predictions"] == {}


# 11. Blocklist reset
def test_blocklist_reset_endpoint(client: TestClient):
    """Verify POST /api/mitigation/reset clears active blocklist while retaining audit logs."""
    client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "sim-source-reset-test"},
    )
    assert client.get("/api/mitigation/blocked").json()["total_blocked"] == 1

    reset_resp = client.post("/api/mitigation/reset")
    assert reset_resp.status_code == 200
    r_data = reset_resp.json()
    assert r_data["status"] == "RESET_SUCCESS"
    assert r_data["cleared_entries_count"] == 1
    assert r_data["active_blocked_count"] == 0
    assert r_data["audit_log_retained"] is True
    assert r_data["total_audit_events"] >= 2

    # Verify blocklist is now empty
    assert client.get("/api/mitigation/blocked").json()["total_blocked"] == 0


# 12. Metrics endpoint
def test_metrics_endpoint(client: TestClient):
    """Verify GET /api/metrics returns Phase 1 and Phase 2 evaluation metrics."""
    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    data = resp.json()
    assert data["dataset_summary"]["test_records"] == 22544
    assert "model_a" in data["individual_models"]
    assert "model_b" in data["individual_models"]
    assert "model_c" in data["individual_models"]
    assert "metrics" in data["multi_agent_consensus"]
    assert data["disagreement_count"] == 472


# 13. Logs endpoint
def test_logs_endpoint(client: TestClient):
    """Verify GET /api/logs returns simulation events and mitigation audit logs."""
    client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "sim-source-log-test"},
    )
    resp = client.get("/api/logs?limit=10")
    assert resp.status_code == 200
    data = resp.json()
    assert data["limit"] == 10
    assert data["mitigation_audit_count"] >= 1
    assert data["simulation_event_count"] >= 1
    assert data["mitigation_audit_logs"][0]["source_id"] == "sim-source-log-test"
    assert data["simulation_events"][0]["sample_id"] == "sample-00000"


# 14. Invalid requests and sample identifiers
def test_invalid_requests_and_error_handling(client: TestClient):
    """Verify proper 404 and 422 HTTP responses for invalid agent IDs, sample IDs, and payloads."""
    # Invalid agent_id -> 404
    bad_agent = client.patch("/api/agents/agent_999/status", json={"is_online": False})
    assert bad_agent.status_code == 404

    # Invalid sample_id format -> 404
    bad_sample_fmt = client.post("/api/analyze", json={"sample_id": "invalid-sample-xyz"})
    assert bad_sample_fmt.status_code == 404

    # Out-of-bounds sample_id -> 404
    oob_sample = client.post("/api/analyze", json={"sample_id": "sample-99999"})
    assert oob_sample.status_code == 404

    # Invalid source_id characters -> 422
    bad_source = client.post(
        "/api/analyze",
        json={"sample_id": "sample-00000", "source_id": "bad source with spaces!@#"},
    )
    assert bad_source.status_code == 422

    # Invalid query parameter on /api/traffic/samples -> 422
    bad_query = client.get("/api/traffic/samples?category=unknown_cat")
    assert bad_query.status_code == 422

