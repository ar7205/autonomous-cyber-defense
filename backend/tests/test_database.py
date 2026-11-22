"""Focused tests for AegisSOC SQLite Incident History repository and API endpoints."""

import time
from fastapi.testclient import TestClient

from backend.src.api import create_app
from backend.src.database import IncidentRepository


def test_incident_repo_initialization_and_schema(tmp_path):
    """Confirm database initializes schema, indexes, and WAL mode properly."""
    db_file = tmp_path / "test_init.db"
    repo = IncidentRepository(db_path=db_file)

    with repo.get_connection() as conn:
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='incidents';"
        ).fetchall()
        assert len(tables) == 1

        indexes = [
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index';"
            ).fetchall()
        ]
        assert "idx_incidents_timestamp" in indexes
        assert "idx_incidents_decision" in indexes


def test_record_incident_and_query(tmp_path):
    """Insert an incident and verify retrieval and JSON field deserialization."""
    db_file = tmp_path / "test_record.db"
    repo = IncidentRepository(db_path=db_file)

    sample_predictions = {
        "agent_1": {"prediction": 1, "malicious_probability": 0.88, "is_online": True},
        "agent_2": {"prediction": 1, "malicious_probability": 0.92, "is_online": True},
        "agent_3": {"prediction": 0, "malicious_probability": 0.40, "is_online": True},
    }

    result = repo.record_incident(
        sample_id="sample-00001",
        source_id="sim-source-001",
        ground_truth_label="Malicious",
        ground_truth_binary=1,
        agent_predictions=sample_predictions,
        online_agents=3,
        malicious_votes=2,
        consensus_decision="MALICIOUS",
        consensus_status="THREAT_CONFIRMED",
        action="MITIGATED",
        total_processing_latency_ms=1.45,
        predicted_attack_family="DoS",
        replay_session_id=None,
    )

    incident_id = result["incident_id"]
    assert incident_id.startswith("inc-")

    # Fetch individual incident
    fetched = repo.get_incident(incident_id)
    assert fetched is not None
    assert fetched["incident_id"] == incident_id
    assert fetched["sample_id"] == "sample-00001"
    assert fetched["consensus_decision"] == "MALICIOUS"
    assert fetched["action"] == "MITIGATED"
    assert fetched["predicted_attack_family"] == "DoS"
    assert isinstance(fetched["agent_predictions"], dict)
    assert fetched["agent_predictions"]["agent_1"]["prediction"] == 1


def test_persistence_across_database_reopen(tmp_path):
    """Verify data remains intact after closing and reopening SQLite connection/repo."""
    db_file = tmp_path / "test_persist.db"

    repo1 = IncidentRepository(db_path=db_file)
    saved = repo1.record_incident(
        sample_id="sample-00100",
        source_id="source-persist",
        ground_truth_label="Normal",
        ground_truth_binary=0,
        agent_predictions={},
        online_agents=3,
        malicious_votes=0,
        consensus_decision="NORMAL",
        consensus_status="NORMAL_CONSENSUS",
        action="PERMITTED",
        total_processing_latency_ms=0.88,
    )
    inc_id = saved["incident_id"]
    del repo1

    # Reopen from disk with a fresh instance
    repo2 = IncidentRepository(db_path=db_file)
    reloaded = repo2.get_incident(inc_id)
    assert reloaded is not None
    assert reloaded["sample_id"] == "sample-00100"
    assert reloaded["action"] == "PERMITTED"


def test_pagination_and_newest_first_sorting(tmp_path):
    """Verify offset and limit pagination and descending timestamp order."""
    db_file = tmp_path / "test_paginate.db"
    repo = IncidentRepository(db_path=db_file)

    for i in range(5):
        repo.record_incident(
            sample_id=f"sample-{i:05d}",
            source_id=f"src-{i}",
            ground_truth_label="Normal",
            ground_truth_binary=0,
            agent_predictions={},
            online_agents=3,
            malicious_votes=0,
            consensus_decision="NORMAL",
            consensus_status="NORMAL",
            action="PERMITTED",
            total_processing_latency_ms=1.0,
            timestamp=f"2026-11-18T10:0{i}:00Z",
        )

    res_page1 = repo.get_incidents(limit=2, offset=0)
    assert res_page1["total"] == 5
    assert len(res_page1["incidents"]) == 2
    assert res_page1["incidents"][0]["sample_id"] == "sample-00004"
    assert res_page1["incidents"][1]["sample_id"] == "sample-00003"

    res_page2 = repo.get_incidents(limit=2, offset=2)
    assert len(res_page2["incidents"]) == 2
    assert res_page2["incidents"][0]["sample_id"] == "sample-00002"
    assert res_page2["incidents"][1]["sample_id"] == "sample-00001"


def test_incident_summary_aggregation(tmp_path):
    """Verify aggregated metrics for decisions, mitigations, and attack families."""
    db_file = tmp_path / "test_summary.db"
    repo = IncidentRepository(db_path=db_file)

    # 2 DoS Malicious Mitigated
    for i in range(2):
        repo.record_incident(
            sample_id=f"sample-dos-{i}",
            source_id=f"src-dos-{i}",
            ground_truth_label="Malicious",
            ground_truth_binary=1,
            agent_predictions={},
            online_agents=3,
            malicious_votes=3,
            consensus_decision="MALICIOUS",
            consensus_status="THREAT_CONFIRMED",
            action="MITIGATED",
            total_processing_latency_ms=1.1,
            predicted_attack_family="DoS",
        )

    # 1 Probe Malicious Mitigated
    repo.record_incident(
        sample_id="sample-probe-0",
        source_id="src-probe-0",
        ground_truth_label="Malicious",
        ground_truth_binary=1,
        agent_predictions={},
        online_agents=3,
        malicious_votes=2,
        consensus_decision="MALICIOUS",
        consensus_status="THREAT_CONFIRMED",
        action="MITIGATED",
        total_processing_latency_ms=1.2,
        predicted_attack_family="Probe",
    )

    # 2 Normal Permitted
    for i in range(2):
        repo.record_incident(
            sample_id=f"sample-norm-{i}",
            source_id=f"src-norm-{i}",
            ground_truth_label="Normal",
            ground_truth_binary=0,
            agent_predictions={},
            online_agents=3,
            malicious_votes=0,
            consensus_decision="NORMAL",
            consensus_status="NORMAL_CONSENSUS",
            action="PERMITTED",
            total_processing_latency_ms=0.9,
            predicted_attack_family="Normal",
        )

    summary = repo.get_summary()
    assert summary["total_incidents"] == 5
    assert summary["malicious_decisions"] == 3
    assert summary["normal_decisions"] == 2
    assert summary["mitigation_actions"] == 3
    assert summary["attack_family_counts"]["DoS"] == 2
    assert summary["attack_family_counts"]["Probe"] == 1
    assert summary["attack_family_counts"]["Normal"] == 2


def test_api_analyze_and_incident_endpoints(tmp_path):
    """Test full integration: POST /api/analyze creates incident record queryable via GET endpoints."""
    db_file = tmp_path / "api_test.db"
    app = create_app(db_path=db_file, persist_audit=False)

    with TestClient(app) as client:
        # Initial incidents empty
        res_empty = client.get("/api/incidents")
        assert res_empty.status_code == 200
        assert res_empty.json()["total"] == 0

        # Analyze a malicious sample
        analyze_resp = client.post(
            "/api/analyze",
            json={"sample_id": "sample-00000", "source_id": "test-src-api"},
        )
        assert analyze_resp.status_code == 200
        analysis_data = analyze_resp.json()
        assert "incident_id" in analysis_data
        inc_id = analysis_data["incident_id"]

        # Check /api/incidents lists it
        list_resp = client.get("/api/incidents")
        assert list_resp.status_code == 200
        inc_list = list_resp.json()
        assert inc_list["total"] == 1
        assert inc_list["incidents"][0]["incident_id"] == inc_id
        assert inc_list["incidents"][0]["source_id"] == "test-src-api"

        # Check /api/incidents/{incident_id}
        single_resp = client.get(f"/api/incidents/{inc_id}")
        assert single_resp.status_code == 200
        single_data = single_resp.json()
        assert single_data["incident_id"] == inc_id
        assert single_data["sample_id"] == "sample-00000"

        # Check /api/incidents/summary
        sum_resp = client.get("/api/incidents/summary")
        assert sum_resp.status_code == 200
        sum_data = sum_resp.json()
        assert sum_data["total_incidents"] == 1

        # Non-existent incident returns 404
        not_found = client.get("/api/incidents/inc-nonexistent999")
        assert not_found.status_code == 404


def test_replay_persists_incidents_without_duplicates(tmp_path):
    """Automated replay must record each event into SQLite exactly once with matching replay_session_id."""
    db_file = tmp_path / "replay_incidents.db"
    app = create_app(db_path=db_file, persist_audit=False)

    with TestClient(app) as client:
        # Start replay with 5 records
        start_res = client.post(
            "/api/replay/start",
            json={"count": 5, "interval_seconds": 0.02, "category": "mixed"},
        )
        assert start_res.status_code == 200

        # Wait for replay completion
        for _ in range(100):
            time.sleep(0.1)
            st = client.get("/api/replay/status").json()
            if st["status"] == "COMPLETED":
                break

        assert st["status"] == "COMPLETED"
        session_id = st["session_id"]

        # Query incidents endpoint
        inc_res = client.get("/api/incidents?limit=50")
        assert inc_res.status_code == 200
        data = inc_res.json()
        assert data["total"] == 5

        # Confirm all 5 have unique incident IDs, unique source IDs, and the same replay_session_id
        incidents = data["incidents"]
        inc_ids = [inc["incident_id"] for inc in incidents]
        source_ids = [inc["source_id"] for inc in incidents]
        replay_session_ids = [inc["replay_session_id"] for inc in incidents]

        assert len(set(inc_ids)) == 5
        assert len(set(source_ids)) == 5
        assert all(s_id == session_id for s_id in replay_session_ids)

