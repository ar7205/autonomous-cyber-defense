"""Automated test suite for Phase 2: Multi-Agent Coordination, Consensus & Virtual Mitigation."""

from datetime import datetime
from pathlib import Path
import pytest

from backend.src.agents import (
    AgentPredictionMessage,
    create_default_agents,
)
from backend.src.consensus import ConsensusEngine
from backend.src.dataset import load_raw_dataset
from backend.src.mitigation import VirtualMitigationEngine
from backend.src.simulation import SimulationController

TEST_DATA_PATH = Path("backend/data/KDDTest+.txt")
MODELS_DIR = Path("backend/models")


@pytest.fixture
def test_dataset():
    """Load test records."""
    return load_raw_dataset(TEST_DATA_PATH)


@pytest.fixture
def default_agents():
    """Instantiate the 3 security agents."""
    return create_default_agents(MODELS_DIR)


@pytest.fixture
def sample_attack_record(test_dataset):
    """Retrieve first attack record."""
    return test_dataset[test_dataset["label"] == "Attack"].iloc[0].to_dict()


@pytest.fixture
def sample_normal_record(test_dataset):
    """Retrieve first normal record."""
    return test_dataset[test_dataset["label"] == "Normal"].iloc[0].to_dict()


# 1. Correct model-to-agent assignment
def test_model_to_agent_assignment(default_agents):
    """Verify that agents 1, 2, and 3 are assigned Models A, B, and C respectively."""
    assert len(default_agents) == 3
    a1, a2, a3 = default_agents

    assert a1.agent_id == "agent_1"
    assert a1.model_key == "model_a"
    assert "Model A" in a1.name
    assert a1.is_online is True

    assert a2.agent_id == "agent_2"
    assert a2.model_key == "model_b"
    assert "Model B" in a2.name
    assert a2.is_online is True

    assert a3.agent_id == "agent_3"
    assert a3.model_key == "model_c"
    assert "Model C" in a3.name
    assert a3.is_online is True


# 2. Independent agent predictions
def test_independent_agent_predictions(default_agents, sample_attack_record):
    """Verify that each agent independently executes inference and returns structured messages."""
    for agent in default_agents:
        msg = agent.process_record(sample_attack_record)
        assert isinstance(msg, AgentPredictionMessage)
        assert msg.agent_id == agent.agent_id
        assert msg.status == "ONLINE"
        assert msg.is_online is True
        assert msg.prediction in (0, 1)
        assert msg.label in ("Normal", "Malicious")
        assert 0.0 <= msg.malicious_probability <= 1.0
        assert msg.processing_time_ms >= 0.0


# 3. Correct 2-of-3 voting
def test_consensus_2_of_3_voting_rules():
    """Verify strict 2-of-3 configured-agent voting across all vote combinations."""
    engine = ConsensusEngine(total_configured_agents=3, required_threshold=2)

    def make_msg(agent_id, pred, is_online=True):
        return AgentPredictionMessage(
            agent_id=agent_id,
            name=f"Agent {agent_id}",
            model_key=f"model_{agent_id}",
            is_online=is_online,
            status="ONLINE" if is_online else "OFFLINE",
            prediction=pred if is_online else None,
            label=("Malicious" if pred == 1 else "Normal") if is_online else None,
            malicious_probability=0.9 if pred == 1 else 0.1,
            processing_time_ms=0.5,
            timestamp=datetime.now().isoformat(),
        )

    # 3 malicious votes -> MALICIOUS
    res = engine.evaluate_predictions(
        [make_msg("1", 1), make_msg("2", 1), make_msg("3", 1)]
    )
    assert res.is_threat is True
    assert res.consensus_decision == "MALICIOUS"
    assert res.malicious_votes == 3
    assert res.consensus_status == "CONSENSUS_REACHED"

    # 2 malicious votes -> MALICIOUS
    res = engine.evaluate_predictions(
        [make_msg("1", 1), make_msg("2", 1), make_msg("3", 0)]
    )
    assert res.is_threat is True
    assert res.consensus_decision == "MALICIOUS"
    assert res.malicious_votes == 2

    # 1 malicious vote -> NORMAL (no mitigation)
    res = engine.evaluate_predictions(
        [make_msg("1", 1), make_msg("2", 0), make_msg("3", 0)]
    )
    assert res.is_threat is False
    assert res.consensus_decision == "NORMAL"
    assert res.malicious_votes == 1

    # 0 malicious votes -> NORMAL (no mitigation)
    res = engine.evaluate_predictions(
        [make_msg("1", 0), make_msg("2", 0), make_msg("3", 0)]
    )
    assert res.is_threat is False
    assert res.consensus_decision == "NORMAL"
    assert res.malicious_votes == 0


# 4. One-agent-offline behavior
def test_one_agent_offline_behavior():
    """Verify that when 1 agent is offline, both remaining online agents must vote malicious (2 votes) to confirm threat."""
    engine = ConsensusEngine(total_configured_agents=3, required_threshold=2)

    def make_msg(agent_id, pred, is_online=True):
        return AgentPredictionMessage(
            agent_id=agent_id,
            name=f"Agent {agent_id}",
            model_key=f"model_{agent_id}",
            is_online=is_online,
            status="ONLINE" if is_online else "OFFLINE",
            prediction=pred if is_online else None,
            label=("Malicious" if pred == 1 else "Normal") if is_online else None,
            malicious_probability=0.9 if pred == 1 else 0.1,
            processing_time_ms=0.5,
            timestamp=datetime.now().isoformat(),
        )

    # Agent 3 offline, Agent 1 and 2 vote malicious (2 votes >= 2 threshold) -> MALICIOUS
    res = engine.evaluate_predictions(
        [make_msg("1", 1), make_msg("2", 1), make_msg("3", None, is_online=False)]
    )
    assert res.online_agents == 2
    assert res.malicious_votes == 2
    assert res.is_threat is True
    assert res.consensus_decision == "MALICIOUS"

    # Agent 3 offline, Agent 1 votes malicious, Agent 2 votes normal (1 vote < 2 threshold) -> NORMAL
    res = engine.evaluate_predictions(
        [make_msg("1", 1), make_msg("2", 0), make_msg("3", None, is_online=False)]
    )
    assert res.online_agents == 2
    assert res.malicious_votes == 1
    assert res.is_threat is False
    assert res.consensus_decision == "NORMAL"


# 5. Insufficient-agent handling
def test_insufficient_agent_handling():
    """Verify that when fewer than 2 agents are online, system fails safely without automatic mitigation."""
    engine = ConsensusEngine(total_configured_agents=3, required_threshold=2)

    def make_msg(agent_id, pred, is_online=True):
        return AgentPredictionMessage(
            agent_id=agent_id,
            name=f"Agent {agent_id}",
            model_key=f"model_{agent_id}",
            is_online=is_online,
            status="ONLINE" if is_online else "OFFLINE",
            prediction=pred if is_online else None,
            label=("Malicious" if pred == 1 else "Normal") if is_online else None,
            malicious_probability=0.95 if pred == 1 else 0.05,
            processing_time_ms=0.5,
            timestamp=datetime.now().isoformat(),
        )

    # Only 1 agent online (even if it votes malicious) -> FAIL SAFE
    res = engine.evaluate_predictions(
        [
            make_msg("1", 1, is_online=True),
            make_msg("2", None, is_online=False),
            make_msg("3", None, is_online=False),
        ]
    )
    assert res.online_agents == 1
    assert res.is_threat is False
    assert res.consensus_decision == "INSUFFICIENT_AGENTS"
    assert res.consensus_status == "FAIL_SAFE"

    # 0 agents online -> FAIL SAFE
    res_zero = engine.evaluate_predictions(
        [
            make_msg("1", None, is_online=False),
            make_msg("2", None, is_online=False),
            make_msg("3", None, is_online=False),
        ]
    )
    assert res_zero.online_agents == 0
    assert res_zero.is_threat is False
    assert res_zero.consensus_decision == "INSUFFICIENT_AGENTS"
    assert res_zero.consensus_status == "FAIL_SAFE"


# 6. Virtual blocklist updates
def test_virtual_blocklist_updates():
    """Verify adding sources to the in-memory blocklist."""
    mitigation = VirtualMitigationEngine(persist_audit=False)
    assert not mitigation.is_blocked("sim-source-100")

    result = mitigation.block_source("sim-source-100", reason="Consensus threat confirmed")
    assert result["status"] == "SUCCESSFULLY_BLOCKED"
    assert mitigation.is_blocked("sim-source-100")
    assert len(mitigation.get_blocklist()) == 1


# 7. Duplicate mitigation prevention
def test_duplicate_mitigation_prevention():
    """Verify that duplicate blocks for the same synthetic identifier are prevented."""
    mitigation = VirtualMitigationEngine(persist_audit=False)
    r1 = mitigation.block_source("sim-source-101", reason="First block")
    assert r1["status"] == "SUCCESSFULLY_BLOCKED"

    r2 = mitigation.block_source("sim-source-101", reason="Second attempt")
    assert r2["status"] == "ALREADY_BLOCKED"
    assert r2["event_type"] == "DUPLICATE_BLOCK_ATTEMPT"
    assert len(mitigation.get_blocklist()) == 1


# 8. Synthetic source ID consistency & reset
def test_synthetic_source_id_consistency_and_reset():
    """Verify synthetic identifier stability and reset functionality."""
    mitigation = VirtualMitigationEngine(persist_audit=False)
    sources = ["sim-source-001", "sim-source-002", "sim-source-003"]
    for s in sources:
        mitigation.block_source(s, reason="Attack traffic")

    assert len(mitigation.get_blocklist()) == 3
    assert set(mitigation.get_blocked_ids()) == set(sources)

    mitigation.reset_blocklist()
    assert len(mitigation.get_blocklist()) == 0
    assert not mitigation.is_blocked("sim-source-001")


# 9. Audit logging
def test_audit_logging():
    """Verify structured chronological audit trail of all mitigation actions."""
    mitigation = VirtualMitigationEngine(persist_audit=False)
    mitigation.block_source("sim-source-001", reason="Malicious consensus")
    mitigation.block_source("sim-source-001", reason="Duplicate attempt")
    mitigation.unblock_source("sim-source-001", reason="Analyst review")
    mitigation.reset_blocklist()

    logs = mitigation.get_audit_log()
    assert len(logs) == 4
    event_types = [entry["event_type"] for entry in logs]
    assert event_types == [
        "SOURCE_BLOCKED",
        "DUPLICATE_BLOCK_ATTEMPT",
        "SOURCE_UNBLOCKED",
        "BLOCKLIST_RESET",
    ]


# 10. End-to-end simulation execution
def test_end_to_end_simulation_execution(sample_normal_record, sample_attack_record):
    """Verify end-to-end simulation flow across traffic ingestion, voting, and virtual mitigation."""
    sim = SimulationController()
    sim.reset()

    # Normal traffic -> PERMITTED
    res_norm = sim.process_traffic(sample_normal_record, source_id="sim-source-normal")
    assert res_norm["action"] == "PERMITTED"
    assert res_norm["consensus"]["consensus_decision"] == "NORMAL"
    assert not sim.mitigation_engine.is_blocked("sim-source-normal")

    # Attack traffic -> MITIGATED
    res_att = sim.process_traffic(sample_attack_record, source_id="sim-source-malicious")
    assert res_att["action"] == "MITIGATED"
    assert res_att["consensus"]["consensus_decision"] == "MALICIOUS"
    assert sim.mitigation_engine.is_blocked("sim-source-malicious")

    # Subsequent traffic from same blocked source -> DROPPED immediately by TRAFFIC_FILTER
    res_repeat = sim.process_traffic(sample_attack_record, source_id="sim-source-malicious")
    assert res_repeat["action"] == "DROPPED"
    assert res_repeat["status"] == "ALREADY_BLOCKED"
    assert res_repeat["pipeline_stage"] == "TRAFFIC_FILTER"
    # No agent predictions should be invoked for already blocked sources
    assert res_repeat["agent_predictions"] == {}

    # Simulate 1 agent offline
    sim.set_agent_status("agent_1", False)
    res_att2 = sim.process_traffic(sample_attack_record, source_id="sim-source-malicious-2")
    assert res_att2["consensus"]["online_agents"] == 2
    assert res_att2["agent_predictions"]["agent_1"]["status"] == "OFFLINE"
    assert res_att2["action"] == "MITIGATED"

    # Simulate 2 agents offline -> FAIL SAFE without mitigation
    sim.set_agent_status("agent_2", False)
    res_att3 = sim.process_traffic(sample_attack_record, source_id="sim-source-malicious-3")
    assert res_att3["consensus"]["consensus_status"] == "FAIL_SAFE"
    assert res_att3["consensus"]["consensus_decision"] == "INSUFFICIENT_AGENTS"
    assert res_att3["action"] == "PERMITTED"
    assert not sim.mitigation_engine.is_blocked("sim-source-malicious-3")

