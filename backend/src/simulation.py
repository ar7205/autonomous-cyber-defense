"""End-to-end Simulation Controller for Autonomous Multi-Agent Cyber Defense."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
import pandas as pd

from backend.src.agents import AgentPredictionMessage, SecurityAgent, create_default_agents
from backend.src.consensus import ConsensusEngine, ConsensusResult
from backend.src.mitigation import VirtualMitigationEngine
from backend.src.preprocessing import transform_data
import joblib


class SimulationController:
    """Coordinates traffic evaluation, multi-agent voting, consensus, and virtual mitigation.

    Operates completely in-process without network overhead or framework coupling.
    """

    def __init__(
        self,
        models_dir: Union[str, Path] = "backend/models",
        audit_log_path: Optional[Union[str, Path]] = "backend/reports/mitigation_audit_log.json",
    ):
        """Initialize controller, agents, consensus, and mitigation engine."""
        self.models_dir = Path(models_dir)
        self.agents: Dict[str, SecurityAgent] = {
            agent.agent_id: agent for agent in create_default_agents(self.models_dir)
        }
        self.consensus_engine = ConsensusEngine(
            total_configured_agents=len(self.agents),
            required_threshold=2,
        )
        self.mitigation_engine = VirtualMitigationEngine(
            audit_log_path=audit_log_path,
            persist_audit=True,
        )

        # Optional separate multiclass Random Forest for attack-family identification
        multiclass_artifact = self.models_dir / "multiclass_model.joblib"
        if multiclass_artifact.is_file():
            self.multiclass_model = joblib.load(multiclass_artifact)
        else:
            self.multiclass_model = None

    def set_agent_status(self, agent_id: str, is_online: bool) -> bool:
        """Toggle an agent online or offline to simulate availability events."""
        if agent_id not in self.agents:
            raise KeyError(
                f"Unknown agent '{agent_id}'. Configured agents: {list(self.agents.keys())}"
            )
        self.agents[agent_id].set_online(is_online)
        return self.agents[agent_id].is_online

    def get_agents_status(self) -> Dict[str, Dict[str, Any]]:
        """Return the current online/offline status and metadata for all configured agents."""
        return {
            aid: {
                "agent_id": a.agent_id,
                "name": a.name,
                "model_key": a.model_key,
                "is_online": a.is_online,
                "status": "ONLINE" if a.is_online else "OFFLINE",
            }
            for aid, a in self.agents.items()
        }

    def predict_attack_family(
        self,
        record: Union[Dict[str, Any], pd.Series, List[Any], Tuple[Any, ...], np.ndarray],
    ) -> Optional[Dict[str, Any]]:
        """Predict specific attack family (Normal, DoS, Probe, R2L, U2R) using multiclass model.

        Kept strictly separate from the 3 binary agents and 2-of-3 consensus logic.
        """
        if self.multiclass_model is None:
            return None

        # Reuse preprocessor from one of the agents
        sample_agent = next(iter(self.agents.values()))
        df_norm = sample_agent._normalize_input(record)
        X_trans = transform_data(sample_agent.preprocessor, df_norm)

        pred_family = str(self.multiclass_model.predict(X_trans)[0])
        probs = self.multiclass_model.predict_proba(X_trans)[0]
        classes = list(self.multiclass_model.classes_)

        prob_dict = {
            cls_name: round(float(probs[i]), 6) for i, cls_name in enumerate(classes)
        }

        return {
            "predicted_family": pred_family,
            "confidence": round(float(np.max(probs)), 6),
            "probabilities": prob_dict,
        }

    def process_traffic(
        self,
        record: Union[Dict[str, Any], pd.Series, List[Any], Tuple[Any, ...], np.ndarray],
        source_id: str = "sim-source-001",
    ) -> Dict[str, Any]:
        """Process a single NSL-KDD record through the multi-agent defense pipeline.

        Execution steps:
        1. Check whether source_id is already blocked in virtual blocklist.
        2. Query available security agents.
        3. Evaluate agent predictions via 2-of-3 consensus engine.
        4. Trigger virtual mitigation if consensus confirms a threat.
        5. Return comprehensive structured result.

        Args:
            record: 41-feature NSL-KDD traffic record.
            source_id: Synthetic identifier representing traffic source.

        Returns:
            Structured dictionary of decisions, agent votes, and mitigation actions.
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        clean_source_id = str(source_id).strip()

        # Step 1: Pre-mitigation check (In-memory Virtual Blocklist)
        if self.mitigation_engine.is_blocked(clean_source_id):
            return {
                "source_id": clean_source_id,
                "pipeline_stage": "TRAFFIC_FILTER",
                "action": "DROPPED",
                "status": "ALREADY_BLOCKED",
                "message": (
                    f"Traffic from source '{clean_source_id}' was immediately dropped "
                    "by the virtual mitigation blocklist."
                ),
                "agent_predictions": {},
                "consensus": None,
                "mitigation": {
                    "status": "PREVIOUSLY_BLOCKED",
                    "source_id": clean_source_id,
                },
                "timestamp": now_iso,
            }

        # Step 2: Query security agents (in-process)
        agent_messages: List[AgentPredictionMessage] = []
        for agent in self.agents.values():
            msg = agent.process_record(record)
            agent_messages.append(msg)

        # Step 3: Run consensus algorithm
        consensus: ConsensusResult = self.consensus_engine.evaluate_predictions(agent_messages)

        # Step 4: Invoke virtual mitigation if consensus reached on threat
        mitigation_result: Optional[Dict[str, Any]] = None
        action = "PERMITTED"

        if consensus.is_threat:
            mitigation_result = self.mitigation_engine.block_source(
                source_id=clean_source_id,
                reason=consensus.reason,
                consensus_metadata=consensus.to_dict(),
            )
            action = "MITIGATED"

        # Step 5: Classify attack family (multiclass classification, separate from binary consensus)
        attack_family_result = self.predict_attack_family(record)

        # Step 6: Construct structured outcome
        return {
            "source_id": clean_source_id,
            "pipeline_stage": "COMPLETED",
            "action": action,
            "status": "SUCCESS",
            "agent_predictions": {
                msg.agent_id: msg.to_dict() for msg in agent_messages
            },
            "consensus": consensus.to_dict(),
            "mitigation": mitigation_result,
            "attack_family": attack_family_result,
            "timestamp": now_iso,
        }

    def reset(self) -> None:
        """Reset simulation state: restores all agents to online and clears blocklist."""
        for agent in self.agents.values():
            agent.set_online(True)
        self.mitigation_engine.reset_blocklist()

