"""Consensus Engine implementing strict 2-of-3 configured-agent majority voting."""

from dataclasses import asdict, dataclass
import time
from typing import Any, Dict, List

from backend.src.agents import AgentPredictionMessage


@dataclass
class ConsensusResult:
    """Structured decision outcome from multi-agent consensus voting."""

    agent_predictions: Dict[str, Dict[str, Any]]
    malicious_votes: int
    normal_votes: int
    total_configured_agents: int
    online_agents: int
    required_threshold: int
    is_threat: bool
    consensus_decision: str  # "MALICIOUS", "NORMAL", or "INSUFFICIENT_AGENTS"
    consensus_status: str  # "CONSENSUS_REACHED" or "FAIL_SAFE"
    reason: str
    consensus_latency_ms: float

    def to_dict(self) -> Dict[str, Any]:
        """Convert dataclass to dictionary."""
        return asdict(self)


class ConsensusEngine:
    """Consensus voting engine for multi-agent threat classification.

    Applies a strict 2-of-3 configured-agent threshold:
    - 2 or 3 malicious votes: Malicious consensus (Threat confirmed).
    - 0 or 1 malicious votes: Normal consensus (No mitigation).
    - One agent offline: Both remaining agents must vote malicious (2 votes) to confirm threat.
    - Fewer than 2 agents online: Fail safe without automatic mitigation.
    - Threshold is NEVER dynamically decreased.
    """

    def __init__(
        self,
        total_configured_agents: int = 3,
        required_threshold: int = 2,
    ):
        """Initialize consensus engine parameters.

        Args:
            total_configured_agents: Total agents configured in system (default 3).
            required_threshold: Minimum affirmative malicious votes needed (default 2).
        """
        self.total_configured_agents = total_configured_agents
        self.required_threshold = required_threshold

    def evaluate_predictions(
        self, agent_messages: List[AgentPredictionMessage]
    ) -> ConsensusResult:
        """Aggregate agent prediction messages and determine consensus.

        Args:
            agent_messages: List of prediction messages from configured agents.

        Returns:
            ConsensusResult detailing votes, decision, status, and rationales.
        """
        start_time = time.perf_counter()

        predictions_dict: Dict[str, Dict[str, Any]] = {}
        online_count = 0
        malicious_votes = 0
        normal_votes = 0

        for msg in agent_messages:
            predictions_dict[msg.agent_id] = msg.to_dict()
            if msg.is_online and msg.prediction is not None:
                online_count += 1
                if msg.prediction == 1:
                    malicious_votes += 1
                elif msg.prediction == 0:
                    normal_votes += 1

        # Check availability constraint: minimum 2 online agents required for valid voting
        if online_count < self.required_threshold:
            decision = "INSUFFICIENT_AGENTS"
            status = "FAIL_SAFE"
            is_threat = False
            reason = (
                f"Fail safe: Only {online_count}/{self.total_configured_agents} agents online. "
                f"At least {self.required_threshold} online agents required to form consensus. "
                "Automatic mitigation halted."
            )
        else:
            # We have >= 2 online agents. Check threshold (strict 2-of-3 configured agents)
            if malicious_votes >= self.required_threshold:
                decision = "MALICIOUS"
                status = "CONSENSUS_REACHED"
                is_threat = True
                reason = (
                    f"Threat confirmed: {malicious_votes}/{self.total_configured_agents} "
                    f"configured agents voted malicious (threshold: {self.required_threshold}). "
                    f"Online agents: {online_count}."
                )
            else:
                decision = "NORMAL"
                status = "CONSENSUS_REACHED"
                is_threat = False
                reason = (
                    f"Traffic cleared: {malicious_votes}/{self.total_configured_agents} "
                    f"configured agents voted malicious (below threshold {self.required_threshold}). "
                    f"Normal votes: {normal_votes}, Online agents: {online_count}."
                )

        latency_ms = (time.perf_counter() - start_time) * 1000.0

        return ConsensusResult(
            agent_predictions=predictions_dict,
            malicious_votes=malicious_votes,
            normal_votes=normal_votes,
            total_configured_agents=self.total_configured_agents,
            online_agents=online_count,
            required_threshold=self.required_threshold,
            is_threat=is_threat,
            consensus_decision=decision,
            consensus_status=status,
            reason=reason,
            consensus_latency_ms=round(latency_ms, 4),
        )

