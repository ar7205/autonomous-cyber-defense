"""SQLite Incident History Repository for AegisSOC.

Persists each completed traffic evaluation event (manual analysis and replay)
using Python's built-in sqlite3 module with short-lived connections and WAL mode.
"""

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sqlite3
from typing import Any, Dict, Optional, Union
import uuid

logger = logging.getLogger("aegis.database")

DEFAULT_DB_PATH = Path("backend/data/aegissoc.db")


class IncidentRepository:
    """Manages persistent SQLite storage and querying of security incident records."""

    def __init__(self, db_path: Union[str, Path] = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def get_connection(self) -> sqlite3.Connection:
        """Create a short-lived SQLite connection configured for concurrent safety."""
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Initialize SQLite schema, WAL journal mode, and performance indexes."""
        with self.get_connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    sample_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    ground_truth_label TEXT NOT NULL,
                    ground_truth_binary INTEGER NOT NULL,
                    agent_predictions TEXT NOT NULL,
                    online_agents INTEGER NOT NULL,
                    malicious_votes INTEGER NOT NULL,
                    consensus_decision TEXT NOT NULL,
                    consensus_status TEXT NOT NULL,
                    predicted_attack_family TEXT,
                    action TEXT NOT NULL,
                    total_processing_latency_ms REAL NOT NULL,
                    replay_session_id TEXT
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp DESC);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_decision ON incidents(consensus_decision);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_family ON incidents(predicted_attack_family);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_replay_session ON incidents(replay_session_id);"
            )
            conn.commit()

    def record_incident(
        self,
        sample_id: str,
        source_id: str,
        ground_truth_label: str,
        ground_truth_binary: int,
        agent_predictions: Union[Dict[str, Any], str],
        online_agents: int,
        malicious_votes: int,
        consensus_decision: str,
        consensus_status: str,
        action: str,
        total_processing_latency_ms: float,
        predicted_attack_family: Optional[str] = None,
        replay_session_id: Optional[str] = None,
        timestamp: Optional[str] = None,
        incident_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Insert a completed traffic analysis event into SQLite.

        Raises:
            sqlite3.Error: If the insert fails, ensuring database errors are not silently ignored.
        """
        now_iso = timestamp or datetime.now(timezone.utc).isoformat()
        inc_id = incident_id or f"inc-{uuid.uuid4().hex[:12]}"

        predictions_str = (
            json.dumps(agent_predictions)
            if not isinstance(agent_predictions, str)
            else agent_predictions
        )

        query = """
            INSERT INTO incidents (
                incident_id,
                timestamp,
                sample_id,
                source_id,
                ground_truth_label,
                ground_truth_binary,
                agent_predictions,
                online_agents,
                malicious_votes,
                consensus_decision,
                consensus_status,
                predicted_attack_family,
                action,
                total_processing_latency_ms,
                replay_session_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """

        params = (
            inc_id,
            now_iso,
            str(sample_id),
            str(source_id),
            str(ground_truth_label),
            int(ground_truth_binary),
            predictions_str,
            int(online_agents),
            int(malicious_votes),
            str(consensus_decision),
            str(consensus_status),
            str(predicted_attack_family) if predicted_attack_family else None,
            str(action),
            float(total_processing_latency_ms),
            str(replay_session_id) if replay_session_id else None,
        )

        try:
            with self.get_connection() as conn:
                conn.execute(query, params)
                conn.commit()
        except sqlite3.Error as exc:
            logger.exception("Failed to insert incident %s into SQLite: %s", inc_id, exc)
            raise

        return {
            "incident_id": inc_id,
            "timestamp": now_iso,
            "sample_id": sample_id,
            "source_id": source_id,
            "ground_truth_label": ground_truth_label,
            "ground_truth_binary": ground_truth_binary,
            "agent_predictions": (
                agent_predictions
                if isinstance(agent_predictions, dict)
                else json.loads(predictions_str)
            ),
            "online_agents": online_agents,
            "malicious_votes": malicious_votes,
            "consensus_decision": consensus_decision,
            "consensus_status": consensus_status,
            "predicted_attack_family": predicted_attack_family,
            "action": action,
            "total_processing_latency_ms": total_processing_latency_ms,
            "replay_session_id": replay_session_id,
        }

    def get_incidents(
        self,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Return a paginated list of incidents sorted newest first."""
        with self.get_connection() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS total FROM incidents;").fetchone()
            total_count = int(total_row["total"]) if total_row else 0

            query = """
                SELECT * FROM incidents
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ? OFFSET ?;
            """
            rows = conn.execute(query, (limit, offset)).fetchall()

            incidents = [self._row_to_dict(r) for r in rows]

        return {
            "total": total_count,
            "limit": limit,
            "offset": offset,
            "incidents": incidents,
        }

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single incident by its unique ID."""
        clean_id = incident_id.strip()
        with self.get_connection() as conn:
            query = "SELECT * FROM incidents WHERE incident_id = ?;"
            row = conn.execute(query, (clean_id,)).fetchone()

            if row is None:
                return None
            return self._row_to_dict(row)

    def get_summary(self) -> Dict[str, Any]:
        """Aggregate total incidents, decisions, attack families, and mitigations."""
        with self.get_connection() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS total FROM incidents;").fetchone()
            total_incidents = int(total_row["total"]) if total_row else 0

            malicious_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE consensus_decision = 'MALICIOUS';"
            ).fetchone()
            malicious_decisions = int(malicious_row["cnt"]) if malicious_row else 0

            normal_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE consensus_decision = 'NORMAL';"
            ).fetchone()
            normal_decisions = int(normal_row["cnt"]) if normal_row else 0

            mitigation_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE action = 'MITIGATED';"
            ).fetchone()
            mitigation_actions = int(mitigation_row["cnt"]) if mitigation_row else 0

            # Attack family aggregation
            family_rows = conn.execute(
                """
                SELECT COALESCE(predicted_attack_family, 'Unspecified') AS family, COUNT(*) AS cnt
                FROM incidents
                GROUP BY predicted_attack_family;
                """
            ).fetchall()
            attack_family_counts = {r["family"]: int(r["cnt"]) for r in family_rows}

            # Consensus decision aggregation
            decision_rows = conn.execute(
                """
                SELECT consensus_decision, COUNT(*) AS cnt
                FROM incidents
                GROUP BY consensus_decision;
                """
            ).fetchall()
            decision_counts = {r["consensus_decision"]: int(r["cnt"]) for r in decision_rows}

            # Agent availability outcomes aggregation (for multi-agent quorum analytics)
            availability_rows = conn.execute(
                """
                SELECT COALESCE(online_agents, 3) AS online_cnt, consensus_decision, COUNT(*) AS cnt
                FROM incidents
                GROUP BY online_agents, consensus_decision;
                """
            ).fetchall()
            agent_availability_outcomes = [
                {
                    "online_agents": int(r["online_cnt"]),
                    "consensus_decision": r["consensus_decision"],
                    "count": int(r["cnt"]),
                }
                for r in availability_rows
            ]

        return {
            "total_incidents": total_incidents,
            "malicious_decisions": malicious_decisions,
            "normal_decisions": normal_decisions,
            "mitigation_actions": mitigation_actions,
            "attack_family_counts": attack_family_counts,
            "consensus_decision_counts": decision_counts,
            "agent_availability_outcomes": agent_availability_outcomes,
        }

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        """Convert a sqlite3.Row to a structured Python dictionary."""
        d = dict(row)
        # Parse agent_predictions JSON string back to dict
        if "agent_predictions" in d and isinstance(d["agent_predictions"], str):
            try:
                d["agent_predictions"] = json.loads(d["agent_predictions"])
            except Exception:
                d["agent_predictions"] = {}
        return d

