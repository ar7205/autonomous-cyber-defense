"""FastAPI REST Backend for Autonomous Distributed Cyber Defense Simulation.

Exposes Phase 1 (ML Threat Detection Engine) and Phase 2 (Multi-Agent Consensus
& Virtual Mitigation) to the security operations dashboard.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from backend.src.agents import AgentPredictionMessage
from backend.src.consensus import ConsensusResult
from backend.src.dataset import (
    FEATURE_NAMES,
    LABEL_COLUMN,
    encode_binary_labels,
    load_raw_dataset,
)
from backend.src.database import DEFAULT_DB_PATH, IncidentRepository
from backend.src.physical_security import (
    PhysicalSecurityMonitor,
    create_physical_security_router,
)
from backend.src.replay import ReplayController
from backend.src.simulation import SimulationController

# Default project paths (configurable via environment variables for cloud deployment)
DEFAULT_MODELS_DIR = Path("backend/models")
DEFAULT_TEST_DATA_PATH = Path(os.getenv("TEST_DATA_PATH", "backend/data/KDDTest+.txt"))
DEFAULT_REPORTS_DIR = Path("backend/reports")
DEFAULT_AUDIT_LOG_PATH = DEFAULT_REPORTS_DIR / "mitigation_audit_log.json"
DEFAULT_RUNTIME_DB_PATH = Path(os.getenv("DB_PATH", str(DEFAULT_DB_PATH)))


def get_allowed_cors_origins() -> List[str]:
    """Build CORS allowlist from local dev origins plus optional CORS_ORIGINS env var."""
    origins = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]
    raw_env = os.getenv("CORS_ORIGINS", "")
    for item in raw_env.split(","):
        cleaned = item.strip().rstrip("/")
        if cleaned and cleaned not in origins:
            origins.append(cleaned)
    return origins

# Curated indices from KDDTest+.txt covering unanimous & split-vote scenarios
CURATED_MALICIOUS_INDICES = [0, 1, 3, 564, 761, 985, 12, 13, 1228, 1295]
CURATED_NORMAL_INDICES = [2, 5, 6, 331, 2227, 2466, 8, 11, 3322, 6176]

SYNTHETIC_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]{3,64}$")


# Pydantic Schemas


class AgentStatusUpdateRequest(BaseModel):
    """Request payload for toggling an agent online or offline."""

    is_online: bool = Field(
        ...,
        description="Target availability state for the simulated security agent.",
    )


class AnalyzeTrafficRequest(BaseModel):
    """Request payload for analyzing a selected NSL-KDD traffic sample."""

    sample_id: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Dataset sample identifier (e.g. 'sample-00000').",
        examples=["sample-00000"],
    )
    source_id: Optional[str] = Field(
        default=None,
        description="Optional synthetic source identifier (e.g. 'sim-source-001').",
        examples=["sim-source-001"],
    )

    @field_validator("sample_id")
    @classmethod
    def validate_sample_id_format(cls, v: str) -> str:
        clean = v.strip()
        if not clean:
            raise ValueError("sample_id cannot be empty.")
        return clean

    @field_validator("source_id")
    @classmethod
    def validate_source_id_format(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            return None
        if not SYNTHETIC_ID_PATTERN.match(clean):
            raise ValueError(
                "source_id must be 3-64 alphanumeric, dash, underscore, or dot characters."
            )
        return clean


class StartReplayRequest(BaseModel):
    """Request payload for starting automated traffic replay."""

    count: int = Field(
        default=10,
        ge=5,
        le=50,
        description="Number of NSL-KDD test records to replay (5 to 50).",
        examples=[10],
    )
    interval_seconds: float = Field(
        default=0.5,
        ge=0.01,
        le=5.0,
        description="Delay in seconds between replaying consecutive records (0.01 to 5.0).",
        examples=[0.5],
    )
    category: Literal["mixed", "normal", "malicious"] = Field(
        default="mixed",
        description="Filter replay records by ground-truth category ('mixed', 'normal', or 'malicious').",
        examples=["mixed"],
    )


class ChallengeRequest(BaseModel):
    """Request payload for running Agent Challenge Mode (fault injection experiment)."""

    sample_id: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Dataset sample identifier (e.g. 'sample-00000').",
        examples=["sample-00000"],
    )
    scenario: Literal["none", "one_fault", "two_faults"] = Field(
        default="one_fault",
        description="Fault scenario: 'none' (baseline), 'one_fault' (Agent 2), or 'two_faults' (Agents 2 & 3).",
        examples=["one_fault"],
    )


# In-Memory State Container


class BackendState:
    """Holds the shared SimulationController, preloaded test samples, and recent analysis logs."""

    def __init__(
        self,
        models_dir: Path = DEFAULT_MODELS_DIR,
        test_data_path: Path = DEFAULT_TEST_DATA_PATH,
        reports_dir: Path = DEFAULT_REPORTS_DIR,
        audit_log_path: Optional[Path] = DEFAULT_AUDIT_LOG_PATH,
        persist_audit: bool = True,
        db_path: Path = DEFAULT_DB_PATH,
    ):
        self.models_dir = Path(models_dir)
        self.test_data_path = Path(test_data_path)
        self.reports_dir = Path(reports_dir)
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None
        self.persist_audit = persist_audit
        self.db_path = Path(db_path)

        # Persistent SQLite incident repository
        self.incident_repo = IncidentRepository(db_path=self.db_path)

        self.controller = SimulationController(
            models_dir=self.models_dir,
            audit_log_path=self.audit_log_path if persist_audit else None,
        )
        self.controller.mitigation_engine.persist_audit = persist_audit

        # Load official held-out test records once for O(1) sample lookup
        self.df_test = load_raw_dataset(self.test_data_path, is_train=False)
        self.binary_labels = encode_binary_labels(self.df_test[LABEL_COLUMN]).tolist()
        self.total_samples = len(self.df_test)

        # Separate chronological log of simulation analysis events
        self.simulation_events: List[Dict[str, Any]] = []

        # Thread-safe automated traffic replay controller
        self.replay_controller = ReplayController(
            simulation_controller=self.controller,
            sample_selector=self.get_replay_samples,
            feature_extractor=self.get_feature_dict,
            max_recent_results=50,
            incident_recorder=self.incident_repo.record_incident,
        )

    @staticmethod
    def format_sample_id(row_index: int) -> str:
        return f"sample-{row_index:05d}"

    @staticmethod
    def default_source_id(row_index: int) -> str:
        return f"sim-source-{row_index + 1:03d}"

    def parse_sample_id(self, sample_id: str) -> int:
        """Resolve a sample_id string (e.g. 'sample-00000' or 'sample-0') into a valid row index."""
        clean = sample_id.strip().lower()
        if clean.startswith("sample-"):
            idx_str = clean[len("sample-") :]
        else:
            idx_str = clean

        if not idx_str.isdigit():
            raise HTTPException(
                status_code=404,
                detail=f"Invalid sample identifier format: '{sample_id}'. Expected format 'sample-00000'.",
            )

        idx = int(idx_str)
        if idx < 0 or idx >= self.total_samples:
            raise HTTPException(
                status_code=404,
                detail=f"Sample identifier '{sample_id}' out of range (valid indices: 0 to {self.total_samples - 1}).",
            )
        return idx

    def build_sample_summary(self, row_index: int) -> Dict[str, Any]:
        """Build a safe metadata summary for a traffic sample without leaking labels into features."""
        row = self.df_test.iloc[row_index]
        binary_label = int(self.binary_labels[row_index])
        ground_truth = "Malicious" if binary_label == 1 else "Normal"

        return {
            "sample_id": self.format_sample_id(row_index),
            "row_index": row_index,
            "default_source_id": self.default_source_id(row_index),
            "ground_truth_label": ground_truth,
            "ground_truth_binary": binary_label,
            "metadata": {
                "protocol_type": str(row["protocol_type"]),
                "service": str(row["service"]),
                "flag": str(row["flag"]),
                "duration": int(row["duration"]),
                "src_bytes": int(row["src_bytes"]),
                "dst_bytes": int(row["dst_bytes"]),
                "count": int(row["count"]),
                "srv_count": int(row["srv_count"]),
                "logged_in": int(row["logged_in"]),
            },
        }

    def get_feature_dict(self, row_index: int) -> Dict[str, Any]:
        """Return strictly the 41 model input features for a given row index."""
        row = self.df_test.iloc[row_index]
        return {col: row[col] for col in FEATURE_NAMES}

    def get_replay_samples(self, category: str, count: int) -> List[Dict[str, Any]]:
        """Select deterministic sample summaries for automated replay."""
        selected_indices: List[int] = []
        if category == "normal":
            selected_indices.extend(CURATED_NORMAL_INDICES)
            if len(selected_indices) < count:
                for idx, b in enumerate(self.binary_labels):
                    if b == 0 and idx not in selected_indices:
                        selected_indices.append(idx)
                        if len(selected_indices) >= count:
                            break
        elif category == "malicious":
            selected_indices.extend(CURATED_MALICIOUS_INDICES)
            if len(selected_indices) < count:
                for idx, b in enumerate(self.binary_labels):
                    if b == 1 and idx not in selected_indices:
                        selected_indices.append(idx)
                        if len(selected_indices) >= count:
                            break
        else:
            for n_idx, m_idx in zip(CURATED_NORMAL_INDICES, CURATED_MALICIOUS_INDICES):
                selected_indices.append(m_idx)
                selected_indices.append(n_idx)
            if len(selected_indices) < count:
                for idx in range(self.total_samples):
                    if idx not in selected_indices:
                        selected_indices.append(idx)
                        if len(selected_indices) >= count:
                            break
        selected_indices = selected_indices[:count]
        return [self.build_sample_summary(idx) for idx in selected_indices]


# FastAPI App Factory


def create_app(
    models_dir: Path = DEFAULT_MODELS_DIR,
    test_data_path: Path = DEFAULT_TEST_DATA_PATH,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    audit_log_path: Optional[Path] = DEFAULT_AUDIT_LOG_PATH,
    persist_audit: bool = True,
    db_path: Path = DEFAULT_RUNTIME_DB_PATH,
) -> FastAPI:
    """Create and configure the FastAPI application with shared in-memory state."""

    physical_monitor = PhysicalSecurityMonitor()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not hasattr(app.state, "backend") or app.state.backend is None:
            app.state.backend = BackendState(
                models_dir=models_dir,
                test_data_path=test_data_path,
                reports_dir=reports_dir,
                audit_log_path=audit_log_path,
                persist_audit=persist_audit,
                db_path=db_path,
            )
        yield
        # Stop background replay worker and optional camera monitor cleanly on shutdown
        physical_monitor.stop()
        if hasattr(app.state, "backend") and app.state.backend is not None:
            if hasattr(app.state.backend, "replay_controller"):
                app.state.backend.replay_controller.stop(timeout=1.0)

    app = FastAPI(
        title="Autonomous Distributed Cyber Defense API",
        description=(
            "Single-process multi-agent cybersecurity simulation backend exposing "
            "three Random Forest detection agents, strict 2-of-3 consensus voting, "
            "and an in-memory virtual mitigation engine."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    app.include_router(create_physical_security_router(physical_monitor))

    # Configure CORS for local development and configured production frontend origin(s)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_allowed_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["*"],
    )

    def get_state(request: Request) -> BackendState:
        if not hasattr(request.app.state, "backend") or request.app.state.backend is None:
            request.app.state.backend = BackendState(
                models_dir=models_dir,
                test_data_path=test_data_path,
                reports_dir=reports_dir,
                audit_log_path=audit_log_path,
                persist_audit=persist_audit,
                db_path=db_path,
            )
        return request.app.state.backend

    @app.get("/api/health", tags=["System"])
    def get_health(request: Request) -> Dict[str, Any]:
        """Return operational status, model readiness, and agent availability counts."""
        state = get_state(request)
        agents_status = state.controller.get_agents_status()
        configured_count = len(agents_status)
        online_count = sum(1 for a in agents_status.values() if a["is_online"])
        models_ready = all(
            a.model is not None and a.preprocessor is not None
            for a in state.controller.agents.values()
        )

        operational_state = "healthy" if online_count >= 2 else "degraded_fail_safe"

        return {
            "status": operational_state,
            "models_loaded": models_ready,
            "configured_agents": configured_count,
            "online_agents": online_count,
            "required_consensus_threshold": state.controller.consensus_engine.required_threshold,
            "active_blocked_sources": len(state.controller.mitigation_engine.get_blocklist()),
            "simulation_mode": "SINGLE_PROCESS_IN_MEMORY",
            "dataset_samples_available": state.total_samples,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.get("/api/agents", tags=["Agents"])
    def get_agents(request: Request) -> Dict[str, Any]:
        """Return all configured security agents, assigned models, and availability states."""
        state = get_state(request)
        agents_map = state.controller.get_agents_status()
        agents_list = list(agents_map.values())
        online_count = sum(1 for a in agents_list if a["is_online"])

        return {
            "configured_agents": len(agents_list),
            "online_agents": online_count,
            "required_threshold": state.controller.consensus_engine.required_threshold,
            "consensus_capable": online_count >= state.controller.consensus_engine.required_threshold,
            "agents": agents_list,
        }

    @app.patch("/api/agents/{agent_id}/status", tags=["Agents"])
    def update_agent_status(
        agent_id: str,
        payload: AgentStatusUpdateRequest,
        request: Request,
    ) -> Dict[str, Any]:
        """Toggle a simulated security agent online or offline."""
        state = get_state(request)
        clean_id = agent_id.strip()

        if clean_id not in state.controller.agents:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown agent_id '{clean_id}'. Valid agents: {list(state.controller.agents.keys())}.",
            )

        previous_status = state.controller.agents[clean_id].is_online
        new_status = state.controller.set_agent_status(clean_id, payload.is_online)

        agents_map = state.controller.get_agents_status()
        online_count = sum(1 for a in agents_map.values() if a["is_online"])
        threshold = state.controller.consensus_engine.required_threshold

        # Record agent availability change in simulation event log
        event_entry = {
            "event_type": "AGENT_STATUS_CHANGED",
            "agent_id": clean_id,
            "previous_is_online": previous_status,
            "is_online": new_status,
            "status": "ONLINE" if new_status else "OFFLINE",
            "online_agents_remaining": online_count,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        state.simulation_events.append(event_entry)

        return {
            "agent": agents_map[clean_id],
            "online_agents": online_count,
            "configured_agents": len(agents_map),
            "required_threshold": threshold,
            "consensus_capable": online_count >= threshold,
            "timestamp": event_entry["timestamp"],
        }

    @app.get("/api/traffic/samples", tags=["Traffic"])
    def get_traffic_samples(
        request: Request,
        category: Literal["mixed", "normal", "malicious"] = Query(
            default="mixed",
            description="Filter samples by ground-truth category: 'mixed', 'normal', or 'malicious'.",
        ),
        limit: int = Query(
            default=10,
            ge=1,
            le=50,
            description="Number of traffic samples to return (1 to 50).",
        ),
    ) -> Dict[str, Any]:
        """Return a curated selection of real NSL-KDD test traffic samples for demonstration."""
        state = get_state(request)
        selected_indices: List[int] = []

        if category == "normal":
            selected_indices.extend(CURATED_NORMAL_INDICES)
            if len(selected_indices) < limit:
                for idx, b in enumerate(state.binary_labels):
                    if b == 0 and idx not in selected_indices:
                        selected_indices.append(idx)
                        if len(selected_indices) >= limit:
                            break
        elif category == "malicious":
            selected_indices.extend(CURATED_MALICIOUS_INDICES)
            if len(selected_indices) < limit:
                for idx, b in enumerate(state.binary_labels):
                    if b == 1 and idx not in selected_indices:
                        selected_indices.append(idx)
                        if len(selected_indices) >= limit:
                            break
        else:
            # Interleave normal and malicious samples for balanced demonstration
            for n_idx, m_idx in zip(CURATED_NORMAL_INDICES, CURATED_MALICIOUS_INDICES):
                selected_indices.append(m_idx)
                selected_indices.append(n_idx)
            if len(selected_indices) < limit:
                for idx in range(state.total_samples):
                    if idx not in selected_indices:
                        selected_indices.append(idx)
                        if len(selected_indices) >= limit:
                            break

        selected_indices = selected_indices[:limit]
        samples = [state.build_sample_summary(idx) for idx in selected_indices]

        return {
            "category": category,
            "count": len(samples),
            "total_available_in_test_set": state.total_samples,
            "samples": samples,
        }

    @app.post("/api/analyze", tags=["Traffic"])
    def analyze_traffic(
        payload: AnalyzeTrafficRequest,
        request: Request,
    ) -> Dict[str, Any]:
        """Analyze a selected NSL-KDD traffic record using the 3-agent simulation controller."""
        state = get_state(request)
        t_start = time.perf_counter()

        row_index = state.parse_sample_id(payload.sample_id)
        canonical_sample_id = state.format_sample_id(row_index)
        effective_source_id = payload.source_id or state.default_source_id(row_index)

        # Extract strictly the 41 network traffic features (ground-truth label excluded)
        feature_record = state.get_feature_dict(row_index)
        sample_summary = state.build_sample_summary(row_index)

        try:
            sim_result = state.controller.process_traffic(
                record=feature_record,
                source_id=effective_source_id,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Simulation execution failed: {str(exc)}",
            ) from exc

        total_latency_ms = round((time.perf_counter() - t_start) * 1000.0, 4)

        was_already_blocked = sim_result["status"] == "ALREADY_BLOCKED"
        consensus_data = sim_result.get("consensus")

        # Extract top-level summary fields for frontend convenience
        if consensus_data is not None:
            online_agents = consensus_data["online_agents"]
            malicious_votes = consensus_data["malicious_votes"]
            normal_votes = consensus_data["normal_votes"]
            required_threshold = consensus_data["required_threshold"]
            consensus_decision = consensus_data["consensus_decision"]
            consensus_status = consensus_data["consensus_status"]
        else:
            # Short-circuited at pre-mitigation filter because source was already blocked
            agents_status = state.controller.get_agents_status()
            online_agents = sum(1 for a in agents_status.values() if a["is_online"])
            malicious_votes = 0
            normal_votes = 0
            required_threshold = state.controller.consensus_engine.required_threshold
            consensus_decision = "SKIPPED_ALREADY_BLOCKED"
            consensus_status = "PRE_MITIGATION_DROP"

        security_warning: Optional[str] = None
        if consensus_decision == "INSUFFICIENT_AGENTS":
            security_warning = (
                "FAIL_SAFE MODE: Fewer than 2 agents are online. Consensus cannot be reached "
                "and automatic mitigation is disabled. Permitted traffic is NOT verified secure."
            )

        response_payload = {
            "sample_id": canonical_sample_id,
            "row_index": row_index,
            "source_id": effective_source_id,
            "ground_truth": {
                "label": sample_summary["ground_truth_label"],
                "binary": sample_summary["ground_truth_binary"],
            },
            "traffic_metadata": sample_summary["metadata"],
            "pipeline_stage": sim_result["pipeline_stage"],
            "action": sim_result["action"],
            "status": sim_result["status"],
            "was_already_blocked": was_already_blocked,
            "agent_predictions": sim_result["agent_predictions"],
            "online_agents": online_agents,
            "malicious_votes": malicious_votes,
            "normal_votes": normal_votes,
            "required_threshold": required_threshold,
            "consensus_decision": consensus_decision,
            "consensus_status": consensus_status,
            "consensus": consensus_data,
            "mitigation": sim_result["mitigation"],
            "attack_family": sim_result.get("attack_family"),
            "security_warning": security_warning,
            "total_processing_latency_ms": total_latency_ms,
            "timestamp": sim_result["timestamp"],
        }

        # Record incident in persistent SQLite database
        try:
            incident = state.incident_repo.record_incident(
                sample_id=canonical_sample_id,
                source_id=effective_source_id,
                ground_truth_label=sample_summary["ground_truth_label"],
                ground_truth_binary=sample_summary["ground_truth_binary"],
                agent_predictions=sim_result["agent_predictions"],
                online_agents=online_agents,
                malicious_votes=malicious_votes,
                consensus_decision=consensus_decision,
                consensus_status=consensus_status,
                predicted_attack_family=(
                    sim_result.get("attack_family", {}).get("predicted_family")
                    if sim_result.get("attack_family")
                    else None
                ),
                action=sim_result["action"],
                total_processing_latency_ms=total_latency_ms,
                replay_session_id=None,
                timestamp=sim_result["timestamp"],
            )
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Database error while recording incident: {str(exc)}",
            ) from exc

        response_payload["incident_id"] = incident["incident_id"]

        # Append to simulation event history
        state.simulation_events.append(
            {
                "event_type": "TRAFFIC_ANALYZED",
                "sample_id": canonical_sample_id,
                "source_id": effective_source_id,
                "ground_truth_label": sample_summary["ground_truth_label"],
                "action": sim_result["action"],
                "consensus_decision": consensus_decision,
                "consensus_status": consensus_status,
                "malicious_votes": malicious_votes,
                "online_agents": online_agents,
                "was_already_blocked": was_already_blocked,
                "total_processing_latency_ms": total_latency_ms,
                "timestamp": sim_result["timestamp"],
            }
        )

        return response_payload

    @app.get("/api/mitigation/blocked", tags=["Mitigation"])
    def get_blocked_sources(request: Request) -> Dict[str, Any]:
        """Return the current in-memory synthetic blocklist and count."""
        state = get_state(request)
        blocklist = state.controller.mitigation_engine.get_blocklist()
        blocked_ids = state.controller.mitigation_engine.get_blocked_ids()

        return {
            "total_blocked": len(blocklist),
            "blocked_ids": blocked_ids,
            "blocked_sources": blocklist,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.post("/api/mitigation/reset", tags=["Mitigation"])
    def reset_blocklist(request: Request) -> Dict[str, Any]:
        """Clear the active virtual blocklist while preserving historical audit logs."""
        state = get_state(request)
        previous_count = len(state.controller.mitigation_engine.get_blocklist())
        state.controller.mitigation_engine.reset_blocklist()
        audit_events = state.controller.mitigation_engine.get_audit_log()

        return {
            "status": "RESET_SUCCESS",
            "cleared_entries_count": previous_count,
            "active_blocked_count": len(state.controller.mitigation_engine.get_blocklist()),
            "audit_log_retained": True,
            "total_audit_events": len(audit_events),
            "message": (
                f"Cleared {previous_count} active entries from the in-memory virtual blocklist. "
                "Historical mitigation audit logs and model artifacts are preserved."
            ),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.get("/api/logs", tags=["Logs"])
    def get_logs(
        request: Request,
        limit: int = Query(
            default=50,
            ge=1,
            le=200,
            description="Maximum number of recent log records to return (1 to 200).",
        ),
    ) -> Dict[str, Any]:
        """Return recent mitigation audit logs and simulation analysis events."""
        state = get_state(request)

        # In-memory mitigation audit log
        in_memory_audit = state.controller.mitigation_engine.get_audit_log()

        # Also safely read persisted audit log if in-memory is empty and persistence is enabled
        persisted_audit: List[Dict[str, Any]] = []
        if (
            not in_memory_audit
            and state.audit_log_path is not None
            and state.audit_log_path.is_file()
        ):
            try:
                with open(state.audit_log_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        persisted_audit = loaded
            except Exception:
                persisted_audit = []

        effective_audit = in_memory_audit if in_memory_audit else persisted_audit

        # Return newest entries first up to limit
        recent_audit = list(reversed(effective_audit))[:limit]
        recent_simulation = list(reversed(state.simulation_events))[:limit]

        return {
            "limit": limit,
            "mitigation_audit_count": len(effective_audit),
            "simulation_event_count": len(state.simulation_events),
            "mitigation_audit_logs": recent_audit,
            "simulation_events": recent_simulation,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.get("/api/metrics", tags=["Metrics"])
    def get_metrics(request: Request) -> Dict[str, Any]:
        """Return stored Phase 1 and Phase 2 evaluation metrics without retraining."""
        state = get_state(request)
        model_eval_path = state.reports_dir / "model_evaluation.json"
        ensemble_eval_path = state.reports_dir / "ensemble_evaluation.json"
        dataset_val_path = state.reports_dir / "dataset_validation.json"
        multiclass_eval_path = state.reports_dir / "multiclass_evaluation.json"

        if not model_eval_path.is_file() or not ensemble_eval_path.is_file():
            raise HTTPException(
                status_code=404,
                detail="Evaluation report files not found in reports directory.",
            )

        try:
            with open(model_eval_path, "r", encoding="utf-8") as f:
                model_eval = json.load(f)
            with open(ensemble_eval_path, "r", encoding="utf-8") as f:
                ensemble_eval = json.load(f)
            dataset_val = None
            if dataset_val_path.is_file():
                with open(dataset_val_path, "r", encoding="utf-8") as f:
                    dataset_val = json.load(f)
            multiclass_eval = None
            if multiclass_eval_path.is_file():
                with open(multiclass_eval_path, "r", encoding="utf-8") as f:
                    multiclass_eval = json.load(f)
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to read evaluation report JSON files: {str(exc)}",
            ) from exc

        dataset_counts = {
            "train_records": (
                dataset_val["training_dataset"]["record_count"]
                if dataset_val and "training_dataset" in dataset_val
                else 125973
            ),
            "test_records": ensemble_eval["evaluation_summary"]["total_records"],
            "test_normal_records": ensemble_eval["evaluation_summary"]["normal_records"],
            "test_malicious_records": ensemble_eval["evaluation_summary"]["malicious_records"],
        }

        return {
            "dataset_summary": dataset_counts,
            "individual_models": ensemble_eval["individual_models"],
            "multi_agent_consensus": ensemble_eval["multi_agent_consensus"],
            "disagreement_count": ensemble_eval["evaluation_summary"]["disagreement_count"],
            "disagreement_rate": ensemble_eval["evaluation_summary"]["disagreement_rate"],
            "consensus_rule": ensemble_eval["evaluation_summary"]["consensus_rule"],
            "phase1_model_evaluation": model_eval,
            "multiclass_evaluation": multiclass_eval,
            "limitations_and_notes": [
                "Evaluated strictly on official held-out NSL-KDD KDDTest+ partition (22,544 records).",
                "KDDTest+ contains 17 novel attack types absent from KDDTrain+, yielding ~60-62% recall while maintaining ~96.7% precision and ~2.7% false-positive rate.",
                "Single-process in-memory simulation using synthetic source identifiers; no OS firewall or live network interfaces are modified.",
            ],
        }

    @app.post("/api/replay/start", tags=["Replay"])
    def start_replay(
        payload: StartReplayRequest,
        request: Request,
    ) -> Dict[str, Any]:
        """Start an automated traffic replay session in a background thread."""
        state = get_state(request)
        try:
            status_dict = state.replay_controller.start(
                count=payload.count,
                interval_seconds=payload.interval_seconds,
                category=payload.category,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=409,
                detail=str(exc),
            ) from exc

        return status_dict

    @app.get("/api/replay/status", tags=["Replay"])
    def get_replay_status(request: Request) -> Dict[str, Any]:
        """Return the current status, progress, and recent results of traffic replay."""
        state = get_state(request)
        return state.replay_controller.get_status()

    @app.post("/api/replay/stop", tags=["Replay"])
    def stop_replay(request: Request) -> Dict[str, Any]:
        """Stop the currently running traffic replay session."""
        state = get_state(request)
        return state.replay_controller.stop()

    @app.get("/api/incidents", tags=["Incidents"])
    def get_incidents(
        request: Request,
        limit: int = Query(
            default=50,
            ge=1,
            le=100,
            description="Maximum number of incidents to return (1 to 100).",
        ),
        offset: int = Query(
            default=0,
            ge=0,
            description="Offset for pagination.",
        ),
    ) -> Dict[str, Any]:
        """Return paginated incident history sorted newest first from persistent SQLite storage."""
        state = get_state(request)
        return state.incident_repo.get_incidents(limit=limit, offset=offset)

    @app.get("/api/incidents/summary", tags=["Incidents"])
    def get_incidents_summary(request: Request) -> Dict[str, Any]:
        """Return summary statistics of total incidents, decisions, attack families, and mitigations."""
        state = get_state(request)
        return state.incident_repo.get_summary()

    @app.get("/api/incidents/{incident_id}", tags=["Incidents"])
    def get_incident_by_id(incident_id: str, request: Request) -> Dict[str, Any]:
        """Retrieve full details of an individual incident by its unique ID."""
        state = get_state(request)
        incident = state.incident_repo.get_incident(incident_id)
        if incident is None:
            raise HTTPException(
                status_code=404,
                detail=f"Incident with ID '{incident_id}' not found.",
            )
        return incident

    @app.post("/api/challenge", tags=["Challenge"])
    def run_agent_challenge(
        payload: ChallengeRequest,
        request: Request,
    ) -> Dict[str, Any]:
        """Run Agent Challenge Mode (fault injection dry-run).

        Simulates vote perturbation across one or two security agents to test
        consensus fault tolerance. Read-only dry run: does not modify blocklist,
        trigger mitigation, or write to SQLite incident history.
        """
        state = get_state(request)
        row_index = state.parse_sample_id(payload.sample_id)
        canonical_sample_id = state.format_sample_id(row_index)
        feature_record = state.get_feature_dict(row_index)
        sample_summary = state.build_sample_summary(row_index)

        # 1. Obtain genuine, unperturbed agent predictions
        original_messages: List[AgentPredictionMessage] = []
        for agent in state.controller.agents.values():
            msg = agent.process_record(feature_record)
            original_messages.append(msg)

        # 2. Evaluate original baseline consensus
        original_consensus: ConsensusResult = state.controller.consensus_engine.evaluate_predictions(
            original_messages
        )

        # 3. Determine target agents based on scenario
        target_map = {
            "none": [],
            "one_fault": ["agent_2"],
            "two_faults": ["agent_2", "agent_3"],
        }
        targets = target_map.get(payload.scenario, [])

        # 4. Clone and apply fault injection overrides
        challenge_messages: List[AgentPredictionMessage] = []
        flipped_agents: List[str] = []

        for msg in original_messages:
            if msg.agent_id in targets and msg.is_online and msg.prediction is not None:
                flipped_pred = 1 - msg.prediction
                flipped_label = "Malicious" if flipped_pred == 1 else "Normal"
                flipped_prob = (
                    round(1.0 - msg.malicious_probability, 4)
                    if msg.malicious_probability is not None
                    else None
                )

                clone_msg = AgentPredictionMessage(
                    agent_id=msg.agent_id,
                    name=msg.name,
                    model_key=msg.model_key,
                    is_online=msg.is_online,
                    status=msg.status,
                    prediction=flipped_pred,
                    label=flipped_label,
                    malicious_probability=flipped_prob,
                    processing_time_ms=msg.processing_time_ms,
                    timestamp=msg.timestamp,
                )
                challenge_messages.append(clone_msg)
                flipped_agents.append(msg.agent_id)
            else:
                challenge_messages.append(msg)

        # 5. Evaluate consensus under challenge conditions
        challenge_consensus: ConsensusResult = state.controller.consensus_engine.evaluate_predictions(
            challenge_messages
        )

        # 6. Build structured prediction dictionaries with clear fault tagging
        orig_preds_dict = {}
        for m in original_messages:
            d = m.to_dict()
            d["is_fault_injected"] = False
            d["fault_tag"] = None
            orig_preds_dict[m.agent_id] = d

        chal_preds_dict = {}
        for m in challenge_messages:
            d = m.to_dict()
            is_flipped = m.agent_id in flipped_agents
            d["is_fault_injected"] = is_flipped
            d["fault_tag"] = "SIMULATED_FAULT" if is_flipped else None
            chal_preds_dict[m.agent_id] = d

        # 7. Generate concise explanation
        orig_dec = original_consensus.consensus_decision
        chal_dec = challenge_consensus.consensus_decision
        orig_votes = original_consensus.malicious_votes
        chal_votes = challenge_consensus.malicious_votes
        threshold = state.controller.consensus_engine.required_threshold
        online_count = original_consensus.online_agents

        if payload.scenario == "none":
            explanation = (
                f"Baseline run (no fault injected). All {online_count} online agents cast genuine predictions. "
                f"Consensus is {orig_dec} with {orig_votes}/3 malicious votes."
            )
        elif online_count < threshold:
            explanation = (
                f"Fewer than {threshold} agents online ({online_count}/3). "
                f"Consensus fails safe ({chal_dec}). Fault injection does not override fail-safe mode."
            )
        elif not flipped_agents:
            explanation = (
                f"Scenario '{payload.scenario}' targeted {', '.join(targets)}, but targeted agent(s) were offline. "
                f"Consensus remained {chal_dec}."
            )
        elif orig_dec == chal_dec:
            agent_names = ", ".join([a.replace('_', ' ').title() for a in flipped_agents])
            explanation = (
                f"Simulated fault injected into {agent_names} [SIMULATED_FAULT]. Malicious votes changed from {orig_votes} to {chal_votes} (threshold: {threshold}). "
                f"Consensus remained robust at {chal_dec}, demonstrating tolerance to simulated vote perturbation."
            )
        else:
            agent_names = ", ".join([a.replace('_', ' ').title() for a in flipped_agents])
            direction = "decreased" if chal_votes < orig_votes else "increased"
            explanation = (
                f"Simulated fault injected into {agent_names} [SIMULATED_FAULT]. "
                f"The malicious vote count {direction} from {orig_votes} to {chal_votes} while the consensus threshold remained at {threshold}. "
                f"As a result, the final decision changed from {orig_dec} to {chal_dec}."
            )

        return {
            "sample_id": canonical_sample_id,
            "row_index": row_index,
            "scenario": payload.scenario,
            "ground_truth": {
                "label": sample_summary["ground_truth_label"],
                "binary": sample_summary["ground_truth_binary"],
            },
            "traffic_metadata": sample_summary["metadata"],
            "affected_agents": flipped_agents,
            "original_predictions": orig_preds_dict,
            "challenge_predictions": chal_preds_dict,
            "original_consensus": original_consensus.to_dict(),
            "challenge_consensus": challenge_consensus.to_dict(),
            "consensus_changed": orig_dec != chal_dec,
            "explanation": explanation,
            "is_dry_run": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    return app


# Default application instance for `uvicorn backend.src.api:app`
app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.src.api:app",
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
        reload=False,
        workers=1,
    )
