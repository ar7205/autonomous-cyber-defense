"""Automated NSL-KDD Traffic Replay Engine for AegisSOC.

Executes sequential, deterministic replay of prerecorded NSL-KDD test records
through the multi-agent detection, consensus, and virtual mitigation pipeline
in a lightweight, thread-safe background worker.
"""

from collections import deque
from datetime import datetime, timezone
import logging
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Literal, Optional

logger = logging.getLogger("aegis.replay")

ReplayStatus = Literal["IDLE", "RUNNING", "COMPLETED", "STOPPED", "ERROR"]
ReplayCategory = Literal["mixed", "normal", "malicious"]


class ReplayController:
    """Thread-safe controller managing single-session traffic replay."""

    def __init__(
        self,
        simulation_controller: Any,
        sample_selector: Callable[[str, int], List[Dict[str, Any]]],
        feature_extractor: Callable[[int], Dict[str, Any]],
        max_recent_results: int = 50,
        incident_recorder: Optional[Callable[..., Any]] = None,
    ):
        self.simulation_controller = simulation_controller
        self.sample_selector = sample_selector
        self.feature_extractor = feature_extractor
        self.max_recent_results = max_recent_results
        self.incident_recorder = incident_recorder

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

        # Replay State
        self.status: ReplayStatus = "IDLE"
        self.session_id: Optional[str] = None
        self.category: ReplayCategory = "mixed"
        self.total_requested: int = 0
        self.records_processed: int = 0
        self.malicious_consensus_count: int = 0
        self.normal_consensus_count: int = 0
        self.mitigations_count: int = 0
        self.error_count: int = 0
        self.error_message: Optional[str] = None
        self.interval_seconds: float = 0.5
        self.start_time: Optional[str] = None
        self.end_time: Optional[str] = None
        self._t_start: Optional[float] = None
        self._t_end: Optional[float] = None

        self._recent_results: deque = deque(maxlen=max_recent_results)

    def start(
        self,
        count: int = 10,
        interval_seconds: float = 0.5,
        category: ReplayCategory = "mixed",
    ) -> Dict[str, Any]:
        """Start a new background replay session.

        Raises:
            ValueError: If a replay session is already running.
        """
        with self._lock:
            if self.status == "RUNNING":
                raise ValueError("A traffic replay session is already running.")

            session_tag = uuid.uuid4().hex[:8]
            self.session_id = f"rpl-{session_tag}"
            self.category = category
            self.total_requested = count
            self.records_processed = 0
            self.malicious_consensus_count = 0
            self.normal_consensus_count = 0
            self.mitigations_count = 0
            self.error_count = 0
            self.error_message = None
            self.interval_seconds = interval_seconds
            self.start_time = datetime.now(timezone.utc).isoformat()
            self.end_time = None
            self._t_start = time.perf_counter()
            self._t_end = None
            self.status = "RUNNING"
            self._stop_event.clear()
            self._recent_results.clear()

            self._worker_thread = threading.Thread(
                target=self._run_worker,
                args=(count, category, self.session_id),
                daemon=True,
                name=f"replay-worker-{self.session_id}",
            )
            self._worker_thread.start()

            return self._build_status_dict_locked()

    def stop(self, timeout: float = 2.0) -> Dict[str, Any]:
        """Signal the running replay worker to stop and wait for termination."""
        with self._lock:
            if self.status != "RUNNING":
                return self._build_status_dict_locked()
            self._stop_event.set()

        # Wait briefly outside the lock for clean thread termination
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=timeout)

        with self._lock:
            if self.status == "RUNNING":
                self.status = "STOPPED"
                self.end_time = datetime.now(timezone.utc).isoformat()
                self._t_end = time.perf_counter()
            return self._build_status_dict_locked()

    def get_status(self) -> Dict[str, Any]:
        """Return the current thread-safe status of the replay session."""
        with self._lock:
            return self._build_status_dict_locked()

    def _build_status_dict_locked(self) -> Dict[str, Any]:
        """Internal helper to construct status dictionary while holding lock."""
        if self._t_start is None:
            elapsed = 0.0
        elif self._t_end is not None:
            elapsed = round(self._t_end - self._t_start, 3)
        else:
            elapsed = round(time.perf_counter() - self._t_start, 3)

        pct = (
            round((self.records_processed / self.total_requested) * 100.0, 1)
            if self.total_requested > 0
            else 0.0
        )

        return {
            "session_id": self.session_id,
            "status": self.status,
            "category": self.category,
            "total_requested": self.total_requested,
            "records_processed": self.records_processed,
            "progress_percentage": pct,
            "malicious_consensus_count": self.malicious_consensus_count,
            "normal_consensus_count": self.normal_consensus_count,
            "mitigations_count": self.mitigations_count,
            "error_count": self.error_count,
            "error_message": self.error_message,
            "interval_seconds": self.interval_seconds,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "elapsed_seconds": elapsed,
            "recent_results": list(self._recent_results),
        }

    def _run_worker(self, count: int, category: ReplayCategory, session_id: str) -> None:
        """Background thread executing sequential record simulation."""
        try:
            samples = self.sample_selector(category, count)
        except Exception as exc:
            logger.exception("Failed to select replay samples: %s", exc)
            with self._lock:
                self.error_count += 1
                self.error_message = f"Sample selection failed: {str(exc)}"
                self.status = "ERROR"
                self.end_time = datetime.now(timezone.utc).isoformat()
                self._t_end = time.perf_counter()
            return

        for idx, sample in enumerate(samples):
            # Check stop signal before processing next record
            if self._stop_event.is_set():
                break

            row_index = sample["row_index"]
            sample_id = sample["sample_id"]
            # Unique synthetic source ID per record to avoid unintended blocklist drops
            source_id = f"replay-{session_id}-{idx + 1:03d}"

            t_sample_start = time.perf_counter()
            try:
                features = self.feature_extractor(row_index)
                sim_result = self.simulation_controller.process_traffic(
                    record=features,
                    source_id=source_id,
                )
            except Exception as exc:
                logger.exception("Error processing record #%d (sample %s): %s", idx + 1, sample_id, exc)
                with self._lock:
                    self.error_count += 1
                    self.error_message = f"Inference failure on sample {sample_id}: {str(exc)}"
                    self.status = "ERROR"
                    self.end_time = datetime.now(timezone.utc).isoformat()
                    self._t_end = time.perf_counter()
                return

            sample_latency_ms = (time.perf_counter() - t_sample_start) * 1000.0

            consensus_data = sim_result.get("consensus")
            action = sim_result.get("action", "PERMITTED")
            decision = (
                consensus_data.get("consensus_decision")
                if consensus_data
                else ("SKIPPED_ALREADY_BLOCKED" if sim_result.get("status") == "ALREADY_BLOCKED" else "UNKNOWN")
            )

            malicious_votes = consensus_data.get("malicious_votes", 0) if consensus_data else 0
            online_agents = consensus_data.get("online_agents", 0) if consensus_data else 0
            attack_family = (
                sim_result.get("attack_family", {}).get("predicted_family")
                if sim_result.get("attack_family")
                else None
            )

            # Persist incident to SQLite repository if recorder is configured
            if self.incident_recorder is not None:
                try:
                    self.incident_recorder(
                        sample_id=sample_id,
                        source_id=source_id,
                        ground_truth_label=sample.get("ground_truth_label", "Unknown"),
                        ground_truth_binary=int(sample.get("ground_truth_binary", 0)),
                        agent_predictions=sim_result.get("agent_predictions", {}),
                        online_agents=online_agents,
                        malicious_votes=malicious_votes,
                        consensus_decision=decision,
                        consensus_status=sim_result.get("status", "SUCCESS"),
                        predicted_attack_family=attack_family,
                        action=action,
                        total_processing_latency_ms=round(sample_latency_ms, 4),
                        replay_session_id=session_id,
                    )
                except Exception as db_exc:
                    logger.exception("Failed to record incident for sample %s: %s", sample_id, db_exc)
                    with self._lock:
                        self.error_count += 1
                        self.error_message = f"Database recording failure on sample {sample_id}: {str(db_exc)}"
                        self.status = "ERROR"
                        self.end_time = datetime.now(timezone.utc).isoformat()
                        self._t_end = time.perf_counter()
                    return

            record_summary = {
                "seq": idx + 1,
                "sample_id": sample_id,
                "row_index": row_index,
                "source_id": source_id,
                "ground_truth": sample.get("ground_truth_label"),
                "consensus_decision": decision,
                "action": action,
                "attack_family": attack_family,
                "malicious_votes": malicious_votes,
                "online_agents": online_agents,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            with self._lock:
                self.records_processed += 1
                if decision == "MALICIOUS":
                    self.malicious_consensus_count += 1
                elif decision == "NORMAL":
                    self.normal_consensus_count += 1

                if action == "MITIGATED":
                    self.mitigations_count += 1

                self._recent_results.append(record_summary)

            # Wait for configured interval between records, or abort immediately if stop is signaled
            if idx < len(samples) - 1:
                stopped = self._stop_event.wait(timeout=self.interval_seconds)
                if stopped:
                    break

        # Finalize status upon loop exit
        with self._lock:
            if self.status != "ERROR":
                if self._stop_event.is_set() and self.records_processed < self.total_requested:
                    self.status = "STOPPED"
                else:
                    self.status = "COMPLETED"
            self.end_time = datetime.now(timezone.utc).isoformat()
            self._t_end = time.perf_counter()

