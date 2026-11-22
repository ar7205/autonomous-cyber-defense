"""Virtual Mitigation Engine managing an in-memory blocklist and audit logging."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


class VirtualMitigationEngine:
    """In-memory virtual mitigation engine using synthetic simulation identifiers.

    Simulates automated access-control mitigation by recording confirmed threats
    in an in-memory blocklist without modifying OS firewall rules or real network sockets.
    """

    def __init__(
        self,
        audit_log_path: Optional[Union[str, Path]] = "backend/reports/mitigation_audit_log.json",
        persist_audit: bool = True,
    ):
        """Initialize mitigation engine.

        Args:
            audit_log_path: Optional path to write audit log entries in JSON format.
            persist_audit: Whether to write audit logs to disk when updated.
        """
        self._blocklist: Dict[str, Dict[str, Any]] = {}
        self._audit_log: List[Dict[str, Any]] = []
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None
        self.persist_audit = persist_audit

        if self.audit_log_path and self.persist_audit:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    def is_blocked(self, source_id: str) -> bool:
        """Check whether a synthetic source identifier is in the blocklist."""
        return str(source_id).strip() in self._blocklist

    def block_source(
        self,
        source_id: str,
        reason: str,
        consensus_metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Add a synthetic source identifier to the blocklist.

        Prevents duplicate entries if already present.

        Args:
            source_id: Synthetic identifier (e.g. "sim-source-001").
            reason: Reason or explanation for mitigation.
            consensus_metadata: Optional voting details.

        Returns:
            Dict describing mitigation status and audit record.
        """
        clean_id = str(source_id).strip()
        now_iso = datetime.now(timezone.utc).isoformat()

        if clean_id in self._blocklist:
            # Duplicate prevention
            entry = self._blocklist[clean_id]
            event = {
                "event_type": "DUPLICATE_BLOCK_ATTEMPT",
                "source_id": clean_id,
                "status": "ALREADY_BLOCKED",
                "original_blocked_at": entry["blocked_at"],
                "attempted_at": now_iso,
                "reason": "Source identifier is already actively blocked in virtual blocklist.",
            }
            self._audit_log.append(event)
            self._save_audit_log()
            return event

        # New block entry
        entry = {
            "source_id": clean_id,
            "status": "BLOCKED",
            "blocked_at": now_iso,
            "reason": reason,
            "consensus_metadata": consensus_metadata or {},
        }
        self._blocklist[clean_id] = entry

        event = {
            "event_type": "SOURCE_BLOCKED",
            "source_id": clean_id,
            "status": "SUCCESSFULLY_BLOCKED",
            "timestamp": now_iso,
            "reason": reason,
            "consensus_metadata": consensus_metadata or {},
        }
        self._audit_log.append(event)
        self._save_audit_log()
        return event

    def unblock_source(self, source_id: str, reason: str = "Manual unblock") -> Dict[str, Any]:
        """Remove a synthetic source identifier from the blocklist."""
        clean_id = str(source_id).strip()
        now_iso = datetime.now(timezone.utc).isoformat()

        if clean_id not in self._blocklist:
            event = {
                "event_type": "UNBLOCK_NOT_FOUND",
                "source_id": clean_id,
                "status": "NOT_FOUND",
                "timestamp": now_iso,
            }
            self._audit_log.append(event)
            self._save_audit_log()
            return event

        removed = self._blocklist.pop(clean_id)
        event = {
            "event_type": "SOURCE_UNBLOCKED",
            "source_id": clean_id,
            "status": "UNBLOCKED",
            "timestamp": now_iso,
            "reason": reason,
            "previously_blocked_at": removed["blocked_at"],
        }
        self._audit_log.append(event)
        self._save_audit_log()
        return event

    def get_blocklist(self) -> List[Dict[str, Any]]:
        """Return list of all currently blocked synthetic sources."""
        return list(self._blocklist.values())

    def get_blocked_ids(self) -> List[str]:
        """Return list of blocked source ID strings."""
        return list(self._blocklist.keys())

    def reset_blocklist(self) -> None:
        """Clear all blocklist entries and log reset event (for demonstrations)."""
        now_iso = datetime.now(timezone.utc).isoformat()
        count = len(self._blocklist)
        self._blocklist.clear()

        event = {
            "event_type": "BLOCKLIST_RESET",
            "timestamp": now_iso,
            "cleared_entries_count": count,
            "reason": "Demonstration or test environment reset.",
        }
        self._audit_log.append(event)
        self._save_audit_log()

    def get_audit_log(self) -> List[Dict[str, Any]]:
        """Return entire chronological audit log."""
        return list(self._audit_log)

    def _save_audit_log(self) -> None:
        """Persist audit log to disk if configured."""
        if not self.persist_audit or not self.audit_log_path:
            return
        try:
            with open(self.audit_log_path, "w", encoding="utf-8") as f:
                json.dump(self._audit_log, f, indent=2)
        except Exception as e:
            # Mitigation engine should not crash if filesystem write encounters issues
            pass

