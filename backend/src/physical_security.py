"""Optional local OpenCV physical security monitoring with restricted-zone intrusion detection.

Completely isolated from the NSL-KDD network threat detection pipeline, consensus voting,
virtual mitigation, and SQLite incident database. Camera monitoring is disabled by default
and requires explicit user activation. Missing OpenCV dependencies or unavailable cameras
degrade gracefully without affecting the FastAPI backend.
"""

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import threading
import time
from typing import Any, Deque, Dict, Generator, List, Optional, Tuple
import uuid

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

try:
    import cv2
    import numpy as np

    OPENCV_AVAILABLE = True
except (ImportError, OSError):
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]
    OPENCV_AVAILABLE = False


@dataclass
class RestrictedZone:
    """Normalized rectangular restricted region in [0.0, 1.0] preview coordinates."""

    enabled: bool = True
    x: float = 0.28
    y: float = 0.22
    width: float = 0.44
    height: float = 0.56

    def normalized(self) -> "RestrictedZone":
        """Clamp coordinates so the rectangle always stays inside [0.0, 1.0]."""
        w = max(0.10, min(1.0, float(self.width)))
        h = max(0.10, min(1.0, float(self.height)))
        x = max(0.0, min(1.0 - w, float(self.x)))
        y = max(0.0, min(1.0 - h, float(self.y)))
        return RestrictedZone(
            enabled=bool(self.enabled),
            x=round(x, 4),
            y=round(y, 4),
            width=round(w, 4),
            height=round(h, 4),
        )

    def to_pixel_box(self, frame_width: int, frame_height: int) -> Tuple[int, int, int, int]:
        """Convert normalized zone coordinates to pixel (x1, y1, x2, y2)."""
        x1 = int(round(self.x * frame_width))
        y1 = int(round(self.y * frame_height))
        x2 = int(round((self.x + self.width) * frame_width))
        y2 = int(round((self.y + self.height) * frame_height))
        return (
            max(0, min(frame_width, x1)),
            max(0, min(frame_height, y1)),
            max(0, min(frame_width, x2)),
            max(0, min(frame_height, y2)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_rect_overlap_area(
    box_a: Tuple[int, int, int, int],
    box_b: Tuple[int, int, int, int],
) -> int:
    """Compute pixel intersection area between two (x1, y1, x2, y2) bounding boxes."""
    ix1 = max(box_a[0], box_b[0])
    iy1 = max(box_a[1], box_b[1])
    ix2 = min(box_a[2], box_b[2])
    iy2 = min(box_a[3], box_b[3])
    if ix2 <= ix1 or iy2 <= iy1:
        return 0
    return (ix2 - ix1) * (iy2 - iy1)


class RestrictedZoneUpdateRequest(BaseModel):
    """Request payload for updating normalized restricted-zone settings."""

    enabled: Optional[bool] = Field(
        default=None,
        description="Enable or disable restricted-zone breach detection.",
    )
    x: Optional[float] = Field(default=None, ge=0.0, le=0.9)
    y: Optional[float] = Field(default=None, ge=0.0, le=0.9)
    width: Optional[float] = Field(default=None, ge=0.1, le=1.0)
    height: Optional[float] = Field(default=None, ge=0.1, le=1.0)


class PhysicalSecurityMonitor:
    """Single-loop, thread-safe local webcam monitor with restricted-zone detection."""

    def __init__(
        self,
        camera_index: int = 0,
        min_contour_area: int = 1200,
        min_zone_overlap_area: int = 900,
        consecutive_frames_required: int = 3,
        stabilization_frames_required: int = 6,
        alert_cooldown_seconds: float = 5.0,
        max_events: int = 50,
    ):
        self.camera_index = camera_index
        self.min_contour_area = min_contour_area
        self.min_zone_overlap_area = min_zone_overlap_area
        self.consecutive_frames_required = consecutive_frames_required
        self.stabilization_frames_required = stabilization_frames_required
        self.alert_cooldown_seconds = alert_cooldown_seconds

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._zone = RestrictedZone()
        self._is_running = False
        self._status = "DISABLED"
        self._active_alert: Optional[Dict[str, Any]] = None
        self._recent_events: Deque[Dict[str, Any]] = deque(maxlen=max_events)
        self._last_error: Optional[str] = None
        self._latest_jpeg: Optional[bytes] = None
        self._frames_processed = 0
        self._motion_contours = 0
        self._zone_motion_area = 0
        self._outside_motion_area = 0
        self._last_updated: Optional[str] = None
        self._camera_backend_name: Optional[str] = None
        self._selected_camera: Optional[Tuple[int, str, Optional[int]]] = None

        # Multi-frame stability counters & cooldown tracking
        self._zone_breach_streak = 0
        self._outside_motion_streak = 0
        self._calm_streak = 0
        self._last_breach_event_monotonic = 0.0

    def get_status(self) -> Dict[str, Any]:
        """Return current monitoring status, restricted-zone config, and recent events."""
        with self._lock:
            return {
                "opencv_available": OPENCV_AVAILABLE,
                "is_running": self._is_running,
                "camera_index": self.camera_index,
                "camera_backend": self._camera_backend_name,
                "status": self._status,
                "restricted_zone": self._zone.to_dict(),
                "active_alert": dict(self._active_alert) if self._active_alert else None,
                "recent_events": list(self._recent_events),
                "metrics": {
                    "frames_processed": self._frames_processed,
                    "motion_contours": self._motion_contours,
                    "zone_motion_area": self._zone_motion_area,
                    "outside_motion_area": self._outside_motion_area,
                },
                "last_error": self._last_error,
                "last_updated": self._last_updated,
            }

    def update_zone(
        self,
        enabled: Optional[bool] = None,
        x: Optional[float] = None,
        y: Optional[float] = None,
        width: Optional[float] = None,
        height: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Update normalized restricted-zone coordinates and enabled state."""
        with self._lock:
            updated = RestrictedZone(
                enabled=self._zone.enabled if enabled is None else bool(enabled),
                x=self._zone.x if x is None else float(x),
                y=self._zone.y if y is None else float(y),
                width=self._zone.width if width is None else float(width),
                height=self._zone.height if height is None else float(height),
            ).normalized()
            self._zone = updated

            if not updated.enabled:
                self._zone_breach_streak = 0
                self._active_alert = None
                if self._is_running and self._status == "ZONE_BREACH":
                    self._status = "NORMAL"

            return self._zone.to_dict()

    def clear_events(self) -> int:
        """Clear in-memory physical security events."""
        with self._lock:
            count = len(self._recent_events)
            self._recent_events.clear()
            return count

    def evaluate_motion_boxes(
        self,
        motion_boxes: List[Tuple[int, int, int, int]],
        frame_width: int,
        frame_height: int,
        now_monotonic: Optional[float] = None,
        now_iso: Optional[str] = None,
    ) -> str:
        """Evaluate detected motion bounding boxes against the configured restricted zone.

        Requires sustained motion across consecutive frames to prevent noise/flicker alerts,
        enforces a cooldown for event logging, and clears active alerts after stabilization.
        """
        t_mono = time.monotonic() if now_monotonic is None else now_monotonic
        t_iso = datetime.now(timezone.utc).isoformat() if now_iso is None else now_iso

        with self._lock:
            zone = self._zone
            zone_box = zone.to_pixel_box(frame_width, frame_height)

            significant_count = 0
            zone_overlap_total = 0
            outside_area_total = 0

            for box in motion_boxes:
                bw = max(0, box[2] - box[0])
                bh = max(0, box[3] - box[1])
                area = bw * bh
                if area < self.min_contour_area:
                    continue
                significant_count += 1
                overlap = compute_rect_overlap_area(box, zone_box)
                if overlap > 0:
                    zone_overlap_total += overlap
                outside_area_total += max(0, area - overlap)

            self._motion_contours = significant_count
            self._zone_motion_area = zone_overlap_total
            self._outside_motion_area = outside_area_total
            self._frames_processed += 1
            self._last_updated = t_iso

            has_zone_motion = zone.enabled and zone_overlap_total >= self.min_zone_overlap_area
            has_outside_motion = outside_area_total >= self.min_contour_area

            if has_zone_motion:
                self._zone_breach_streak += 1
                self._outside_motion_streak = 0
                self._calm_streak = 0

                if self._zone_breach_streak >= self.consecutive_frames_required:
                    self._status = "ZONE_BREACH"
                    if self._active_alert is None:
                        self._active_alert = {
                            "title": "Restricted Zone Breach Detected",
                            "alert_type": "Restricted Zone Intrusion",
                            "status": "ZONE_BREACH",
                            "description": (
                                "Sustained movement detected within the configured restricted camera region."
                            ),
                            "timestamp": t_iso,
                        }

                    if (
                        self._last_breach_event_monotonic == 0.0
                        or (t_mono - self._last_breach_event_monotonic) >= self.alert_cooldown_seconds
                    ):
                        self._last_breach_event_monotonic = t_mono
                        event = {
                            "event_id": f"phy-{uuid.uuid4().hex[:8]}",
                            "timestamp": t_iso,
                            "alert_type": "Restricted Zone Intrusion",
                            "title": "Restricted Zone Breach Detected",
                            "status": "ZONE_BREACH",
                            "description": (
                                "Movement detected inside the configured restricted zone via local OpenCV analysis."
                            ),
                        }
                        self._recent_events.appendleft(event)
            elif has_outside_motion:
                self._zone_breach_streak = 0
                self._outside_motion_streak += 1
                self._calm_streak = 0

                if self._outside_motion_streak >= self.consecutive_frames_required:
                    self._active_alert = None
                    self._status = "MOVEMENT_DETECTED"
            else:
                self._zone_breach_streak = 0
                self._outside_motion_streak = 0
                self._calm_streak += 1

                if self._calm_streak >= self.stabilization_frames_required or self._status == "DISABLED":
                    self._active_alert = None
                    self._status = "NORMAL"

            return self._status

    def _get_candidate_backends(self) -> List[Tuple[str, Optional[int]]]:
        """Return ordered OpenCV capture backends (Windows-friendly order first)."""
        backends: List[Tuple[str, Optional[int]]] = []
        if hasattr(cv2, "CAP_DSHOW"):
            backends.append(("CAP_DSHOW", int(cv2.CAP_DSHOW)))
        if hasattr(cv2, "CAP_MSMF"):
            backends.append(("CAP_MSMF", int(cv2.CAP_MSMF)))
        backends.append(("DEFAULT", None))
        return backends

    def _try_open_capture(self, index: int, backend_flag: Optional[int]) -> Optional[Any]:
        """Attempt to open a camera index with a specific backend and verify one frame read."""
        cap = None
        try:
            cap = (
                cv2.VideoCapture(index)
                if backend_flag is None
                else cv2.VideoCapture(index, backend_flag)
            )
            if not cap or not cap.isOpened():
                if cap is not None:
                    cap.release()
                return None

            ok, frame = cap.read()
            if not ok or frame is None:
                cap.release()
                return None

            return cap
        except Exception:
            if cap is not None:
                try:
                    cap.release()
                except Exception:
                    pass
            return None

    def _open_working_camera(self) -> Tuple[Any, int, str]:
        """Open the previously verified camera or probe indices (0, 1, 2) across backends."""
        # Reuse cached working (index, backend) directly without re-probing
        with self._lock:
            cached = self._selected_camera

        if cached is not None:
            idx, name, flag = cached
            cap = self._try_open_capture(idx, flag)
            if cap is not None:
                return cap, idx, name
            with self._lock:
                self._selected_camera = None

        candidate_indices = [self.camera_index] + [
            i for i in (0, 1, 2) if i != self.camera_index
        ]
        backends = self._get_candidate_backends()

        for backend_name, backend_flag in backends:
            for idx in candidate_indices:
                cap = self._try_open_capture(idx, backend_flag)
                if cap is not None:
                    with self._lock:
                        self._selected_camera = (idx, backend_name, backend_flag)
                    return cap, idx, backend_name

        tried_backends = ", ".join(name for name, _ in backends)
        tried_indices = ", ".join(str(i) for i in candidate_indices)
        raise RuntimeError(
            f"No accessible webcam found after checking camera indices [{tried_indices}] "
            f"with OpenCV backends [{tried_backends}]. If the backend is hosted in the cloud "
            "(e.g., Render), it cannot access your local laptop webcam; run the backend locally "
            "for live camera monitoring, or verify webcam permissions and availability."
        )

    def start(self) -> Dict[str, Any]:
        """Explicitly start webcam capture and restricted-zone motion monitoring."""
        if not OPENCV_AVAILABLE:
            with self._lock:
                self._last_error = (
                    "OpenCV (opencv-python) is not installed in this Python environment. "
                    "Install opencv-python (pip install opencv-python) and restart the backend to enable webcam monitoring."
                )
            raise RuntimeError(self._last_error)

        with self._lock:
            if self._is_running:
                return self.get_status()

        try:
            cap, working_idx, backend_name = self._open_working_camera()
        except RuntimeError as exc:
            with self._lock:
                self._last_error = str(exc)
                self._status = "ERROR"
            raise

        self._stop_event.clear()
        with self._lock:
            self.camera_index = working_idx
            self._camera_backend_name = backend_name
            self._is_running = True
            self._status = "NORMAL"
            self._active_alert = None
            self._last_error = None
            self._zone_breach_streak = 0
            self._outside_motion_streak = 0
            self._calm_streak = 0

        self._thread = threading.Thread(
            target=self._capture_loop,
            args=(cap,),
            daemon=True,
            name="physical-security-monitor",
        )
        self._thread.start()
        return self.get_status()

    def stop(self) -> Dict[str, Any]:
        """Stop webcam capture and release camera hardware resources."""
        self._stop_event.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=2.5)

        with self._lock:
            self._is_running = False
            self._status = "DISABLED"
            self._active_alert = None
            self._latest_jpeg = None
            self._zone_breach_streak = 0
            self._outside_motion_streak = 0
            self._calm_streak = 0
            self._motion_contours = 0
            self._zone_motion_area = 0
            self._outside_motion_area = 0
            self._thread = None

        return self.get_status()

    def _capture_loop(self, cap: Any) -> None:
        """Single webcam capture and motion analysis loop (in-memory only, no recording)."""
        bg_gray = None
        kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))

        try:
            while not self._stop_event.is_set():
                ok, frame = cap.read()
                if not ok or frame is None:
                    with self._lock:
                        self._last_error = "Camera stream interrupted or unavailable."
                        self._status = "ERROR"
                    break

                frame_h, frame_w = frame.shape[:2]
                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                blurred = cv2.GaussianBlur(gray, (21, 21), 0)

                if bg_gray is None:
                    bg_gray = blurred.astype("float")
                    self._encode_latest_frame(frame)
                    time.sleep(0.05)
                    continue

                # Rolling background model tolerates gradual ambient lighting shifts
                cv2.accumulateWeighted(blurred, bg_gray, 0.08)
                frame_delta = cv2.absdiff(blurred, cv2.convertScaleAbs(bg_gray))
                thresh = cv2.threshold(frame_delta, 25, 255, cv2.THRESH_BINARY)[1]
                thresh = cv2.morphologyEx(thresh, cv2.MORPH_OPEN, kernel)
                thresh = cv2.dilate(thresh, kernel, iterations=2)

                contours, _ = cv2.findContours(
                    thresh, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE
                )
                boxes: List[Tuple[int, int, int, int]] = []
                for c in contours:
                    if cv2.contourArea(c) < self.min_contour_area:
                        continue
                    x, y, w, h = cv2.boundingRect(c)
                    boxes.append((x, y, x + w, y + h))

                self.evaluate_motion_boxes(boxes, frame_w, frame_h)
                self._encode_latest_frame(frame)
                time.sleep(0.06)
        except Exception as exc:
            with self._lock:
                self._last_error = f"Physical security monitoring error: {str(exc)}"
                self._status = "ERROR"
        finally:
            try:
                cap.release()
            except Exception:
                pass
            with self._lock:
                self._is_running = False
                self._latest_jpeg = None
                if self._status != "ERROR":
                    self._status = "DISABLED"

    def _encode_latest_frame(self, frame: Any) -> None:
        """Encode latest frame to in-memory JPEG bytes for live MJPEG preview."""
        ok, buf = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 75])
        if ok:
            with self._lock:
                self._latest_jpeg = buf.tobytes()

    def generate_mjpeg_stream(self) -> Generator[bytes, None, None]:
        """Yield multipart MJPEG frames while monitoring is active."""
        while True:
            with self._lock:
                running = self._is_running
                frame_bytes = self._latest_jpeg
            if not running:
                break
            if frame_bytes:
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n\r\n" + frame_bytes + b"\r\n"
                )
            time.sleep(0.08)


def create_physical_security_router(monitor: PhysicalSecurityMonitor) -> APIRouter:
    """Create isolated FastAPI router for optional physical security monitoring."""
    router = APIRouter(prefix="/api/physical", tags=["Physical Security (Experimental)"])

    @router.get("/status")
    def get_physical_status() -> Dict[str, Any]:
        return monitor.get_status()

    @router.post("/start")
    def start_physical_monitoring() -> Dict[str, Any]:
        try:
            return monitor.start()
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @router.post("/stop")
    def stop_physical_monitoring() -> Dict[str, Any]:
        return monitor.stop()

    @router.patch("/zone")
    def update_restricted_zone(payload: RestrictedZoneUpdateRequest) -> Dict[str, Any]:
        zone = monitor.update_zone(
            enabled=payload.enabled,
            x=payload.x,
            y=payload.y,
            width=payload.width,
            height=payload.height,
        )
        return {
            "restricted_zone": zone,
            "status": monitor.get_status()["status"],
        }

    @router.post("/events/clear")
    def clear_physical_events() -> Dict[str, Any]:
        cleared = monitor.clear_events()
        return {"cleared": cleared}

    @router.get("/stream")
    def stream_physical_preview():
        status = monitor.get_status()
        if not status["is_running"]:
            raise HTTPException(
                status_code=409,
                detail="Camera monitoring is not running. Start monitoring first.",
            )
        return StreamingResponse(
            monitor.generate_mjpeg_stream(),
            media_type="multipart/x-mixed-replace; boundary=frame",
        )

    return router
