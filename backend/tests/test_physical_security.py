"""Unit and API tests for optional OpenCV restricted-zone physical security monitoring."""

from fastapi.testclient import TestClient

from backend.src.api import create_app
from backend.src.physical_security import (
    PhysicalSecurityMonitor,
    RestrictedZone,
    compute_rect_overlap_area,
)


def test_restricted_zone_normalization_and_pixel_box():
    """Normalized zone coordinates stay clamped within [0.0, 1.0]."""
    zone = RestrictedZone(enabled=True, x=0.95, y=0.95, width=0.30, height=0.30).normalized()
    assert zone.width == 0.30
    assert zone.height == 0.30
    assert zone.x == 0.70
    assert zone.y == 0.70

    x1, y1, x2, y2 = zone.to_pixel_box(1000, 500)
    assert (x1, y1, x2, y2) == (700, 350, 1000, 500)


def test_rect_overlap_area():
    assert compute_rect_overlap_area((0, 0, 100, 100), (50, 50, 150, 150)) == 2500
    assert compute_rect_overlap_area((0, 0, 50, 50), (60, 60, 100, 100)) == 0


def test_scenarios_normal_outside_breach_recovery_disabled():
    """Verify Scenarios A-E without requiring live webcam hardware."""
    monitor = PhysicalSecurityMonitor(
        min_contour_area=1000,
        min_zone_overlap_area=800,
        consecutive_frames_required=3,
        stabilization_frames_required=3,
        alert_cooldown_seconds=5.0,
    )
    # Central zone: [0.3, 0.3] to [0.7, 0.7] -> pixels (300, 300, 700, 700) on 1000x1000
    monitor.update_zone(enabled=True, x=0.3, y=0.3, width=0.4, height=0.4)

    # Scenario A: Normal monitoring (no significant motion)
    for t in range(3):
        st = monitor.evaluate_motion_boxes([], 1000, 1000, now_monotonic=float(t))
    assert st == "NORMAL"
    assert monitor.get_status()["active_alert"] is None

    # Scenario B: Movement outside restricted zone -> MOVEMENT_DETECTED, no breach alert
    outside_box = [(20, 20, 120, 120)]  # area = 10,000, completely outside (300..700)
    for t in range(3, 6):
        st = monitor.evaluate_motion_boxes(outside_box, 1000, 1000, now_monotonic=float(t))
    assert st == "MOVEMENT_DETECTED"
    assert monitor.get_status()["active_alert"] is None
    assert len(monitor.get_status()["recent_events"]) == 0

    # Scenario C: Restricted zone breach across 3 consecutive frames -> ZONE_BREACH + event
    inside_box = [(400, 400, 500, 500)]  # area = 10,000, completely inside zone
    for t in range(10, 13):
        st = monitor.evaluate_motion_boxes(inside_box, 1000, 1000, now_monotonic=float(t))
    assert st == "ZONE_BREACH"
    snap = monitor.get_status()
    assert snap["active_alert"] is not None
    assert snap["active_alert"]["title"] == "Restricted Zone Breach Detected"
    assert len(snap["recent_events"]) == 1

    # Cooldown prevents duplicate event on immediately following frame
    monitor.evaluate_motion_boxes(inside_box, 1000, 1000, now_monotonic=13.5)
    assert len(monitor.get_status()["recent_events"]) == 1

    # Scenario D: Recovery after movement stops -> active alert clears, event stays in history
    for t in range(14, 17):
        st = monitor.evaluate_motion_boxes([], 1000, 1000, now_monotonic=float(t))
    assert st == "NORMAL"
    snap = monitor.get_status()
    assert snap["active_alert"] is None
    assert len(snap["recent_events"]) == 1

    # Scenario E: Restricted zone monitoring disabled -> motion inside zone does not trigger breach
    monitor.update_zone(enabled=False)
    for t in range(20, 24):
        st = monitor.evaluate_motion_boxes(inside_box, 1000, 1000, now_monotonic=float(t))
    assert st != "ZONE_BREACH"
    assert monitor.get_status()["active_alert"] is None
    assert len(monitor.get_status()["recent_events"]) == 1


def test_physical_security_api_endpoints_disabled_by_default(tmp_path):
    """Physical security routes exist, default to disabled, and allow zone updates."""
    app = create_app(db_path=tmp_path / "phy_test.db", persist_audit=False)
    with TestClient(app) as client:
        st = client.get("/api/physical/status")
        assert st.status_code == 200
        body = st.json()
        assert body["is_running"] is False
        assert body["status"] == "DISABLED"
        assert "restricted_zone" in body

        upd = client.patch(
            "/api/physical/zone",
            json={"enabled": False, "x": 0.2, "y": 0.2, "width": 0.5, "height": 0.5},
        )
        assert upd.status_code == 200
        assert upd.json()["restricted_zone"]["enabled"] is False
        assert upd.json()["restricted_zone"]["x"] == 0.2

        stop_res = client.post("/api/physical/stop")
        assert stop_res.status_code == 200
        assert stop_res.json()["is_running"] is False


def test_camera_backend_fallback_and_caching(monkeypatch):
    """Verify Windows backend/index fallback, capture release, and cached camera reuse."""
    import backend.src.physical_security as ps

    attempts = []
    released = []

    class FakeCap:
        def __init__(self, idx, flag, works):
            self.idx = idx
            self.flag = flag
            self.works = works

        def isOpened(self):
            return self.works

        def read(self):
            return (True, "frame") if self.works else (False, None)

        def release(self):
            released.append((self.idx, self.flag))

    class FakeCV2:
        CAP_DSHOW = 700
        CAP_MSMF = 1400

        @staticmethod
        def VideoCapture(idx, flag=None):
            attempts.append((idx, flag))
            # Only index 1 with CAP_MSMF succeeds
            works = idx == 1 and flag == 1400
            return FakeCap(idx, flag, works)

    monkeypatch.setattr(ps, "cv2", FakeCV2)
    monkeypatch.setattr(ps, "OPENCV_AVAILABLE", True)

    monitor = PhysicalSecurityMonitor()
    cap, working_idx, backend_name = monitor._open_working_camera()
    assert working_idx == 1
    assert backend_name == "CAP_MSMF"
    # All failed attempts before (1, 1400) were released
    assert len(released) == len(attempts) - 1
    cap.release()

    # Second open reuses cached (1, CAP_MSMF) directly in 1 call instead of re-probing
    attempts.clear()
    cap2, idx2, name2 = monitor._open_working_camera()
    assert attempts == [(1, 1400)]
    assert idx2 == 1
    assert name2 == "CAP_MSMF"
    cap2.release()


def test_camera_unavailable_returns_actionable_error(monkeypatch):
    """Verify clear actionable error message when no camera backend/index can be opened."""
    import pytest
    import backend.src.physical_security as ps

    class ClosedCap:
        def isOpened(self):
            return False

        def release(self):
            pass

    class FakeCV2:
        CAP_DSHOW = 700
        CAP_MSMF = 1400

        @staticmethod
        def VideoCapture(idx, flag=None):
            return ClosedCap()

    monkeypatch.setattr(ps, "cv2", FakeCV2)
    monkeypatch.setattr(ps, "OPENCV_AVAILABLE", True)

    monitor = PhysicalSecurityMonitor()
    with pytest.raises(RuntimeError) as exc_info:
        monitor.start()

    msg = str(exc_info.value)
    assert "CAP_DSHOW" in msg
    assert "CAP_MSMF" in msg
    assert "0, 1, 2" in msg
    assert monitor.get_status()["status"] == "ERROR"

