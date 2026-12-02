import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Camera,
  CameraOff,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Eye,
  EyeOff,
  Clock,
  RotateCcw,
  Trash2,
  Move,
} from 'lucide-react';
import { api } from '../services/api.js';

const DEFAULT_ZONE = {
  enabled: true,
  x: 0.28,
  y: 0.22,
  width: 0.44,
  height: 0.56,
};

const ZONE_PRESETS = [
  { id: 'center', label: 'Center', x: 0.28, y: 0.22, width: 0.44, height: 0.56 },
  { id: 'left', label: 'Left Area', x: 0.06, y: 0.18, width: 0.42, height: 0.64 },
  { id: 'right', label: 'Right Area', x: 0.52, y: 0.18, width: 0.42, height: 0.64 },
];

function formatEventTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return ts;
  }
}

function getStatusBadge(status, isRunning) {
  if (!isRunning || status === 'DISABLED') {
    return {
      label: 'Monitoring Disabled',
      cls: 'bg-[#151C2B] text-[#94A3B8] border-white/[0.08]',
      dot: 'bg-[#71717A]',
    };
  }
  if (status === 'ZONE_BREACH') {
    return {
      label: 'Restricted Zone Breach',
      cls: 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/35',
      dot: 'bg-[#FB7185]',
    };
  }
  if (status === 'MOVEMENT_DETECTED') {
    return {
      label: 'Movement Detected',
      cls: 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/35',
      dot: 'bg-[#FBBF24]',
    };
  }
  if (status === 'ERROR') {
    return {
      label: 'Camera Unavailable',
      cls: 'bg-[#FB7185]/10 text-[#FB7185] border-[#FB7185]/30',
      dot: 'bg-[#FB7185]',
    };
  }
  return {
    label: 'Normal',
    cls: 'bg-[#34D399]/10 text-[#34D399] border-[#34D399]/25',
    dot: 'bg-[#34D399]',
  };
}

export default function PhysicalSecurityPanel() {
  const [statusData, setStatusData] = useState(null);
  const [zone, setZone] = useState(DEFAULT_ZONE);
  const [isStarting, setIsStarting] = useState(false);
  const [isStopping, setIsStopping] = useState(false);
  const [isUpdatingZone, setIsUpdatingZone] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);
  const [streamNonce, setStreamNonce] = useState(0);

  // Drag state for repositioning the normalized zone rectangle
  const previewRef = useRef(null);
  const dragStateRef = useRef(null);
  const [isDragging, setIsDragging] = useState(false);

  const fetchStatus = useCallback(async () => {
    try {
      const data = await api.getPhysicalStatus();
      setStatusData(data);
      if (!dragStateRef.current && data?.restricted_zone) {
        setZone(data.restricted_zone);
      }
      if (data?.last_error && !data?.is_running) {
        setErrorMsg(data.last_error);
      } else {
        setErrorMsg(null);
      }
    } catch (err) {
      const msg = err?.message || 'Unable to fetch physical security status.';
      if (msg === 'Not Found' || msg.includes('404')) {
        setErrorMsg(
          'Physical Security API endpoints (/api/physical/*) were not found on the currently running FastAPI backend. Restart the backend server so the new routes are loaded.'
        );
      } else {
        setErrorMsg(msg);
      }
    }
  }, []);

  useEffect(() => {
    fetchStatus();
  }, [fetchStatus]);

  // Poll status only while camera monitoring is actively running
  useEffect(() => {
    if (!statusData?.is_running) return undefined;
    const interval = setInterval(fetchStatus, 1000);
    return () => clearInterval(interval);
  }, [statusData?.is_running, fetchStatus]);

  const persistZone = useCallback(async (nextZone) => {
    setIsUpdatingZone(true);
    try {
      const res = await api.updatePhysicalZone(nextZone);
      if (res?.restricted_zone) {
        setZone(res.restricted_zone);
      }
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to update restricted zone settings.');
    } finally {
      setIsUpdatingZone(false);
    }
  }, []);

  const handleStart = async () => {
    setIsStarting(true);
    setErrorMsg(null);
    try {
      const data = await api.startPhysicalMonitoring();
      setStatusData(data);
      setStreamNonce((n) => n + 1);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to start webcam monitoring.');
      await fetchStatus();
    } finally {
      setIsStarting(false);
    }
  };

  const handleStop = async () => {
    setIsStopping(true);
    setErrorMsg(null);
    try {
      const data = await api.stopPhysicalMonitoring();
      setStatusData(data);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to stop webcam monitoring.');
    } finally {
      setIsStopping(false);
    }
  };

  const handleToggleZoneEnabled = async () => {
    const next = { ...zone, enabled: !zone.enabled };
    setZone(next);
    await persistZone(next);
    await fetchStatus();
  };

  const handleZoneFieldChange = (field, rawVal) => {
    const val = Number(rawVal);
    const next = { ...zone, [field]: val };
    // Clamp so zone remains inside [0, 1]
    if (next.x + next.width > 1) {
      if (field === 'x') next.x = Math.max(0, 1 - next.width);
      else next.width = Math.max(0.1, 1 - next.x);
    }
    if (next.y + next.height > 1) {
      if (field === 'y') next.y = Math.max(0, 1 - next.height);
      else next.height = Math.max(0.1, 1 - next.y);
    }
    setZone(next);
    persistZone(next);
  };

  const handlePointerDownZone = (e) => {
    if (!previewRef.current) return;
    e.preventDefault();
    const rect = previewRef.current.getBoundingClientRect();
    dragStateRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      origX: zone.x,
      origY: zone.y,
      rectW: rect.width,
      rectH: rect.height,
    };
    setIsDragging(true);
  };

  useEffect(() => {
    if (!isDragging) return undefined;

    const handlePointerMove = (e) => {
      const ds = dragStateRef.current;
      if (!ds || ds.rectW <= 0 || ds.rectH <= 0) return;
      const dx = (e.clientX - ds.startX) / ds.rectW;
      const dy = (e.clientY - ds.startY) / ds.rectH;
      setZone((prev) => {
        const nextX = Math.max(0, Math.min(1 - prev.width, ds.origX + dx));
        const nextY = Math.max(0, Math.min(1 - prev.height, ds.origY + dy));
        return {
          ...prev,
          x: Number(nextX.toFixed(3)),
          y: Number(nextY.toFixed(3)),
        };
      });
    };

    const handlePointerUp = () => {
      setIsDragging(false);
      dragStateRef.current = null;
      setZone((current) => {
        persistZone(current);
        return current;
      });
    };

    window.addEventListener('pointermove', handlePointerMove);
    window.addEventListener('pointerup', handlePointerUp);
    return () => {
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('pointerup', handlePointerUp);
    };
  }, [isDragging, persistZone]);

  const handleClearEvents = async () => {
    try {
      await api.clearPhysicalEvents();
      await fetchStatus();
    } catch (err) {
      setErrorMsg(err.message || 'Failed to clear events.');
    }
  };

  const isRunning = Boolean(statusData?.is_running);
  const opencvAvailable = statusData?.opencv_available ?? true;
  const currentStatus = statusData?.status || 'DISABLED';
  const activeAlert = statusData?.active_alert || null;
  const recentEvents = statusData?.recent_events || [];
  const badge = getStatusBadge(currentStatus, isRunning);

  const overlayBorderClass = !zone.enabled
    ? 'border-[#71717A]/60 bg-[#71717A]/10'
    : currentStatus === 'ZONE_BREACH'
    ? 'border-[#FB7185] bg-[#FB7185]/15'
    : currentStatus === 'MOVEMENT_DETECTED'
    ? 'border-[#FBBF24] bg-[#FBBF24]/10'
    : 'border-[#34D399] bg-[#34D399]/10';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-[#F1F5F9] tracking-tight flex items-center gap-2.5">
            <Camera className="w-5 h-5 text-[#4F8CFF]" />
            <span>Physical Security Monitoring</span>
            <span className="text-[11px] font-medium px-2 py-0.5 rounded-md bg-[#151C2B] text-[#94A3B8] border border-white/[0.08]">
              Experimental · Optional
            </span>
          </h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            Monitors movement within a selected camera region using local OpenCV processing.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <span
            className={`inline-flex items-center gap-2 text-xs font-medium px-3 py-1.5 rounded-lg border ${badge.cls}`}
          >
            <span className={`w-1.5 h-1.5 rounded-full ${badge.dot}`} />
            {badge.label}
          </span>
        </div>
      </div>

      {/* OpenCV Missing / Camera Error Notice */}
      {(!opencvAvailable || errorMsg) && (
        <div className="p-4 rounded-xl bg-[#FBBF24]/10 border border-[#FBBF24]/30 text-[#F1F5F9] flex items-start gap-3 text-xs">
          <AlertTriangle className="w-4 h-4 text-[#FBBF24] shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="font-semibold text-[#FBBF24]">
              {!opencvAvailable ? 'OpenCV Dependency Not Installed' : 'Camera Monitoring Notice'}
            </p>
            <p className="text-[#94A3B8] leading-relaxed">
              {errorMsg ||
                'Local webcam monitoring requires opencv-python. Network intrusion detection and all other dashboard features continue operating normally.'}
            </p>
          </div>
        </div>
      )}

      {/* Active Restricted Zone Breach Alert */}
      {isRunning && currentStatus === 'ZONE_BREACH' && activeAlert && (
        <div className="p-4 rounded-xl bg-[#FB7185]/10 border border-[#FB7185]/40 text-[#F1F5F9] flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-[#FB7185] shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-[#FB7185]">
                  {activeAlert.title || 'Restricted Zone Breach Detected'}
                </h3>
                <span className="text-[11px] font-medium px-2 py-0.5 rounded bg-[#FB7185]/15 text-[#FB7185] border border-[#FB7185]/30">
                  {activeAlert.alert_type || 'Restricted Zone Intrusion'}
                </span>
              </div>
              <p className="text-xs text-[#94A3B8] leading-relaxed">
                {activeAlert.description}
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1 text-xs text-[#94A3B8] font-mono">
            <Clock className="w-3.5 h-3.5" />
            {formatEventTime(activeAlert.timestamp)}
          </span>
        </div>
      )}

      {/* Main Content Grid: Preview + Zone Controls */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Live Camera Preview with Normalized Restricted Zone Overlay */}
        <div className="xl:col-span-8 soc-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] pb-3.5">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-[#F1F5F9]">
                Live Camera Preview &amp; Restricted Zone
              </span>
              <span className="text-xs text-[#94A3B8] hidden sm:inline">
                • Local processing only (no video stored)
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={isUpdatingZone}
                onClick={handleToggleZoneEnabled}
                className="soc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs cursor-pointer"
              >
                {zone.enabled ? (
                  <>
                    <Eye className="w-3.5 h-3.5 text-[#34D399]" />
                    <span>Zone Active</span>
                  </>
                ) : (
                  <>
                    <EyeOff className="w-3.5 h-3.5 text-[#94A3B8]" />
                    <span>Zone Disabled</span>
                  </>
                )}
              </button>

              {!isRunning ? (
                <button
                  type="button"
                  disabled={isStarting || !opencvAvailable}
                  onClick={handleStart}
                  className="soc-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs cursor-pointer"
                >
                  <Camera className="w-3.5 h-3.5" />
                  <span>{isStarting ? 'Starting...' : 'Start Monitoring'}</span>
                </button>
              ) : (
                <button
                  type="button"
                  disabled={isStopping}
                  onClick={handleStop}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium bg-[#FB7185]/15 hover:bg-[#FB7185]/25 text-[#FB7185] border border-[#FB7185]/35 transition-colors cursor-pointer"
                >
                  <CameraOff className="w-3.5 h-3.5" />
                  <span>{isStopping ? 'Stopping...' : 'Stop Camera'}</span>
                </button>
              )}
            </div>
          </div>

          {/* 16:9 Preview Container with Normalized Zone Box */}
          <div
            ref={previewRef}
            className="relative w-full aspect-video rounded-xl overflow-hidden bg-[#0E1420] border border-white/[0.08] select-none"
          >
            {isRunning ? (
              <img
                src={`${api.getPhysicalStreamUrl()}?t=${streamNonce}`}
                alt="Live local webcam preview"
                className="w-full h-full object-cover"
                draggable={false}
              />
            ) : (
              <div className="w-full h-full flex flex-col items-center justify-center text-center p-6 space-y-2">
                <CameraOff className="w-8 h-8 text-[#94A3B8]" />
                <p className="text-sm font-medium text-[#F1F5F9]">
                  Camera monitoring is disabled
                </p>
                <p className="text-xs text-[#94A3B8] max-w-md">
                  Click &ldquo;Start Monitoring&rdquo; to activate your local webcam. Drag the restricted zone below or adjust its dimensions at any time.
                </p>
              </div>
            )}

            {/* Restricted Zone Overlay (normalized percentage positioning) */}
            <div
              onPointerDown={handlePointerDownZone}
              role="presentation"
              title="Drag to reposition the restricted zone"
              style={{
                left: `${zone.x * 100}%`,
                top: `${zone.y * 100}%`,
                width: `${zone.width * 100}%`,
                height: `${zone.height * 100}%`,
              }}
              className={`absolute rounded-lg border-2 transition-colors duration-150 cursor-move ${overlayBorderClass} ${
                zone.enabled ? 'border-solid' : 'border-dashed'
              }`}
            >
              <div className="absolute top-1.5 left-1.5 inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#0E1420]/85 text-[11px] font-medium text-[#F1F5F9] border border-white/10">
                <Move className="w-3 h-3 text-[#38BDF8]" />
                <span>
                  {!zone.enabled
                    ? 'Restricted Zone (Disabled)'
                    : currentStatus === 'ZONE_BREACH'
                    ? 'Zone Breach'
                    : 'Restricted Zone'}
                </span>
              </div>
            </div>
          </div>

          {/* Zone Controls Strip */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
            <div className="p-3.5 rounded-xl bg-[#0E1420] border border-white/[0.06] space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#F1F5F9]">Quick Zone Position</span>
                <button
                  type="button"
                  onClick={() => {
                    const reset = { ...DEFAULT_ZONE, enabled: zone.enabled };
                    setZone(reset);
                    persistZone(reset);
                  }}
                  className="inline-flex items-center gap-1 text-[11px] text-[#94A3B8] hover:text-[#F1F5F9] cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" />
                  Reset
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                {ZONE_PRESETS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      const next = {
                        enabled: zone.enabled,
                        x: p.x,
                        y: p.y,
                        width: p.width,
                        height: p.height,
                      };
                      setZone(next);
                      persistZone(next);
                    }}
                    className="soc-btn-secondary px-2.5 py-1 text-xs cursor-pointer"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-[#0E1420] border border-white/[0.06] space-y-2">
              <span className="text-xs font-medium text-[#F1F5F9] block">
                Zone Dimensions ({Math.round(zone.width * 100)}% × {Math.round(zone.height * 100)}%)
              </span>
              <div className="grid grid-cols-2 gap-3 text-[11px] text-[#94A3B8]">
                <label className="space-y-1">
                  <span className="block">Width</span>
                  <input
                    type="range"
                    min="0.15"
                    max="0.9"
                    step="0.02"
                    value={zone.width}
                    onChange={(e) => handleZoneFieldChange('width', e.target.value)}
                    className="w-full accent-[#6366F1]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="block">Height</span>
                  <input
                    type="range"
                    min="0.15"
                    max="0.9"
                    step="0.02"
                    value={zone.height}
                    onChange={(e) => handleZoneFieldChange('height', e.target.value)}
                    className="w-full accent-[#6366F1]"
                  />
                </label>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Detection Status & Recent Physical Security Events */}
        <div className="xl:col-span-4 space-y-5">
          {/* Status Summary Card */}
          <div className="soc-card p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#F1F5F9] border-b border-white/[0.06] pb-3">
              Detection Status
            </h3>

            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-[#94A3B8]">Current State</span>
                <span className="font-semibold text-[#F1F5F9]">{badge.label}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[#94A3B8]">Zone Monitoring</span>
                <span className={zone.enabled ? 'text-[#34D399] font-medium' : 'text-[#94A3B8]'}>
                  {zone.enabled ? 'Enabled' : 'Disabled'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[#94A3B8]">Zone Coordinates</span>
                <code className="font-mono text-[#F1F5F9]">
                  {Math.round(zone.x * 100)}%, {Math.round(zone.y * 100)}%
                </code>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[#94A3B8]">Frames Processed</span>
                <span className="font-mono text-[#F1F5F9]">
                  {(statusData?.metrics?.frames_processed ?? 0).toLocaleString()}
                </span>
              </div>
            </div>

            <div className="pt-2 border-t border-white/[0.06] text-[11px] text-[#94A3B8] leading-relaxed">
              Detects sustained pixel movement inside the selected region. Does not perform facial recognition or identity attribution.
            </div>
          </div>

          {/* Recent Events Card */}
          <div className="soc-card p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-white/[0.06] pb-3">
              <h3 className="text-sm font-semibold text-[#F1F5F9]">
                Recent Security Events ({recentEvents.length})
              </h3>
              {recentEvents.length > 0 && (
                <button
                  type="button"
                  onClick={handleClearEvents}
                  className="inline-flex items-center gap-1 text-xs text-[#94A3B8] hover:text-[#FB7185] transition-colors cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Clear
                </button>
              )}
            </div>

            {recentEvents.length === 0 ? (
              <div className="soc-empty-state p-5 text-center space-y-1.5">
                <ShieldCheck className="w-5 h-5 text-[#34D399] mx-auto" />
                <p className="text-xs font-medium text-[#F1F5F9]">No zone breach events yet</p>
                <p className="text-[11px] text-[#94A3B8]">
                  Timestamped alerts appear here when sustained movement enters the active restricted zone.
                </p>
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
                {recentEvents.map((ev) => (
                  <div
                    key={ev.event_id}
                    className="p-3 rounded-lg bg-[#0E1420] border border-[#FB7185]/30 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[#FB7185]">
                        {ev.alert_type}
                      </span>
                      <span className="text-[11px] font-mono text-[#94A3B8]">
                        {formatEventTime(ev.timestamp)}
                      </span>
                    </div>
                    <p className="text-xs text-[#F1F5F9] font-medium">{ev.title}</p>
                    <p className="text-[11px] text-[#94A3B8] leading-relaxed">
                      {ev.description}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
