import React, { useState } from 'react';
import {
  PlayCircle,
  Square,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  ShieldBan,
  Activity,
  Clock,
  XCircle,
} from 'lucide-react';

const RECORD_COUNTS = [5, 10, 15, 25, 50];
const CATEGORIES = [
  { id: 'mixed', label: 'Mixed Stream (Balanced)' },
  { id: 'malicious', label: 'Malicious Stream Only' },
  { id: 'normal', label: 'Normal Stream Only' },
];
const INTERVAL_OPTIONS = [
  { value: 0.2, label: '0.2s (Fast)' },
  { value: 0.5, label: '0.5s (Standard)' },
  { value: 1.0, label: '1.0s (Measured)' },
  { value: 1.5, label: '1.5s (Slow)' },
];

function formatTime(isoStr) {
  if (!isoStr) return '—';
  try {
    return new Date(isoStr).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

export default function ReplayPanel({
  replayStatus,
  isStartingReplay,
  isStoppingReplay,
  replayError,
  onStartReplay,
  onStopReplay,
}) {
  const [count, setCount] = useState(10);
  const [category, setCategory] = useState('mixed');
  const [intervalSeconds, setIntervalSeconds] = useState(0.5);

  const status = replayStatus?.status || 'IDLE';
  const isRunning = status === 'RUNNING';
  const totalRequested = replayStatus?.total_requested ?? 0;
  const recordsProcessed = replayStatus?.records_processed ?? 0;
  const progressPct =
    replayStatus?.progress_percentage ??
    (totalRequested > 0 ? Math.round((recordsProcessed / totalRequested) * 100) : 0);

  const maliciousCount = replayStatus?.malicious_consensus_count ?? 0;
  const normalCount = replayStatus?.normal_consensus_count ?? 0;
  const mitigationsCount = replayStatus?.mitigations_count ?? 0;
  const errorCount = replayStatus?.error_count ?? 0;
  const elapsedSeconds = replayStatus?.elapsed_seconds ?? 0;
  const recentResults = replayStatus?.recent_results || [];

  const handleStart = (e) => {
    e.preventDefault();
    if (isRunning || isStartingReplay) return;
    onStartReplay(count, intervalSeconds, category);
  };

  let statusBadge = {
    text: 'Idle',
    style: 'bg-[#0E1420] text-[#94A3B8] border-white/[0.08]',
  };
  if (status === 'RUNNING') {
    statusBadge = {
      text: 'Running Stream',
      style: 'bg-[#4F8CFF]/15 text-[#38BDF8] border-[#4F8CFF]/35',
    };
  } else if (status === 'COMPLETED') {
    statusBadge = {
      text: 'Completed',
      style: 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30',
    };
  } else if (status === 'STOPPED') {
    statusBadge = {
      text: 'Stopped by User',
      style: 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30',
    };
  } else if (status === 'ERROR') {
    statusBadge = {
      text: 'Error',
      style: 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30',
    };
  }

  return (
    <section
      id="section-replay"
      className="scroll-mt-20 soc-card p-6 space-y-6"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/[0.06] pb-4">
        <div>
          <div className="flex items-center gap-2.5">
            <PlayCircle className="w-5 h-5 text-[#4F8CFF]" />
            <h2 className="text-lg font-semibold text-[#F1F5F9]">
              Automated Traffic Replay Engine
            </h2>
          </div>
          <p className="text-xs text-[#94A3B8] mt-1">
            Sequentially dispatch batches of prerecorded NSL-KDD test records through the multi-agent consensus and simulated threat response pipeline.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {replayStatus?.session_id && (
            <span className="text-xs px-2.5 py-1 rounded-lg bg-[#0E1420] border border-white/[0.07] text-[#94A3B8]">
              Session: <strong className="font-mono text-[#38BDF8]">{replayStatus.session_id}</strong>
            </span>
          )}
          <span
            className={`inline-flex items-center gap-1.5 text-xs font-medium px-3 py-1 rounded-lg border ${statusBadge.style}`}
          >
            {isRunning && <span className="w-2 h-2 rounded-full bg-[#38BDF8] animate-ping" />}
            {statusBadge.text}
          </span>
        </div>
      </div>

      {/* Configuration & Action Controls */}
      <form
        onSubmit={handleStart}
        className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end bg-[#0E1420] border border-white/[0.07] rounded-xl p-4"
      >
        {/* Record Count (5-50) */}
        <div className="md:col-span-3">
          <label className="block text-xs font-medium text-[#F1F5F9] mb-1.5">
            Record Batch Size (5–50)
          </label>
          <div className="flex items-center gap-1.5">
            {RECORD_COUNTS.map((preset) => (
              <button
                key={preset}
                type="button"
                disabled={isRunning || isStartingReplay}
                onClick={() => setCount(preset)}
                className={`flex-1 py-2 rounded-lg text-xs font-semibold border transition-all disabled:opacity-50 cursor-pointer ${
                  count === preset
                    ? 'bg-[#4F8CFF]/15 text-[#F1F5F9] border-[#4F8CFF]/45 shadow-sm'
                    : 'bg-[#151C2B] text-[#94A3B8] hover:text-[#F1F5F9] border-white/[0.07]'
                }`}
              >
                {preset}
              </button>
            ))}
          </div>
        </div>

        {/* Traffic Category */}
        <div className="md:col-span-3">
          <label
            htmlFor="replay-category-select"
            className="block text-xs font-medium text-[#F1F5F9] mb-1.5"
          >
            Traffic Stream Category
          </label>
          <select
            id="replay-category-select"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            disabled={isRunning || isStartingReplay}
            className="soc-input w-full px-3.5 py-2 text-xs font-medium disabled:opacity-50"
          >
            {CATEGORIES.map((c) => (
              <option key={c.id} value={c.id}>
                {c.label}
              </option>
            ))}
          </select>
        </div>

        {/* Replay Interval */}
        <div className="md:col-span-3">
          <label
            htmlFor="replay-interval-select"
            className="block text-xs font-medium text-[#F1F5F9] mb-1.5"
          >
            Dispatch Interval
          </label>
          <select
            id="replay-interval-select"
            value={intervalSeconds}
            onChange={(e) => setIntervalSeconds(Number(e.target.value))}
            disabled={isRunning || isStartingReplay}
            className="soc-input w-full px-3.5 py-2 text-xs font-medium disabled:opacity-50"
          >
            {INTERVAL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        {/* Start / Stop Action Buttons */}
        <div className="md:col-span-3 flex items-center gap-2.5">
          <button
            type="submit"
            disabled={isRunning || isStartingReplay}
            className="soc-btn-primary flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs disabled:opacity-40 cursor-pointer"
          >
            {isStartingReplay ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>Starting...</span>
              </>
            ) : (
              <>
                <PlayCircle className="w-4 h-4" />
                <span>Run Traffic Replay</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onStopReplay}
            disabled={!isRunning || isStoppingReplay}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg text-xs font-medium bg-[#FB7185]/15 hover:bg-[#FB7185]/25 text-[#FB7185] border border-[#FB7185]/35 transition-all disabled:opacity-35 cursor-pointer"
          >
            <Square className="w-3.5 h-3.5 fill-current" />
            <span>{isStoppingReplay ? 'Stopping...' : 'Stop'}</span>
          </button>
        </div>
      </form>

      {/* Error Banner if Any */}
      {(replayError || replayStatus?.error_message) && (
        <div className="p-3.5 rounded-xl bg-[#FB7185]/10 border border-[#FB7185]/35 text-[#F1F5F9] flex items-center gap-2.5 text-xs">
          <XCircle className="w-4 h-4 text-[#FB7185] shrink-0" />
          <span>{replayError || replayStatus?.error_message}</span>
        </div>
      )}

      {/* Progress Bar & Live Counters */}
      <div className="space-y-4">
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-[#F1F5F9] flex items-center gap-2">
              <Activity className="w-3.5 h-3.5 text-[#38BDF8]" />
              Replay Stream Progress
            </span>
            <span className="font-medium text-[#F1F5F9]">
              <strong>{recordsProcessed}</strong> / {totalRequested} records ({progressPct}%) •{' '}
              <span className="text-[#94A3B8]">{elapsedSeconds}s elapsed</span>
            </span>
          </div>
          <div className="w-full h-2 rounded-full bg-[#0E1420] border border-white/[0.06] overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                status === 'ERROR'
                  ? 'bg-[#FB7185]'
                  : status === 'COMPLETED'
                  ? 'bg-[#34D399]'
                  : 'bg-[#4F8CFF]'
              }`}
              style={{ width: `${Math.min(100, Math.max(0, Number(progressPct)))}%` }}
            />
          </div>
        </div>

        {/* 5 Replay Telemetry Counters */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="p-3.5 rounded-xl bg-[#0E1420] border border-white/[0.06]">
            <span className="text-xs text-[#94A3B8] block">Processed Records</span>
            <span className="text-xl font-semibold text-[#F1F5F9] mt-1 block">
              {recordsProcessed} <span className="text-xs text-[#94A3B8]">/ {totalRequested}</span>
            </span>
          </div>

          <div className="p-3.5 rounded-xl bg-[#0E1420] border border-[#FB7185]/20">
            <span className="text-xs text-[#94A3B8] flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-[#FB7185]" />
              Malicious Detections
            </span>
            <span className="text-xl font-semibold text-[#FB7185] mt-1 block">
              {maliciousCount}
            </span>
          </div>

          <div className="p-3.5 rounded-xl bg-[#0E1420] border border-[#34D399]/20">
            <span className="text-xs text-[#94A3B8] flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-[#34D399]" />
              Normal Decisions
            </span>
            <span className="text-xl font-semibold text-[#34D399] mt-1 block">
              {normalCount}
            </span>
          </div>

          <div className="p-3.5 rounded-xl bg-[#0E1420] border border-[#FBBF24]/20">
            <span className="text-xs text-[#94A3B8] flex items-center gap-1.5">
              <ShieldBan className="w-3.5 h-3.5 text-[#FBBF24]" />
              Simulated Responses
            </span>
            <span className="text-xl font-semibold text-[#FBBF24] mt-1 block">
              {mitigationsCount}
            </span>
          </div>

          <div className="p-3.5 rounded-xl bg-[#0E1420] border border-white/[0.06] col-span-2 sm:col-span-1">
            <span className="text-xs text-[#94A3B8] flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 text-[#94A3B8]" />
              Pipeline Errors
            </span>
            <span
              className={`text-xl font-semibold mt-1 block ${
                errorCount > 0 ? 'text-[#FB7185]' : 'text-[#F1F5F9]'
              }`}
            >
              {errorCount}
            </span>
          </div>
        </div>
      </div>

      {/* Live Stream Results Table */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between text-xs">
          <span className="font-semibold text-[#F1F5F9]">
            Session Stream Results ({recentResults.length})
          </span>
          <span className="text-xs text-[#94A3B8]">
            Sequential processing • Saved to Incident History
          </span>
        </div>

        {recentResults.length === 0 ? (
          <div className="soc-empty-state py-10 px-4 text-center space-y-1.5">
            <Clock className="w-5 h-5 text-[#71717A] mx-auto" />
            <h4 className="text-xs font-semibold text-[#F3F4F6]">
              No replay runs yet
            </h4>
            <p className="text-xs text-[#A1A1AA] max-w-md mx-auto leading-relaxed">
              Select stream settings above and click &ldquo;Run Traffic Replay&rdquo; to process benchmark records sequentially.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto max-h-64 overflow-y-auto rounded-xl border border-white/[0.07]">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-[#0E1420] text-[#94A3B8] font-medium text-xs sticky top-0 z-10 border-b border-white/[0.07]">
                <tr>
                  <th className="py-2.5 px-3">#</th>
                  <th className="py-2.5 px-3">Time</th>
                  <th className="py-2.5 px-3">Sample ID</th>
                  <th className="py-2.5 px-3">Source ID</th>
                  <th className="py-2.5 px-3">Actual Label</th>
                  <th className="py-2.5 px-3">Predicted Family</th>
                  <th className="py-2.5 px-3">Consensus (Votes)</th>
                  <th className="py-2.5 px-3">Response</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05] bg-[#151C2B]/40">
                {[...recentResults].reverse().map((r) => {
                  const isMal = r.consensus_decision === 'MALICIOUS';
                  const isBlocked = r.consensus_decision === 'SKIPPED_ALREADY_BLOCKED';
                  return (
                    <tr key={`${r.seq}-${r.sample_id}`} className="hover:bg-[#1B2636]/50 transition-colors">
                      <td className="py-2.5 px-3 text-[#94A3B8] font-mono">#{r.seq}</td>
                      <td className="py-2.5 px-3 text-[#94A3B8] whitespace-nowrap">
                        {formatTime(r.timestamp)}
                      </td>
                      <td className="py-2.5 px-3 text-[#F1F5F9] font-mono font-semibold">{r.sample_id}</td>
                      <td className="py-2.5 px-3 text-[#38BDF8] font-mono">{r.source_id}</td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`text-xs font-medium px-2 py-0.5 rounded border ${
                            r.ground_truth === 'Malicious'
                              ? 'bg-[#FB7185]/10 text-[#FB7185] border-[#FB7185]/25'
                              : 'bg-[#34D399]/10 text-[#34D399] border-[#34D399]/25'
                          }`}
                        >
                          {r.ground_truth === 'Malicious' ? 'Actual: Malicious' : 'Actual: Normal'}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-[#F1F5F9] font-medium">{r.attack_family || '—'}</td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`text-xs font-medium px-2 py-0.5 rounded border ${
                            isBlocked
                              ? 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30'
                              : isMal
                              ? 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30'
                              : 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30'
                          }`}
                        >
                          {isBlocked
                            ? 'Previously Blocked'
                            : `${isMal ? 'Threat' : 'Normal'} (${r.malicious_votes}/${r.online_agents})`}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`text-xs font-medium px-2 py-0.5 rounded border ${
                            r.action === 'MITIGATED'
                              ? 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30'
                              : r.action === 'DROPPED'
                              ? 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30'
                              : 'bg-[#0E1420] text-[#94A3B8] border-white/[0.07]'
                          }`}
                        >
                          {r.action === 'MITIGATED'
                            ? 'Source Isolated'
                            : r.action === 'DROPPED'
                            ? 'Traffic Blocked'
                            : r.action === 'PERMITTED'
                            ? 'Permitted'
                            : r.action}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

