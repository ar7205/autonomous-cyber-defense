import React, { useState } from 'react';
import {
  ShieldBan,
  RotateCcw,
  Clock,
  CheckCircle2,
  AlertTriangle,
  Info,
} from 'lucide-react';
import HelpTooltip from './HelpTooltip.jsx';

function formatTimestamp(isoStr) {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

function formatMitigationStatus(status) {
  if (status === 'NEWLY_BLOCKED' || status === 'BLOCKED') return 'Source virtually blocked';
  if (status === 'ALREADY_BLOCKED') return 'Previously blocked';
  if (status === 'DROPPED') return 'Traffic blocked';
  if (status === 'NO_ACTION' || status === 'PERMITTED') return 'Traffic permitted';
  return status || 'Active block';
}

export default function MitigationPanel({
  blockedData,
  latestAnalysis,
  isResetting,
  onResetBlocklist,
  resetFeedback,
}) {
  const [confirmingReset, setConfirmingReset] = useState(false);

  const blockedSources = blockedData?.blocked_sources || [];
  const totalBlocked = blockedData?.total_blocked ?? blockedSources.length;
  const latestMitigation = latestAnalysis?.mitigation;

  const handleConfirmReset = async () => {
    setConfirmingReset(false);
    await onResetBlocklist();
  };

  return (
    <div className="soc-card p-6 flex flex-col justify-between space-y-5">
      {/* Header & Reset Controls */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#30343B]/60 pb-4">
        <div>
          <h3 className="text-base font-semibold text-[#F3F4F6] flex items-center gap-2">
            <ShieldBan className="w-4 h-4 text-[#A5B4FC]" />
            <span>Simulated Threat Response &amp; Active Blocklist</span>
            <HelpTooltip topic="virtualMitigation" />
          </h3>
          <p className="text-xs text-[#A1A1AA] mt-1">
            In-memory access control isolating synthetic sources confirmed malicious by 2 of 3 agent voting.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs text-[#A1A1AA] flex items-center gap-1.5">
            <span>Active blocks:</span>
            <strong className={totalBlocked > 0 ? 'text-[#FBBF24] font-semibold' : 'text-[#71717A] font-normal'}>
              {totalBlocked}
            </strong>
          </span>

          {!confirmingReset ? (
            <button
              type="button"
              onClick={() => setConfirmingReset(true)}
              disabled={isResetting || totalBlocked === 0}
              className="soc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs disabled:opacity-40 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Blocklist</span>
            </button>
          ) : (
            <div className="flex items-center gap-2 bg-[#FB7185]/10 border border-[#FB7185]/30 px-2.5 py-1 rounded-md">
              <span className="text-xs text-[#F3F4F6]">Clear blocklist?</span>
              <button
                type="button"
                onClick={handleConfirmReset}
                disabled={isResetting}
                className="px-2 py-0.5 rounded bg-[#FB7185] hover:bg-[#f43f5e] text-slate-950 text-xs font-semibold cursor-pointer transition-colors"
              >
                {isResetting ? 'Clearing...' : 'Confirm'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmingReset(false)}
                disabled={isResetting}
                className="px-2 py-0.5 rounded bg-[#20242B] hover:bg-[#292E36] text-[#F3F4F6] text-xs cursor-pointer transition-colors"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Latest Mitigation Action Summary */}
      {latestMitigation && (
        <div className="p-3 rounded-lg bg-[#20242B] border border-[#30343B] flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-[#FB7185] shrink-0" />
            <div>
              <span className="text-[#A1A1AA]">Latest response: </span>
              <span className="font-medium text-[#F3F4F6]">
                {formatMitigationStatus(latestMitigation.status)}
              </span>{' '}
              <span className="text-[#71717A]">for source</span>{' '}
              <span className="font-mono text-[#A5B4FC]">
                {latestMitigation.source_id}
              </span>
            </div>
          </div>
          {latestMitigation.timestamp && (
            <span className="text-xs text-[#71717A] shrink-0">
              {formatTimestamp(latestMitigation.timestamp)}
            </span>
          )}
        </div>
      )}

      {/* Reset Feedback Notice */}
      {resetFeedback && (
        <div className="p-2.5 rounded-lg bg-[#34D399]/10 border border-[#34D399]/25 text-[#F3F4F6] flex items-center gap-2 text-xs">
          <CheckCircle2 className="w-3.5 h-3.5 text-[#34D399] shrink-0" />
          <span>{resetFeedback}</span>
        </div>
      )}

      {/* Blocked Sources List */}
      <div className="space-y-2">
        {blockedSources.length === 0 ? (
          <div className="soc-empty-state py-8 px-4 text-center space-y-1">
            <ShieldBan className="w-5 h-5 text-[#71717A] mx-auto" />
            <h4 className="text-xs font-medium text-[#F3F4F6]">
              No active blocks
            </h4>
            <p className="text-xs text-[#71717A] max-w-md mx-auto leading-relaxed">
              Synthetic source identifiers are isolated here when at least 2 of 3 configured agents confirm a threat.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 max-h-56 overflow-y-auto pr-1">
            {blockedSources.map((entry) => (
              <div
                key={entry.source_id}
                className="p-3 rounded-lg bg-[#20242B] border border-[#30343B] flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-medium text-[#F3F4F6] truncate">
                      {entry.source_id}
                    </span>
                    <span className="text-[11px] text-[#FB7185] font-medium shrink-0">
                      • {formatMitigationStatus(entry.status)}
                    </span>
                  </div>
                  <p className="text-xs text-[#A1A1AA] truncate mt-0.5">{entry.reason}</p>
                </div>

                <div className="flex items-center gap-1 text-xs text-[#71717A] shrink-0">
                  <Clock className="w-3 h-3 text-[#71717A]" />
                  <span>{formatTimestamp(entry.blocked_at)}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Simulation Boundary Note */}
      <div className="pt-3 border-t border-[#30343B]/60 flex items-center gap-2 text-xs text-[#71717A]">
        <Info className="w-3.5 h-3.5 text-[#71717A] shrink-0" />
        <span>
          Resetting the active blocklist clears in-memory filtering while retaining saved incident records and audit logs.
        </span>
      </div>
    </div>
  );
}
