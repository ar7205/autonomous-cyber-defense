import React, { useState, useMemo } from 'react';
import { FileText, RefreshCw } from 'lucide-react';

function normalizeEvent(raw, originCategory) {
  const ts = raw.timestamp || raw.attempted_at || raw.original_blocked_at || null;
  const eventType = raw.event_type || 'EVENT';

  if (eventType === 'TRAFFIC_ANALYZED') {
    return {
      timestamp: ts,
      identifier: `${raw.source_id || '—'} (${raw.sample_id || '—'})`,
      eventType,
      decision: raw.consensus_decision || '—',
      actionStatus: raw.action || '—',
      details: `Votes: ${raw.malicious_votes ?? 0} malicious (${raw.online_agents ?? 0}/3 online) | Actual: ${raw.ground_truth_label || '—'}`,
      category: 'simulation',
    };
  }

  if (eventType === 'AGENT_STATUS_CHANGED') {
    return {
      timestamp: ts,
      identifier: raw.agent_id || '—',
      eventType,
      decision: `Online Remaining: ${raw.online_agents_remaining ?? '—'}/3`,
      actionStatus: raw.status || (raw.is_online ? 'ONLINE' : 'OFFLINE'),
      details: `Toggled from ${raw.previous_is_online ? 'ONLINE' : 'OFFLINE'} to ${raw.is_online ? 'ONLINE' : 'OFFLINE'}`,
      category: 'simulation',
    };
  }

  if (eventType === 'SOURCE_BLOCKED' || eventType === 'DUPLICATE_BLOCK_ATTEMPT' || eventType === 'SOURCE_UNBLOCKED') {
    const cm = raw.consensus_metadata || {};
    return {
      timestamp: ts,
      identifier: raw.source_id || '—',
      eventType,
      decision: cm.consensus_decision || 'MALICIOUS',
      actionStatus: raw.status || 'BLOCKED',
      details: raw.reason || 'Virtual mitigation action recorded.',
      category: 'audit',
    };
  }

  if (eventType === 'BLOCKLIST_RESET') {
    return {
      timestamp: ts,
      identifier: 'Virtual Blocklist',
      eventType,
      decision: `Cleared ${raw.cleared_entries_count ?? 0} entries`,
      actionStatus: 'RESET',
      details: raw.reason || 'Blocklist reset.',
      category: 'audit',
    };
  }

  return {
    timestamp: ts,
    identifier: raw.source_id || raw.agent_id || 'System',
    eventType,
    decision: raw.consensus_decision || '—',
    actionStatus: raw.status || raw.action || originCategory.toUpperCase(),
    details: raw.reason || 'Recorded event',
    category: originCategory,
  };
}

function formatDateTime(isoStr) {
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

export default function ActivityLog({ logsData, isLoadingLogs, onRefreshLogs }) {
  const [filterTab, setFilterTab] = useState('all');

  const combinedLogs = useMemo(() => {
    const simEvents = (logsData?.simulation_events || []).map((e) =>
      normalizeEvent(e, 'simulation')
    );
    const auditEvents = (logsData?.mitigation_audit_logs || []).map((e) =>
      normalizeEvent(e, 'audit')
    );

    const merged = [...simEvents, ...auditEvents];
    merged.sort((a, b) => {
      if (!a.timestamp) return 1;
      if (!b.timestamp) return -1;
      return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
    });

    if (filterTab === 'simulation') {
      return merged.filter((e) => e.category === 'simulation');
    }
    if (filterTab === 'audit') {
      return merged.filter((e) => e.category === 'audit');
    }
    return merged;
  }, [logsData, filterTab]);

  return (
    <section
      id="section-logs"
      className="scroll-mt-6 bg-[#0E1420] border border-white/[0.06] rounded-xl p-5 space-y-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] pb-3.5">
        <div>
          <h2 className="text-sm font-semibold text-[#F1F5F9] flex items-center gap-2">
            <FileText className="w-4 h-4 text-[#4F8CFF]" />
            Activity &amp; Audit Logs
          </h2>
          <p className="text-xs text-[#94A3B8] mt-0.5">
            Chronological log of simulation analyses, agent availability changes, and blocklist events.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center bg-[#101216] p-1 rounded-lg border border-white/[0.05] text-xs">
            {[
              { id: 'all', label: `All (${(logsData?.simulation_event_count || 0) + (logsData?.mitigation_audit_count || 0)})` },
              { id: 'simulation', label: `Simulation (${logsData?.simulation_event_count || 0})` },
              { id: 'audit', label: `Mitigation Audit (${logsData?.mitigation_audit_count || 0})` },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterTab(tab.id)}
                className={`px-2.5 py-1 rounded-md font-medium transition-all cursor-pointer ${
                  filterTab === tab.id
                    ? 'bg-[#20242B] text-[#F3F4F6] border border-[#30343B]'
                    : 'text-[#71717A] hover:text-[#F3F4F6] border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={onRefreshLogs}
            disabled={isLoadingLogs}
            className="soc-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoadingLogs ? 'animate-spin text-[#A5B4FC]' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {combinedLogs.length === 0 ? (
        <div className="soc-empty-state py-10 px-4 text-center space-y-1">
          <h4 className="text-xs font-semibold text-[#F3F4F6]">No activity yet</h4>
          <p className="text-xs text-[#71717A]">
            Analyze a traffic sample or toggle an agent to populate the event log.
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto max-h-72 overflow-y-auto rounded-xl border border-white/[0.07]">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-[#151C2B] text-[#94A3B8] font-medium text-xs sticky top-0 z-10 border-b border-white/[0.07]">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Source / Target ID</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">Consensus / Detail</th>
                <th className="py-2.5 px-3">Response / Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05] bg-[#0B0F17]/40">
              {combinedLogs.map((row, idx) => {
                const act = String(row.actionStatus).toUpperCase();
                let badgeClass = 'bg-[#151C2B] text-[#94A3B8] border-white/[0.07]';
                if (act.includes('MITIGATED') || act.includes('BLOCKED')) {
                  badgeClass = 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30';
                } else if (act.includes('PERMITTED') || act === 'ONLINE' || act.includes('UNBLOCKED')) {
                  badgeClass = 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30';
                } else if (act.includes('DROPPED') || act === 'OFFLINE' || act === 'RESET') {
                  badgeClass = 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30';
                }

                const readableDecision =
                  row.decision === 'SKIPPED_ALREADY_BLOCKED'
                    ? 'Previously Blocked'
                    : row.decision;
                const readableAction =
                  act === 'DROPPED'
                    ? 'Traffic Blocked'
                    : act === 'MITIGATED'
                    ? 'Source Isolated'
                    : act === 'ALREADY_BLOCKED'
                    ? 'Previously Blocked'
                    : act === 'NEWLY_BLOCKED'
                    ? 'Source Isolated'
                    : row.actionStatus;

                return (
                  <tr key={`${row.timestamp}-${row.eventType}-${idx}`} className="hover:bg-[#1B2636]/45 transition-colors">
                    <td className="py-2.5 px-3 text-xs text-[#94A3B8] whitespace-nowrap">
                      {formatDateTime(row.timestamp)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#F1F5F9] whitespace-nowrap">
                      {row.identifier}
                    </td>
                    <td className="py-2.5 px-3 text-xs text-[#38BDF8] font-medium whitespace-nowrap">
                      {row.eventType}
                    </td>
                    <td className="py-2.5 px-3 text-[#F1F5F9]">
                      <div className="text-xs font-semibold">{readableDecision}</div>
                      <div className="text-xs text-[#94A3B8] truncate max-w-md">{row.details}</div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={`text-xs font-medium px-2 py-0.5 rounded border ${badgeClass}`}
                      >
                        {readableAction}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

