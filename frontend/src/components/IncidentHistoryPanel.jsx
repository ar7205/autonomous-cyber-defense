import React, { useState, useEffect } from 'react';
import {
  Database,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Eye,
  X,
  ShieldAlert,
  ShieldCheck,
  ShieldBan,
  Info,
  Layers,
  Clock,
  GitMerge,
  Cpu,
  Download,
} from 'lucide-react';
import { api } from '../services/api.js';
import HelpTooltip from './HelpTooltip.jsx';
import { useToast } from '../context/ToastContext.jsx';

function formatDateTime(isoStr) {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleString([], {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

const FAMILY_BADGE = {
  Normal: 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30',
  DoS: 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30',
  Probe: 'bg-[#4F8CFF]/15 text-[#4F8CFF] border-[#4F8CFF]/30',
  R2L: 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30',
  U2R: 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30',
};

function formatActionStatus(action) {
  if (action === 'MITIGATED') return 'Source virtually blocked';
  if (action === 'DROPPED') return 'Traffic blocked';
  if (action === 'PERMITTED') return 'Traffic permitted';
  return action || 'Traffic permitted';
}

function buildConsensusExplanation(inc) {
  if (!inc) return '';
  const decision = inc.consensus_decision;
  const votes = inc.malicious_votes ?? 0;
  const online = inc.online_agents ?? 3;
  const source = inc.source_id || 'synthetic source';

  if (decision === 'SKIPPED_ALREADY_BLOCKED') {
    return `Source '${source}' was already listed on the active blocklist. The traffic sample was dropped by pre-mitigation filtering prior to invoking the three Random Forest agents.`;
  }
  if (decision === 'INSUFFICIENT_AGENTS') {
    return `Only ${online} of 3 configured agents were online during evaluation. Because 2-of-3 voting requires at least 2 active agents, automatic mitigation was suspended under fail-safe rules.`;
  }
  if (decision === 'MALICIOUS') {
    return `${votes} of ${online} online agents classified this traffic record as a threat, meeting 2-of-3 agent consensus. Source '${source}' was isolated by the virtual response engine.`;
  }
  return `${votes} of ${online} online agents voted threat (below the 2-of-3 threshold required for threat confirmation). Traffic from '${source}' was permitted.`;
}

export default function IncidentHistoryPanel({
  incidentsData,
  incidentsSummary,
  isLoadingIncidents,
  incidentPage,
  pageSize = 10,
  onPageChange,
  onRefreshIncidents,
  targetIncidentId,
  onClearTargetIncidentId,
}) {
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState(null);
  const [isExporting, setIsExporting] = useState(false);
  const { showToast } = useToast();

  const totalIncidents = incidentsSummary?.total_incidents ?? incidentsData?.total ?? 0;
  const maliciousDecisions = incidentsSummary?.malicious_decisions ?? 0;
  const mitigationActions = incidentsSummary?.mitigation_actions ?? 0;
  const familyCounts = incidentsSummary?.attack_family_counts || {};

  const incidents = incidentsData?.incidents || [];
  const offset = incidentPage * pageSize;
  const totalPages = Math.max(1, Math.ceil(totalIncidents / pageSize));

  const handleInspectIncident = async (inc) => {
    if (!inc?.incident_id) return;
    setDetailError(null);
    setSelectedIncident(inc);
    setIsLoadingDetail(true);
    try {
      const fullRecord = await api.getIncidentById(inc.incident_id);
      setSelectedIncident(fullRecord);
    } catch (err) {
      setDetailError(err.message || 'Could not fetch incident detail.');
    } finally {
      setIsLoadingDetail(false);
    }
  };

  const handleExportCSV = async () => {
    setIsExporting(true);
    try {
      const totalRecords = incidentsSummary?.total_incidents ?? incidentsData?.total ?? 0;
      if (totalRecords === 0) {
        showToast({
          type: 'warning',
          title: 'Export Skipped',
          message: 'No recorded incidents available in incident history.',
        });
        return;
      }

      const allIncidents = [];
      const batchLimit = 100;
      const safetyCap = Math.min(totalRecords, 2000);
      let pageOffset = 0;

      while (pageOffset < safetyCap) {
        const res = await api.getIncidents(batchLimit, pageOffset);
        const batch = res.incidents || [];
        if (batch.length === 0) break;
        allIncidents.push(...batch);
        pageOffset += batch.length;
        if (batch.length < batchLimit) break;
      }

      if (allIncidents.length === 0) {
        showToast({
          type: 'warning',
          title: 'Export Skipped',
          message: 'No incidents returned from database.',
        });
        return;
      }

      const headers = [
        'Timestamp',
        'Incident ID',
        'Sample ID',
        'Synthetic Source ID',
        'Ground Truth Label',
        'Predicted Attack Family',
        'Consensus Decision',
        'Consensus Status',
        'Malicious Votes',
        'Online Agents',
        'Mitigation Action',
        'Latency (ms)',
        'Replay Session ID',
      ];

      const escapeCsv = (val) => {
        if (val === null || val === undefined) return '';
        const str = String(val);
        if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
          return `"${str.replace(/"/g, '""')}"`;
        }
        return str;
      };

      const rows = allIncidents.map((inc) => [
        escapeCsv(inc.timestamp),
        escapeCsv(inc.incident_id),
        escapeCsv(inc.sample_id),
        escapeCsv(inc.source_id),
        escapeCsv(inc.ground_truth_label),
        escapeCsv(inc.predicted_attack_family || 'N/A'),
        escapeCsv(inc.consensus_decision),
        escapeCsv(inc.consensus_status),
        escapeCsv(inc.malicious_votes ?? 0),
        escapeCsv(inc.online_agents ?? 3),
        escapeCsv(inc.action),
        escapeCsv(inc.total_processing_latency_ms ?? 0),
        escapeCsv(inc.replay_session_id || 'Manual'),
      ]);

      const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\r\n');

      const blob = new Blob(['\uFEFF' + csvContent], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'autonomous-cyber-defense-incidents.csv';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      showToast({
        type: 'success',
        title: 'CSV Export Completed',
        message: `Successfully downloaded ${allIncidents.length} incident record${allIncidents.length === 1 ? '' : 's'} as CSV.`,
      });
    } catch (err) {
      showToast({
        type: 'error',
        title: 'CSV Export Failed',
        message: err.message || 'Error occurred while exporting incidents.',
      });
    } finally {
      setIsExporting(false);
    }
  };

  // Automatically open inspection drawer when navigating from a notification
  useEffect(() => {
    if (targetIncidentId) {
      handleInspectIncident({ incident_id: targetIncidentId });
      if (onClearTargetIncidentId) {
        onClearTargetIncidentId();
      }
    }
  }, [targetIncidentId, onClearTargetIncidentId]);

  return (
    <section
      id="section-incidents"
      className="scroll-mt-20 soc-card p-6 space-y-6 relative"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#30343B]/60 pb-4">
        <div>
          <div className="flex items-center gap-2.5">
            <Database className="w-4 h-4 text-[#A5B4FC]" />
            <h2 className="text-base font-semibold text-[#F3F4F6]">
              Incident History
            </h2>
          </div>
          <p className="text-xs text-[#A1A1AA] mt-1">
            Saved simulation records from completed analyses and replay events. Click any row to view details.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs text-[#71717A]">
            Saved to local database
          </span>

          <button
            type="button"
            onClick={handleExportCSV}
            disabled={isExporting || totalIncidents === 0}
            title="Export all incidents to a CSV spreadsheet"
            className="soc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50 cursor-pointer"
          >
            <Download className={`w-3.5 h-3.5 ${isExporting ? 'animate-bounce text-[#A5B4FC]' : 'text-[#A5B4FC]'}`} />
            <span>{isExporting ? 'Exporting...' : 'Download CSV'}</span>
          </button>

          <button
            type="button"
            onClick={onRefreshIncidents}
            disabled={isLoadingIncidents}
            className="soc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${isLoadingIncidents ? 'animate-spin text-[#A5B4FC]' : ''}`}
            />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Summary Statistics Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        <div className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B]">
          <span className="text-xs text-[#A1A1AA] block">Total Incidents</span>
          <span className="text-xl font-semibold text-[#F3F4F6] mt-1 block">
            {totalIncidents.toLocaleString()}
          </span>
          <span className="text-[11px] text-[#71717A] mt-0.5 block">
            Analyses &amp; replay events
          </span>
        </div>

        <div className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B]">
          <span className="text-xs text-[#A1A1AA] flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-[#FB7185]" />
            Threats Detected
          </span>
          <span className="text-xl font-semibold text-[#FB7185] mt-1 block">
            {maliciousDecisions.toLocaleString()}
          </span>
          <span className="text-[11px] text-[#71717A] mt-0.5 block">
            Confirmed by ≥ 2 of 3 agents
          </span>
        </div>

        <div className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B]">
          <span className="text-xs text-[#A1A1AA] flex items-center gap-1.5">
            <ShieldBan className="w-3.5 h-3.5 text-[#FBBF24]" />
            Simulated Responses
          </span>
          <span className="text-xl font-semibold text-[#FBBF24] mt-1 block">
            {mitigationActions.toLocaleString()}
          </span>
          <span className="text-[11px] text-[#71717A] mt-0.5 block">
            Virtual source blocks
          </span>
        </div>

        <div className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B]">
          <span className="text-xs text-[#A1A1AA] flex items-center gap-1.5 mb-1.5">
            <Layers className="w-3.5 h-3.5 text-[#A5B4FC]" />
            Attack Families
          </span>
          {Object.keys(familyCounts).length === 0 ? (
            <span className="text-xs text-[#71717A]">No records yet</span>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(familyCounts).map(([fam, cnt]) => (
                <span
                  key={fam}
                  className="text-xs px-2 py-0.5 rounded bg-[#181B20] text-[#A1A1AA] border border-[#30343B]"
                >
                  {fam}: <strong className="text-[#F3F4F6] font-medium">{cnt}</strong>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Paginated Incident Table */}
      {incidents.length === 0 ? (
        <div className="soc-empty-state py-10 px-4 text-center space-y-1">
          <Database className="w-6 h-6 text-[#71717A] mx-auto" />
          <h4 className="text-xs font-medium text-[#F3F4F6]">
            No incidents yet
          </h4>
          <p className="text-xs text-[#71717A] max-w-md mx-auto leading-relaxed">
            Run traffic replay or analyze a sample to populate incident history.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="overflow-x-auto rounded-lg border border-[#30343B]">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-[#20242B] text-[#A1A1AA] font-medium text-xs border-b border-[#30343B]">
                <tr>
                  <th className="py-2.5 px-3.5">Timestamp</th>
                  <th className="py-2.5 px-3.5">Incident ID</th>
                  <th className="py-2.5 px-3.5">Sample ID</th>
                  <th className="py-2.5 px-3.5">Attack Family</th>
                  <th className="py-2.5 px-3.5">Consensus</th>
                  <th className="py-2.5 px-3.5">Response</th>
                  <th className="py-2.5 px-3.5 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#30343B]/60 bg-[#181B20]">
                {incidents.map((inc) => {
                  const isMal = inc.consensus_decision === 'MALICIOUS';
                  const isBlocked = inc.consensus_decision === 'SKIPPED_ALREADY_BLOCKED';
                  const isSelected = selectedIncident?.incident_id === inc.incident_id;
                  const fam = inc.predicted_attack_family || 'Unspecified';

                  return (
                    <tr
                      key={inc.incident_id}
                      onClick={() => handleInspectIncident(inc)}
                      className={`transition-colors cursor-pointer ${
                        isSelected
                          ? 'bg-[#292E36]'
                          : 'hover:bg-[#20242B]/70'
                      }`}
                    >
                      <td className="py-2.5 px-3.5 text-[#71717A] whitespace-nowrap">
                        {formatDateTime(inc.timestamp)}
                      </td>
                      <td className="py-2.5 px-3.5 text-[#A5B4FC] font-mono font-medium whitespace-nowrap">
                        {inc.incident_id}
                      </td>
                      <td className="py-2.5 px-3.5 text-[#F3F4F6] font-mono whitespace-nowrap">
                        {inc.sample_id}
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className="text-xs text-[#A1A1AA]">
                          {fam}
                        </span>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5 text-xs text-[#F3F4F6]">
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              isBlocked
                                ? 'bg-[#FBBF24]'
                                : isMal
                                ? 'bg-[#FB7185]'
                                : 'bg-[#34D399]'
                            }`}
                          />
                          <span>
                            {isBlocked
                              ? 'Previously blocked'
                              : `${isMal ? 'Threat' : 'Normal'} (${inc.malicious_votes}/${inc.online_agents})`}
                          </span>
                        </span>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className="text-xs text-[#A1A1AA]">
                          {formatActionStatus(inc.action)}
                        </span>
                      </td>
                      <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleInspectIncident(inc);
                          }}
                          className="soc-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-xs cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5 text-[#A5B4FC]" />
                          <span>View Details</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Server-Side Pagination Controls */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs">
            <span className="text-[#94A3B8]">
              Showing <strong className="text-[#F1F5F9]">{Math.min(offset + 1, totalIncidents)}</strong>–
              <strong className="text-[#F1F5F9]">{Math.min(offset + incidents.length, totalIncidents)}</strong> of{' '}
              <strong className="text-[#F1F5F9]">{totalIncidents}</strong> recorded simulation incidents
            </span>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={incidentPage <= 0 || isLoadingIncidents}
                onClick={() => onPageChange(incidentPage - 1)}
                className="soc-btn-secondary inline-flex items-center gap-1 px-3 py-1.5 disabled:opacity-40 cursor-pointer"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </button>
              <span className="text-[#F1F5F9] px-2 font-medium">
                Page {incidentPage + 1} / {totalPages}
              </span>
              <button
                type="button"
                disabled={incidentPage + 1 >= totalPages || isLoadingIncidents}
                onClick={() => onPageChange(incidentPage + 1)}
                className="soc-btn-secondary inline-flex items-center gap-1 px-3 py-1.5 disabled:opacity-40 cursor-pointer"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Slide-Over Incident Investigation Side Drawer */}
      {selectedIncident && (
        <div className="fixed inset-0 z-50 flex justify-end">
          {/* Backdrop */}
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-[2px] transition-opacity"
            onClick={() => setSelectedIncident(null)}
            aria-hidden="true"
          />

          {/* Side Drawer Panel */}
          <aside
            aria-label="Incident Details Drawer"
            className="relative z-10 w-full max-w-lg bg-[#101216] border-l border-[#30343B] h-full overflow-y-auto p-6 flex flex-col justify-between space-y-6 shadow-2xl"
          >
            <div className="space-y-5">
              {/* Drawer Header */}
              <div className="flex items-start justify-between gap-3 border-b border-[#30343B]/60 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <Eye className="w-4 h-4 text-[#A5B4FC]" />
                    <h3 className="text-base font-semibold text-[#F3F4F6]">
                      Incident Details
                    </h3>
                  </div>
                  <p className="text-xs text-[#A1A1AA] mt-1">
                    Incident ID:{' '}
                    <code className="font-mono font-medium text-[#A5B4FC]">
                      {selectedIncident.incident_id}
                    </code>
                    {selectedIncident.replay_session_id && (
                      <span className="ml-2 font-mono text-[11px] px-2 py-0.5 rounded bg-[#20242B] text-[#A1A1AA] border border-[#30343B]">
                        Replay: {selectedIncident.replay_session_id}
                      </span>
                    )}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => setSelectedIncident(null)}
                  className="soc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                  <span>Close</span>
                </button>
              </div>

              {isLoadingDetail && (
                <div className="text-xs text-[#A5B4FC] flex items-center gap-2">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  <span>Loading full incident details...</span>
                </div>
              )}

              {detailError && (
                <div className="p-3 rounded-lg bg-[#FB7185]/10 border border-[#FB7185]/30 text-xs text-[#FB7185]">
                  {detailError}
                </div>
              )}

              {/* Primary Identifiers & Timestamps */}
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-[#181B20] border border-[#30343B]">
                  <span className="text-[11px] text-[#71717A] block">Sample Identifier</span>
                  <span className="font-mono font-medium text-[#F3F4F6] text-sm mt-0.5 block">
                    {selectedIncident.sample_id}
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-[#181B20] border border-[#30343B]">
                  <span className="text-[11px] text-[#71717A] block">Synthetic Source ID</span>
                  <span className="font-mono font-medium text-[#A5B4FC] text-sm mt-0.5 block truncate">
                    {selectedIncident.source_id}
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-[#181B20] border border-[#30343B]">
                  <span className="text-[11px] text-[#71717A] block">Recorded Timestamp</span>
                  <span className="text-[#F3F4F6] font-medium mt-0.5 block">
                    {formatDateTime(selectedIncident.timestamp)}
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-[#181B20] border border-[#30343B]">
                  <span className="text-[11px] text-[#71717A] block">Processing Latency</span>
                  <span className="text-[#F3F4F6] font-medium mt-0.5 inline-flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-[#71717A]" />
                    {selectedIncident.total_processing_latency_ms !== undefined
                      ? `${Number(selectedIncident.total_processing_latency_ms).toFixed(2)} ms`
                      : '—'}
                  </span>
                </div>
              </div>

              {/* Consensus Verdict, Malicious Vote Count & Virtual Response Action */}
              <div className="p-4 rounded-lg bg-[#181B20] border border-[#30343B] space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[#F3F4F6] flex items-center gap-2">
                    <GitMerge className="w-4 h-4 text-[#A5B4FC]" />
                    Consensus &amp; Response Summary
                  </span>
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#F3F4F6]">
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        selectedIncident.consensus_decision === 'MALICIOUS'
                          ? 'bg-[#FB7185]'
                          : selectedIncident.consensus_decision === 'SKIPPED_ALREADY_BLOCKED'
                          ? 'bg-[#FBBF24]'
                          : 'bg-[#34D399]'
                      }`}
                    />
                    <span>
                      {selectedIncident.consensus_decision === 'MALICIOUS'
                        ? 'Threat Confirmed'
                        : selectedIncident.consensus_decision === 'SKIPPED_ALREADY_BLOCKED'
                        ? 'Previously Blocked'
                        : 'Normal Traffic'}
                    </span>
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-3 pt-1 text-xs">
                  <div className="p-2.5 rounded-lg bg-[#20242B] border border-[#30343B]">
                    <span className="text-[11px] text-[#71717A] block">Malicious Vote Count</span>
                    <span className="text-sm font-semibold text-[#F3F4F6] mt-0.5 block">
                      {selectedIncident.malicious_votes ?? 0} of {selectedIncident.online_agents ?? 3} Online Agents
                    </span>
                  </div>

                  <div className="p-2.5 rounded-lg bg-[#20242B] border border-[#30343B]">
                    <span className="text-[11px] text-[#71717A] block">Virtual Response Action</span>
                    <span
                      className={`text-sm font-semibold mt-0.5 block ${
                        selectedIncident.action === 'MITIGATED'
                          ? 'text-[#FBBF24]'
                          : selectedIncident.action === 'DROPPED'
                          ? 'text-[#FB7185]'
                          : 'text-[#34D399]'
                      }`}
                    >
                      {formatActionStatus(selectedIncident.action)}
                    </span>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-[#20242B] border border-[#30343B] space-y-1">
                  <span className="text-[11px] font-medium text-[#A1A1AA] block">
                    Consensus Explanation
                  </span>
                  <p className="text-xs text-[#A1A1AA] leading-relaxed">
                    {buildConsensusExplanation(selectedIncident)}
                  </p>
                </div>
              </div>

              {/* Predicted Attack Family & Actual Dataset Label */}
              <div className="p-4 rounded-lg bg-[#181B20] border border-[#30343B] space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-[#F3F4F6] flex items-center gap-2">
                    <Layers className="w-4 h-4 text-[#A5B4FC]" />
                    Attack Classification
                  </span>
                  <span className="text-[11px] text-[#71717A]">
                    5-Class Random Forest
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="p-2.5 rounded-lg bg-[#20242B] border border-[#30343B]">
                    <span className="text-[11px] text-[#71717A] block">Predicted Attack Family</span>
                    <span className="text-sm font-semibold text-[#A5B4FC] mt-0.5 block">
                      {selectedIncident.predicted_attack_family || 'Unspecified'}
                    </span>
                  </div>

                  <div className="p-2.5 rounded-lg bg-[#20242B] border border-[#30343B]">
                    <span className="text-[11px] text-[#71717A] block">Actual Dataset Label</span>
                    <span
                      className={`text-sm font-semibold mt-0.5 block ${
                        selectedIncident.ground_truth_label === 'Malicious'
                          ? 'text-[#FB7185]'
                          : 'text-[#34D399]'
                      }`}
                    >
                      {selectedIncident.ground_truth_label || '—'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Three Agent Predictions */}
              <div className="p-4 rounded-lg bg-[#181B20] border border-[#30343B] space-y-3">
                <span className="text-xs font-semibold text-[#F3F4F6] flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-[#A5B4FC]" />
                  Three-Agent Predictions
                </span>

                {selectedIncident.agent_predictions ? (
                  <div className="space-y-2 text-xs">
                    {['agent_1', 'agent_2', 'agent_3'].map((aid, idx) => {
                      const p = selectedIncident.agent_predictions[aid];
                      if (!p) return null;
                      const isOnline = p.is_online !== false;
                      const isMal = p.prediction === 1;
                      const hasVote = p.prediction === 0 || p.prediction === 1;
                      const prob =
                        p.malicious_probability !== null && p.malicious_probability !== undefined
                          ? `${(Number(p.malicious_probability) * 100).toFixed(1)}%`
                          : '—';
                      return (
                        <div
                          key={aid}
                          className="p-3 rounded-lg bg-[#20242B] border border-[#30343B] flex items-center justify-between"
                        >
                          <div>
                            <span className="text-xs font-medium text-[#F3F4F6] block">
                              Agent {idx + 1}
                            </span>
                            <span className="text-[11px] text-[#71717A]">
                              Threat Probability: {prob}
                            </span>
                          </div>
                          <span className="inline-flex items-center gap-1.5 text-xs text-[#F3F4F6]">
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                !isOnline || !hasVote
                                  ? 'bg-[#FBBF24]'
                                  : isMal
                                  ? 'bg-[#FB7185]'
                                  : 'bg-[#34D399]'
                              }`}
                            />
                            <span>
                              {!isOnline
                                ? 'Offline'
                                : !hasVote
                                ? 'Previously Blocked'
                                : isMal
                                ? 'Threat (Vote: 1)'
                                : 'Normal (Vote: 0)'}
                            </span>
                          </span>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-xs text-[#71717A]">
                    Individual agent breakdown unavailable for this entry.
                  </p>
                )}
              </div>
            </div>

            {/* Drawer Footer */}
            <div className="pt-4 border-t border-[#30343B]/60 flex items-center justify-between text-xs text-[#71717A]">
              <span>Saved Incident Record</span>
              <button
                type="button"
                onClick={() => setSelectedIncident(null)}
                className="soc-btn-primary px-4 py-1.5 text-xs cursor-pointer"
              >
                Done
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Simulation Notice Footer */}
      <div className="pt-2 border-t border-[#30343B]/60 flex items-center gap-2 text-xs text-[#71717A]">
        <Info className="w-3.5 h-3.5 text-[#71717A] shrink-0" />
        <span>
          All entries represent evaluation records stored in the local simulation database. Predicted attack families reflect Random Forest model outputs rather than verified ground truth.
        </span>
      </div>
    </section>
  );
}
