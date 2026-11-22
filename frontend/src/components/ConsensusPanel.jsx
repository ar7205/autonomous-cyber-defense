import React from 'react';
import {
  GitMerge,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  ShieldBan,
  WifiOff,
  Clock,
  Layers,
  Info,
} from 'lucide-react';
import HelpTooltip from './HelpTooltip.jsx';

const ATTACK_CLASSES = ['Normal', 'DoS', 'Probe', 'R2L', 'U2R'];

const FAMILY_STYLES = {
  Normal: 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30',
  DoS: 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30',
  Probe: 'bg-[#4F8CFF]/15 text-[#4F8CFF] border-[#4F8CFF]/30',
  R2L: 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30',
  U2R: 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30',
};

function formatActionLabel(action) {
  if (action === 'DROPPED') return 'Traffic Blocked';
  if (action === 'MITIGATED') return 'Source Isolated';
  if (action === 'PERMITTED') return 'Traffic Permitted';
  return action || 'Permitted';
}

function formatConsensusStatus(status) {
  if (status === 'CONSENSUS_REACHED') return 'Consensus Reached';
  if (status === 'UNANIMOUS_CONSENSUS') return 'Unanimous Consensus';
  if (status === 'SKIPPED_PRE_BLOCKED' || status === 'SKIPPED_ALREADY_BLOCKED') return 'Previously Blocked';
  if (status === 'INSUFFICIENT_QUORUM' || status === 'INSUFFICIENT_AGENTS') return 'Insufficient Agents';
  return status || 'Completed';
}

export default function ConsensusPanel({ latestAnalysis, agents }) {
  if (!latestAnalysis) {
    return (
      <div className="soc-card p-5 sm:p-6 flex flex-col justify-between w-full">
        <div className="border-b border-white/[0.06] pb-4">
          <h3 className="text-base font-semibold text-[#F1F5F9] flex items-center gap-2">
            <GitMerge className="w-4 h-4 text-[#4F8CFF]" />
            <span>Consensus &amp; Classification Verdict</span>
            <HelpTooltip topic="consensusVoting" />
          </h3>
          <p className="text-xs text-[#94A3B8] mt-1">
            Multi-agent consensus decision and attack-family classification.
          </p>
        </div>

        <div className="soc-empty-state my-auto py-12 px-4 text-center space-y-3">
          <div className="w-10 h-10 rounded-lg bg-[#4F8CFF]/15 border border-[#4F8CFF]/25 flex items-center justify-center mx-auto text-[#4F8CFF]">
            <GitMerge className="w-5 h-5" />
          </div>
          <h4 className="text-sm font-medium text-[#F1F5F9]">
            Awaiting Traffic Evaluation
          </h4>
          <p className="text-xs text-[#94A3B8] max-w-sm mx-auto leading-relaxed">
            Select a benchmark record on the left and click &ldquo;Analyze Traffic&rdquo; to inspect individual agent votes, consensus status, and attack classification.
          </p>
        </div>

        <div className="pt-3.5 border-t border-white/[0.06] flex items-center justify-between text-xs text-[#94A3B8]">
          <span className="inline-flex items-center gap-1">
            <span>Voting Rule: 2 of 3 Agent Agreement</span>
            <HelpTooltip topic="consensusVoting" />
          </span>
          <span>Minimum 2 Agents Required Online</span>
        </div>
      </div>
    );
  }

  const {
    sample_id,
    source_id,
    ground_truth,
    action,
    was_already_blocked,
    agent_predictions = {},
    online_agents,
    malicious_votes,
    consensus_decision,
    consensus_status,
    consensus,
    attack_family,
    security_warning,
    total_processing_latency_ms,
    incident_id,
  } = latestAnalysis;

  const isMaliciousDecision = consensus_decision === 'MALICIOUS';
  const isNormalDecision = consensus_decision === 'NORMAL';
  const isInsufficient = consensus_decision === 'INSUFFICIENT_AGENTS';
  const isAlreadyBlocked = was_already_blocked || consensus_decision === 'SKIPPED_ALREADY_BLOCKED';

  let bannerStyle = 'bg-[#0E1420] border-white/[0.08] text-[#F1F5F9]';
  let DecisionIcon = GitMerge;
  let decisionTitle = consensus_decision;

  if (isAlreadyBlocked) {
    bannerStyle = 'bg-[#FBBF24]/10 border-[#FBBF24]/30 text-[#FBBF24]';
    DecisionIcon = ShieldBan;
    decisionTitle = 'Previously Blocked — Traffic Dropped';
  } else if (isMaliciousDecision) {
    bannerStyle = 'bg-[#FB7185]/10 border-[#FB7185]/30 text-[#FB7185]';
    DecisionIcon = ShieldAlert;
    decisionTitle = 'Threat detected';
  } else if (isNormalDecision) {
    bannerStyle = 'bg-[#34D399]/10 border-[#34D399]/30 text-[#34D399]';
    DecisionIcon = ShieldCheck;
    decisionTitle = 'Normal traffic permitted';
  } else if (isInsufficient) {
    bannerStyle = 'bg-[#FBBF24]/10 border-[#FBBF24]/30 text-[#FBBF24]';
    DecisionIcon = AlertTriangle;
    decisionTitle = 'Insufficient agents (fail-safe active)';
  }

  const agentOrder = ['agent_1', 'agent_2', 'agent_3'];

  const voteSummaryText = isAlreadyBlocked
    ? 'Analysis Skipped — Source Already Blocked'
    : malicious_votes === 3
      ? '3 of 3 Agents Detected a Threat'
      : `${malicious_votes} of ${online_agents || 3} Agents Detected a Threat`;

  return (
    <div className="soc-card p-5 sm:p-6 flex flex-col justify-between space-y-5 w-full">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-white/[0.06] pb-4">
        <div>
          <h3 className="text-base font-semibold text-[#F1F5F9] flex items-center gap-2">
            <GitMerge className="w-4 h-4 text-[#4F8CFF]" />
            <span>Consensus &amp; Classification Verdict</span>
            <HelpTooltip topic="consensusVoting" />
          </h3>
          <p className="text-xs text-[#94A3B8] mt-1">
            Sample <code className="font-mono text-[#F1F5F9]">{sample_id}</code> • Source{' '}
            <code className="font-mono text-[#38BDF8]">{source_id}</code>
            {incident_id && (
              <span className="ml-2 font-mono text-[11px] text-[#94A3B8]">
                ({incident_id})
              </span>
            )}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`text-xs font-medium px-3 py-1 rounded-lg border ${action === 'MITIGATED'
                ? 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30'
                : action === 'DROPPED'
                  ? 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30'
                  : 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30'
              }`}
          >
            Response: {formatActionLabel(action)}
          </span>
        </div>
      </div>

      {/* Primary Decision Banner */}
      <div className={`p-4 rounded-xl border ${bannerStyle} flex items-start gap-3.5`}>
        <DecisionIcon className="w-5 h-5 shrink-0 mt-0.5" />
        <div className="space-y-1.5 flex-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="text-sm font-semibold">
              {decisionTitle}
            </h4>
            <span className="text-xs px-2.5 py-0.5 rounded-md bg-[#0E1420]/80 border border-white/10 text-[#F1F5F9] font-medium">
              {formatConsensusStatus(consensus_status)}
            </span>
          </div>
          <p className="text-xs leading-relaxed text-[#F1F5F9]/90">
            {isAlreadyBlocked
              ? `Source '${source_id}' is already on the active blocklist. Traffic was blocked before invoking agent inference.`
              : consensus?.reason || 'Consensus evaluation complete.'}
          </p>
        </div>
      </div>

      {/* Fail-Safe Warning if < 2 Agents Online */}
      {(isInsufficient || security_warning) && (
        <div className="p-3.5 rounded-xl bg-[#FBBF24]/10 border border-[#FBBF24]/30 text-[#F1F5F9] flex items-start gap-3 text-xs">
          <AlertTriangle className="w-4 h-4 text-[#FBBF24] shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold text-[#FBBF24]">
              Fail-Safe Alert: Minimum 2 Agents Required
            </p>
            <p className="text-xs text-[#94A3B8] mt-0.5 leading-relaxed">
              {security_warning ||
                'Fewer than two security agents are online. Consensus cannot be reached and automatic threat response is suspended.'}
            </p>
          </div>
        </div>
      )}

      {/* Agent Decision Breakdown */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="text-[#F3F4F6] font-medium">How agents made this decision</span>
            <HelpTooltip topic="consensusVoting" />
          </div>
          <span className="text-xs text-[#94A3B8] font-medium">
            <strong className={malicious_votes >= 2 ? 'text-[#FB7185]' : 'text-[#F1F5F9]'}>
              {voteSummaryText}
            </strong>
            {!isAlreadyBlocked && ' (2 required)'}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
          {agentOrder.map((aid, idx) => {
            const pred = agent_predictions[aid];
            const agentMeta = agents?.find((a) => a.agent_id === aid);
            const labelName = agentMeta
              ? `Agent ${idx + 1} (${agentMeta.model_key.replace('model_', 'Model ').toUpperCase()})`
              : `Agent ${idx + 1}`;

            if (isAlreadyBlocked) {
              return (
                <div
                  key={aid}
                  className="p-3 rounded-xl bg-[#0E1420] border border-white/[0.06] text-center space-y-1"
                >
                  <span className="text-xs text-[#94A3B8] block">{labelName}</span>
                  <span className="inline-block text-xs font-medium text-[#FBBF24]">
                    Previously Blocked
                  </span>
                  <span className="block text-[11px] text-[#94A3B8]">Analysis skipped</span>
                </div>
              );
            }

            if (!pred || !pred.is_online || pred.status === 'OFFLINE') {
              return (
                <div
                  key={aid}
                  className="p-3 rounded-xl bg-[#0E1420] border border-[#FBBF24]/25 text-center space-y-1"
                >
                  <span className="text-xs text-[#94A3B8] block">{labelName}</span>
                  <span className="inline-flex items-center justify-center gap-1 text-xs font-medium text-[#FBBF24]">
                    <WifiOff className="w-3.5 h-3.5" /> Offline
                  </span>
                  <span className="block text-[11px] text-[#94A3B8]">Excluded from vote</span>
                </div>
              );
            }

            const votedMalicious = pred.prediction === 1;
            const prob = (Number(pred.malicious_probability) * 100).toFixed(1);

            return (
              <div
                key={aid}
                className={`p-3 rounded-xl border text-center space-y-1 transition-colors duration-150 ${votedMalicious
                    ? 'bg-[#FB7185]/10 border-[#FB7185]/30'
                    : 'bg-[#34D399]/10 border-[#34D399]/30'
                  }`}
              >
                <span className="text-xs text-[#F1F5F9] block font-medium">{labelName}</span>
                <span
                  className={`inline-block text-xs font-semibold ${votedMalicious ? 'text-[#FB7185]' : 'text-[#34D399]'
                    }`}
                >
                  {votedMalicious ? 'Threat (1)' : 'Normal (0)'}
                </span>
                <span className="block text-[11px] text-[#94A3B8]">
                  Probability: {prob}%
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Multiclass Attack Family Classification */}
      <div className="p-4 rounded-xl bg-[#0E1420] border border-white/[0.06] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Layers className="w-4 h-4 text-[#A5B4FC]" />
            <span className="text-xs font-semibold text-[#F3F4F6]">
              Attack Classification
            </span>
            <HelpTooltip topic="attackFamily" />
            <span className="text-[11px] text-[#71717A] ml-1">
              (Model Estimate)
            </span>
          </div>
          {attack_family?.predicted_family && (
            <span className="text-xs text-[#94A3B8] inline-flex items-center gap-1">
              <span>Model Probability:</span>
              <strong className="text-[#38BDF8] font-semibold">
                {(
                  (attack_family.probabilities?.[attack_family.predicted_family] ??
                    attack_family.confidence ??
                    0) * 100
                ).toFixed(1)}
                %
              </strong>
              <HelpTooltip topic="threatProbability" />
            </span>
          )}
        </div>

        {attack_family && attack_family.predicted_family ? (
          <div className="space-y-3">
            <div className="flex items-center justify-between bg-[#151C2B] px-3.5 py-2.5 rounded-lg border border-white/[0.06]">
              <span className="text-xs text-[#94A3B8]">Predicted Attack Family:</span>
              <span
                className={`text-xs font-semibold px-2.5 py-0.5 rounded-md border ${FAMILY_STYLES[attack_family.predicted_family] ||
                  'bg-[#1B2636] text-[#F1F5F9] border-white/10'
                  }`}
              >
                {attack_family.predicted_family}
              </span>
            </div>

            {attack_family.probabilities && (
              <div className="grid grid-cols-5 gap-2">
                {ATTACK_CLASSES.map((cls) => {
                  const rawProb = Number(attack_family.probabilities[cls] ?? 0);
                  const pct = (rawProb * 100).toFixed(1);
                  const isPredicted = cls === attack_family.predicted_family;

                  return (
                    <div
                      key={cls}
                      className={`p-2 rounded-lg bg-[#151C2B] border text-center ${isPredicted
                          ? 'border-[#4F8CFF]/45 bg-[#4F8CFF]/10'
                          : 'border-white/[0.05]'
                        }`}
                    >
                      <div className="flex items-center justify-between text-xs text-[#F1F5F9] mb-1.5">
                        <span className={isPredicted ? 'font-semibold text-[#38BDF8]' : ''}>
                          {cls}
                        </span>
                        <span className="text-[11px] text-[#94A3B8]">{pct}%</span>
                      </div>
                      <div className="w-full bg-[#0E1420] rounded-full h-1.5 overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${isPredicted ? 'bg-[#4F8CFF]' : 'bg-[#94A3B8]/40'
                            }`}
                          style={{ width: `${Math.min(100, Math.max(2, rawProb * 100))}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        ) : (
          <div className="text-xs text-[#94A3B8] py-1">
            {isAlreadyBlocked
              ? 'Analysis Skipped — Source Already Blocked prior to classification.'
              : 'Attack classification unavailable for this sample.'}
          </div>
        )}
      </div>

      {/* Footer Latency, Actual Dataset Label & Expandable Technical Status Codes */}
      <div className="pt-3 border-t border-white/[0.06] space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#94A3B8]">
          <span className="inline-flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-[#38BDF8]" />
            Total Latency:{' '}
            <strong className="text-[#F1F5F9] font-medium">
              {total_processing_latency_ms !== undefined
                ? `${Number(total_processing_latency_ms).toFixed(2)} ms`
                : '—'}
            </strong>
          </span>

          <span>
            Actual Dataset Label:{' '}
            <strong
              className={
                ground_truth?.label === 'Malicious'
                  ? 'text-[#FB7185] font-semibold'
                  : 'text-[#34D399] font-semibold'
              }
            >
              {ground_truth?.label || '—'}
            </strong>
          </span>
        </div>

        <details className="group text-xs text-[#94A3B8]">
          <summary className="inline-flex items-center gap-1.5 cursor-pointer hover:text-[#F1F5F9] select-none transition-colors">
            <Info className="w-3.5 h-3.5 text-[#38BDF8]" />
            <span>Technical Status Codes &amp; Evaluation Notes</span>
          </summary>
          <div className="mt-2 p-3 rounded-lg bg-[#0E1420] border border-white/[0.06] text-xs text-[#94A3B8] space-y-2">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pb-2 border-b border-white/[0.06]">
              <div>
                <span className="text-[#94A3B8] block text-[11px]">Raw Consensus Decision</span>
                <code className="font-mono text-[#F1F5F9]">{consensus_decision}</code>
              </div>
              <div>
                <span className="text-[#94A3B8] block text-[11px]">Raw Consensus Status</span>
                <code className="font-mono text-[#F1F5F9]">{consensus_status}</code>
              </div>
              <div>
                <span className="text-[#94A3B8] block text-[11px]">Raw Action Code</span>
                <code className="font-mono text-[#F1F5F9]">{action}</code>
              </div>
            </div>
            <p className="leading-relaxed">
              Actual labels come from the official NSL-KDD benchmark annotations and are never provided to the models during inference. Both the 2-of-3 voting consensus decision and the 5-class attack-family distribution are uncalibrated Random Forest predictions computed strictly from the 41 network traffic features.
            </p>
          </div>
        </details>
      </div>
    </div>
  );
}
