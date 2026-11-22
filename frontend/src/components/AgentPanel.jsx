import React from 'react';
import {
  Cpu,
  Power,
  Clock,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
  AlertTriangle,
  GitMerge,
  ShieldBan,
  Network,
} from 'lucide-react';
import HelpTooltip from './HelpTooltip.jsx';

const MODEL_SPECS = {
  model_a: { name: 'Model A', seed: 101, subsample: 42 },
  model_b: { name: 'Model B', seed: 202, subsample: 101 },
  model_c: { name: 'Model C', seed: 303, subsample: 202 },
};

function formatConsensusDecision(code, wasPreBlocked) {
  if (wasPreBlocked || code === 'SKIPPED_ALREADY_BLOCKED') return 'Previously Blocked';
  if (code === 'MALICIOUS') return 'Threat Confirmed';
  if (code === 'NORMAL') return 'Normal Traffic';
  if (code === 'INSUFFICIENT_AGENTS') return 'Insufficient Agents';
  return code || '2 of 3 Required';
}

function formatActionStatus(action) {
  if (action === 'DROPPED') return 'Traffic Blocked';
  if (action === 'MITIGATED') return 'Source Isolated';
  if (action === 'PERMITTED') return 'Traffic Permitted';
  return action || 'Awaiting Verdict';
}

export default function AgentPanel({
  agents,
  latestAnalysis,
  togglingAgentId,
  onToggleAgent,
}) {
  const onlineCount = agents.filter((a) => a.is_online).length;
  const predictionsMap = latestAnalysis?.agent_predictions || {};
  const wasPreBlocked =
    Boolean(latestAnalysis?.was_already_blocked) ||
    latestAnalysis?.consensus_decision === 'SKIPPED_ALREADY_BLOCKED';
  const consensusDecision = latestAnalysis?.consensus_decision;
  const action = latestAnalysis?.action;
  const maliciousVotes = latestAnalysis?.malicious_votes ?? 0;
  const onlineVoted = latestAnalysis?.online_agents ?? onlineCount;

  const readableConsensus = formatConsensusDecision(consensusDecision, wasPreBlocked);
  const readableAction = formatActionStatus(action);

  // Compute SVG link styles for each of the 3 agents
  const getAgentLinkProps = (ag) => {
    const pred = predictionsMap[ag.agent_id];
    const isOnline = ag.is_online;
    const hasVote =
      isOnline &&
      !wasPreBlocked &&
      pred &&
      pred.prediction !== null &&
      pred.prediction !== undefined;
    const isMal = hasVote && pred.prediction === 1;

    if (!isOnline) {
      return {
        stroke: '#FBBF24',
        strokeOpacity: 0.4,
        strokeDasharray: '4 4',
        strokeWidth: 1.75,
        dotColor: null,
      };
    }
    if (wasPreBlocked) {
      return {
        stroke: '#FBBF24',
        strokeOpacity: 0.55,
        strokeDasharray: '3 3',
        strokeWidth: 1.75,
        dotColor: '#FBBF24',
      };
    }
    if (hasVote) {
      return {
        stroke: isMal ? '#FB7185' : '#34D399',
        strokeOpacity: 0.85,
        strokeDasharray: 'none',
        strokeWidth: 2.25,
        dotColor: isMal ? '#FB7185' : '#34D399',
      };
    }
    return {
      stroke: '#4F8CFF',
      strokeOpacity: 0.5,
      strokeDasharray: 'none',
      strokeWidth: 1.75,
      dotColor: '#38BDF8',
    };
  };

  const responseLinkStroke =
    action === 'MITIGATED'
      ? '#FB7185'
      : action === 'DROPPED'
      ? '#FBBF24'
      : latestAnalysis
      ? '#34D399'
      : '#4F8CFF';

  const yCoords = [32, 96, 160];

  return (
    <div className="space-y-6">
      {/* Header & Voting Indicator */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-[#F1F5F9] tracking-tight flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-[#4F8CFF]" />
            <span>Security Agent Monitoring &amp; Voting Status</span>
            <HelpTooltip topic="simulatedAgentFailure" />
          </h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            Three independent Random Forest classifiers operating with 2-of-3 consensus voting. Toggle availability to test fail-safe voting.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {onlineCount >= 2 ? (
            <span className="inline-flex items-center gap-2 text-xs font-medium px-3 py-1.5 rounded-lg bg-[#34D399]/10 text-[#34D399] border border-[#34D399]/25">
              <span className="w-1.5 h-1.5 rounded-full bg-[#34D399]" />
              Voting Ready ({onlineCount} of 3 Online)
            </span>
          ) : (
            <span className="inline-flex items-center gap-2 text-xs font-medium px-3 py-1.5 rounded-lg bg-[#FBBF24]/10 text-[#FBBF24] border border-[#FBBF24]/30">
              <AlertTriangle className="w-3.5 h-3.5 text-[#FBBF24]" />
              Insufficient Agents ({onlineCount} of 3 Online)
            </span>
          )}
        </div>
      </div>

      {/* Warning When < 2 Agents Are Online */}
      {onlineCount < 2 && (
        <div className="p-4 rounded-xl bg-[#FBBF24]/[0.08] border border-[#FBBF24]/30 text-[#F1F5F9] flex items-start gap-3.5">
          <AlertTriangle className="w-5 h-5 text-[#FBBF24] shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-[#FBBF24]">
              Fail-Safe Active: Insufficient Agents Online ({onlineCount} of 3 Online)
            </h3>
            <p className="text-xs text-[#94A3B8] leading-relaxed">
              The 2-of-3 consensus rule requires at least two active agents to confirm a threat. With fewer than two agents online, automatic threat response is suspended and traffic defaults to fail-safe handling.
            </p>
          </div>
        </div>
      )}

      {/* Interactive Logical Network Topology */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] pb-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <Network className="w-4 h-4 text-[#A5B4FC]" />
            <h3 className="text-sm font-semibold text-[#F3F4F6]">
              Consensus Network Topology
            </h3>
            <HelpTooltip topic="consensusVoting" />
            <span className="text-xs text-[#71717A] hidden sm:inline ml-1">
              • Single-Process Simulation
            </span>
          </div>

          <div className="text-xs text-[#94A3B8]">
            {latestAnalysis ? (
              <span>
                Active Evaluation:{' '}
                <code className="font-mono text-[#F1F5F9]">{latestAnalysis.sample_id}</code>{' '}
                (<code className="font-mono text-[#38BDF8]">{latestAnalysis.source_id}</code>)
              </span>
            ) : (
              <span>Idle — Analyze a sample or toggle an agent node</span>
            )}
          </div>
        </div>

        {/* Topology Canvas */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 lg:gap-0 items-center pt-1">
          {/* Column 1: Three Simulated Agent Nodes */}
          <div className="lg:col-span-4 space-y-2.5">
            {agents.map((ag, idx) => {
              const pred = predictionsMap[ag.agent_id];
              const isOnline = ag.is_online;
              const isToggling = togglingAgentId === ag.agent_id;
              const hasVote =
                isOnline &&
                !wasPreBlocked &&
                pred &&
                pred.prediction !== null &&
                pred.prediction !== undefined;
              const isMal = hasVote && pred.prediction === 1;
              const probText =
                hasVote && pred.malicious_probability !== undefined
                  ? `${(Number(pred.malicious_probability) * 100).toFixed(1)}%`
                  : null;
              const spec = MODEL_SPECS[ag.model_key] || { name: ag.model_key };

              let nodeStyle = 'bg-[#0E1420] border-white/[0.08]';
              let statusLabel = 'Online • Standby';
              let statusColor = 'text-[#38BDF8]';

              if (!isOnline) {
                nodeStyle = 'bg-[#0E1420]/70 border-[#FBBF24]/30 opacity-85';
                statusLabel = 'Simulated Offline';
                statusColor = 'text-[#FBBF24]';
              } else if (wasPreBlocked) {
                nodeStyle = 'bg-[#0E1420] border-[#FBBF24]/30';
                statusLabel = 'Previously Blocked';
                statusColor = 'text-[#FBBF24]';
              } else if (hasVote) {
                if (isMal) {
                  nodeStyle = 'bg-[#FB7185]/[0.08] border-[#FB7185]/35';
                  statusLabel = `Threat (1)${probText ? ` • ${probText}` : ''}`;
                  statusColor = 'text-[#FB7185]';
                } else {
                  nodeStyle = 'bg-[#34D399]/[0.08] border-[#34D399]/35';
                  statusLabel = `Normal (0)${probText ? ` • ${probText}` : ''}`;
                  statusColor = 'text-[#34D399]';
                }
              }

              return (
                <div
                  key={ag.agent_id}
                  className={`px-3.5 py-2.5 rounded-xl border flex items-center justify-between gap-3 transition-all duration-200 ${nodeStyle}`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span
                      className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                        !isOnline
                          ? 'bg-[#FBBF24]'
                          : hasVote
                          ? isMal
                            ? 'bg-[#FB7185]'
                            : 'bg-[#34D399]'
                          : 'bg-[#34D399]'
                      }`}
                    />
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs font-semibold text-[#F1F5F9]">
                          Agent {idx + 1}
                        </span>
                        <span className="text-[11px] text-[#94A3B8]">
                          ({spec.name})
                        </span>
                      </div>
                      <span className={`text-xs font-medium block truncate ${statusColor}`}>
                        {statusLabel}
                      </span>
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={isToggling}
                    onClick={() => onToggleAgent(ag.agent_id, !isOnline)}
                    title={isOnline ? 'Toggle agent offline' : 'Restore agent online'}
                    className={`px-2 py-1 rounded-md text-[11px] font-medium border transition-colors cursor-pointer shrink-0 ${
                      isOnline
                        ? 'bg-[#151C2B] hover:bg-[#FB7185]/15 text-[#94A3B8] hover:text-[#FB7185] border-white/[0.07]'
                        : 'bg-[#34D399]/15 hover:bg-[#34D399]/25 text-[#34D399] border-[#34D399]/30'
                    }`}
                  >
                    {isToggling ? '...' : isOnline ? 'Online' : 'Offline'}
                  </button>
                </div>
              );
            })}
          </div>

          {/* Column 2: SVG Connections from 3 Agents to Majority Voting Engine */}
          <div className="hidden lg:flex lg:col-span-2 items-center justify-center">
            <svg
              viewBox="0 0 120 192"
              className="w-full h-48 overflow-visible"
              aria-hidden="true"
            >
              {agents.map((ag, idx) => {
                const yStart = yCoords[idx] ?? 96;
                const link = getAgentLinkProps(ag);
                const pathD = `M 2 ${yStart} C 60 ${yStart}, 60 96, 118 96`;
                return (
                  <g key={ag.agent_id}>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={link.stroke}
                      strokeOpacity={link.strokeOpacity}
                      strokeWidth={link.strokeWidth}
                      strokeDasharray={link.strokeDasharray}
                      className="transition-all duration-200"
                    />
                    {link.dotColor && (
                      <circle
                        cx="60"
                        cy={(yStart + 96) / 2}
                        r="3.2"
                        fill={link.dotColor}
                        className="transition-all duration-200"
                      />
                    )}
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Column 3: Central Majority-Voting Engine Node */}
          <div className="lg:col-span-3 p-4 rounded-xl bg-[#0E1420] border border-[#4F8CFF]/35 space-y-2.5 text-center shadow-sm">
            <div className="inline-flex items-center justify-center gap-1.5 px-2.5 py-1 rounded-md bg-[#4F8CFF]/15 text-[#38BDF8] text-xs font-medium">
              <GitMerge className="w-3.5 h-3.5 shrink-0" />
              <span>Majority-Voting Engine</span>
            </div>

            <div>
              <div className="text-xs text-[#94A3B8]">
                Voting Status: <strong className="text-[#F1F5F9]">{onlineCount} of 3 Active</strong> (2 Required)
              </div>
              <div className="text-sm font-semibold text-[#F1F5F9] mt-1">
                {!latestAnalysis
                  ? 'Awaiting Agent Votes'
                  : wasPreBlocked
                  ? 'Previously Blocked'
                  : `${maliciousVotes} of ${onlineVoted} Threat Votes`}
              </div>
            </div>

            <div className="pt-1">
              <span
                className={`inline-block text-xs font-semibold px-3 py-1 rounded-lg border ${
                  !latestAnalysis
                    ? 'bg-[#151C2B] text-[#94A3B8] border-white/[0.07]'
                    : wasPreBlocked
                    ? 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30'
                    : consensusDecision === 'MALICIOUS'
                    ? 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/35'
                    : consensusDecision === 'NORMAL'
                    ? 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/35'
                    : 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30'
                }`}
              >
                {readableConsensus}
              </span>
            </div>
          </div>

          {/* Column 4: SVG Connection from Voting Engine to Simulated Response */}
          <div className="hidden lg:flex lg:col-span-1 items-center justify-center">
            <svg
              viewBox="0 0 64 40"
              className="w-full h-10 overflow-visible"
              aria-hidden="true"
            >
              <line
                x1="2"
                y1="20"
                x2="56"
                y2="20"
                stroke={responseLinkStroke}
                strokeOpacity={latestAnalysis ? 0.85 : 0.45}
                strokeWidth="2.25"
                className="transition-all duration-200"
              />
              <polygon
                points="54,15 62,20 54,25"
                fill={responseLinkStroke}
                fillOpacity={latestAnalysis ? 0.9 : 0.5}
              />
            </svg>
          </div>

          {/* Column 5: Virtual Response Node */}
          <div
            className={`lg:col-span-2 p-4 rounded-xl border text-center space-y-2 transition-all duration-200 ${
              action === 'MITIGATED'
                ? 'bg-[#FB7185]/10 border-[#FB7185]/35'
                : action === 'DROPPED'
                ? 'bg-[#FBBF24]/10 border-[#FBBF24]/35'
                : latestAnalysis
                ? 'bg-[#34D399]/10 border-[#34D399]/35'
                : 'bg-[#0E1420] border-white/[0.08]'
            }`}
          >
            <div className="inline-flex items-center justify-center gap-1.5 text-xs font-medium text-[#94A3B8]">
              <ShieldBan className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
              <span>Virtual Response</span>
            </div>

            <div
              className={`text-sm font-semibold ${
                action === 'MITIGATED'
                  ? 'text-[#FB7185]'
                  : action === 'DROPPED'
                  ? 'text-[#FBBF24]'
                  : latestAnalysis
                  ? 'text-[#34D399]'
                  : 'text-[#F1F5F9]'
              }`}
            >
              {readableAction}
            </div>

            <div className="text-[11px] text-[#94A3B8] truncate">
              {latestAnalysis ? (
                <span className="font-mono text-[#F1F5F9]">{latestAnalysis.source_id}</span>
              ) : (
                'No active target'
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Three Security Agent Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5 items-stretch">
        {agents.map((agent, idx) => {
          const isOnline = agent.is_online;
          const isToggling = togglingAgentId === agent.agent_id;
          const predObj = predictionsMap[agent.agent_id];
          const hasPrediction =
            isOnline &&
            !wasPreBlocked &&
            predObj &&
            predObj.prediction !== null &&
            predObj.prediction !== undefined;
          const isMalicious = hasPrediction && predObj.prediction === 1;
          const probPct = hasPrediction
            ? (Number(predObj.malicious_probability) * 100).toFixed(2)
            : null;
          const spec = MODEL_SPECS[agent.model_key] || {
            name: agent.model_key,
            seed: '—',
            subsample: '—',
          };

          const accentBorder = !isOnline
            ? 'border-[#FBBF24]/25'
            : hasPrediction
            ? isMalicious
              ? 'border-[#FB7185]/30'
              : 'border-[#34D399]/30'
            : 'border-white/[0.07]';

          return (
            <div
              key={agent.agent_id}
              className={`soc-card soc-card-hover ${accentBorder} p-5 flex flex-col justify-between`}
            >
              <div>
                {/* Card Top Header */}
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <span className="text-xs font-semibold text-[#F3F4F6]">
                        Agent {idx + 1}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1.5 text-xs font-medium px-2 py-0.5 rounded-md border ${
                          isOnline
                            ? 'bg-[#34D399]/10 text-[#34D399] border-[#34D399]/25'
                            : 'bg-[#FBBF24]/10 text-[#FBBF24] border-[#FBBF24]/25'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            isOnline ? 'bg-[#34D399]' : 'bg-[#FBBF24]'
                          }`}
                        />
                        {isOnline ? 'Online' : 'Offline'}
                      </span>
                    </div>
                    <h3 className="text-base font-semibold text-[#F3F4F6] mt-2.5">
                      Random Forest — {spec.name}
                    </h3>
                    <p className="text-xs text-[#71717A] mt-0.5">
                      Binary Threat Classifier
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => onToggleAgent(agent.agent_id, !isOnline)}
                    disabled={isToggling}
                    title={isOnline ? 'Simulate Agent Offline Failure' : 'Restore Agent Online'}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all duration-150 disabled:opacity-50 shrink-0 cursor-pointer ${
                      isOnline
                        ? 'bg-[#0E1420] hover:bg-[#FB7185]/15 text-[#F1F5F9] hover:text-[#FB7185] border-white/[0.08] hover:border-[#FB7185]/35'
                        : 'bg-[#34D399]/15 hover:bg-[#34D399]/25 text-[#34D399] border-[#34D399]/35'
                    }`}
                  >
                    <Power className="w-3.5 h-3.5" />
                    <span>{isToggling ? 'Updating...' : isOnline ? 'Set Offline' : 'Restore'}</span>
                  </button>
                </div>

                {/* Prediction Status Body */}
                <div className="mt-4 p-4 rounded-xl bg-[#0E1420] border border-white/[0.06] min-h-[96px] flex flex-col justify-center">
                  {!isOnline ? (
                    <div className="flex items-center gap-3 text-[#FBBF24]">
                      <WifiOff className="w-4 h-4 text-[#FBBF24] shrink-0" />
                      <div>
                        <p className="text-xs font-semibold">Agent Simulated Offline</p>
                        <p className="text-xs text-[#94A3B8] mt-0.5">
                          Excluded from inference and consensus voting.
                        </p>
                      </div>
                    </div>
                  ) : wasPreBlocked ? (
                    <div className="space-y-1">
                      <p className="text-xs font-semibold text-[#FBBF24]">
                        Analysis Skipped — Source Already Blocked
                      </p>
                      <p className="text-xs text-[#94A3B8] leading-relaxed">
                        Traffic was dropped by the active blocklist prior to model inference.
                      </p>
                    </div>
                  ) : hasPrediction ? (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs text-[#94A3B8] font-medium">
                          Latest Verdict
                        </span>
                        <span
                          className={`inline-flex items-center gap-1.5 text-xs font-semibold px-2.5 py-0.5 rounded-md border ${
                            isMalicious
                              ? 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30'
                              : 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30'
                          }`}
                        >
                          {isMalicious ? (
                            <ShieldAlert className="w-3.5 h-3.5 text-[#FB7185]" />
                          ) : (
                            <ShieldCheck className="w-3.5 h-3.5 text-[#34D399]" />
                          )}
                          {isMalicious ? 'Threat (Vote: 1)' : 'Normal (Vote: 0)'}
                        </span>
                      </div>

                      <div>
                        <div className="flex items-center justify-between text-xs mb-1.5">
                          <span className="text-[#94A3B8]">Threat Probability</span>
                          <span className="font-medium text-[#F1F5F9]">
                            {probPct}%
                          </span>
                        </div>
                        <div className="w-full h-1.5 rounded-full bg-[#1B2636] overflow-hidden">
                          <div
                            className={`h-full rounded-full transition-all duration-300 ${
                              Number(probPct) >= 50 ? 'bg-[#FB7185]' : 'bg-[#34D399]'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(2, Number(probPct)))}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="text-center space-y-1">
                      <p className="text-xs text-[#F1F5F9] font-medium">
                        Ready for Traffic Evaluation
                      </p>
                      <p className="text-xs text-[#94A3B8]">
                        Analyze a sample to view this classifier&apos;s vote
                      </p>
                    </div>
                  )}
                </div>
              </div>

              {/* Expandable Technical Details & Latency */}
              <div className="mt-4 pt-3 border-t border-white/[0.06]">
                <div className="flex items-center justify-between text-xs text-[#94A3B8] mb-1.5">
                  <code className="font-mono text-[#94A3B8]">{agent.agent_id}</code>
                  <span className="inline-flex items-center gap-1">
                    <Clock className="w-3 h-3 text-[#94A3B8]" />
                    {hasPrediction && predObj.processing_time_ms !== undefined
                      ? `${Number(predObj.processing_time_ms).toFixed(2)} ms`
                      : '— ms'}
                  </span>
                </div>

                <details className="group">
                  <summary className="flex items-center justify-between cursor-pointer text-xs text-[#94A3B8] hover:text-[#F1F5F9] select-none py-0.5 transition-colors duration-150">
                    <span>Technical Details</span>
                    <span className="text-[10px] text-[#94A3B8] group-open:rotate-180 transition-transform">
                      ▼
                    </span>
                  </summary>
                  <div className="mt-2 space-y-1.5 text-xs bg-[#0E1420] p-3 rounded-lg border border-white/[0.06]">
                    <div className="flex justify-between">
                      <span className="text-[#94A3B8]">Random Seed:</span>
                      <span className="text-[#F1F5F9]">{spec.seed}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-[#94A3B8]">Subsample Seed:</span>
                      <span className="text-[#F1F5F9]">{spec.subsample}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-[#94A3B8]">Model Artifact:</span>
                      <code className="font-mono text-[#38BDF8]">{agent.model_key}.joblib</code>
                    </div>
                    {latestAnalysis && (
                      <>
                        <div className="flex justify-between pt-1 border-t border-white/[0.05]">
                          <span className="text-[#94A3B8]">Raw Consensus Code:</span>
                          <code className="font-mono text-[#F1F5F9]">{consensusDecision || '—'}</code>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-[#94A3B8]">Raw Action Code:</span>
                          <code className="font-mono text-[#F1F5F9]">{action || '—'}</code>
                        </div>
                      </>
                    )}
                  </div>
                </details>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
