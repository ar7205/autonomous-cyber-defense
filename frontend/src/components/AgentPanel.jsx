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
  Activity,
  ArrowDown,
  Info,
} from 'lucide-react';
import HelpTooltip from './HelpTooltip.jsx';

const MODEL_SPECS = {
  model_a: { name: 'Model A', seed: 101, subsample: 42 },
  model_b: { name: 'Model B', seed: 202, subsample: 101 },
  model_c: { name: 'Model C', seed: 303, subsample: 202 },
};

function formatConsensusDecision(code, wasPreBlocked) {
  if (wasPreBlocked || code === 'SKIPPED_ALREADY_BLOCKED') return 'Voting skipped';
  if (code === 'MALICIOUS') return 'Threat detected';
  if (code === 'NORMAL') return 'Normal traffic';
  if (code === 'INSUFFICIENT_AGENTS') return 'Fail-safe mode';
  return code || 'Awaiting votes';
}

function formatActionStatus(action, isFailSafe) {
  if (isFailSafe) return 'Fail-safe · Permitted';
  if (action === 'DROPPED') return 'Already blocked';
  if (action === 'MITIGATED') return 'Source virtually blocked';
  if (action === 'PERMITTED') return 'Permitted';
  return action || 'Awaiting verdict';
}

function formatTimestamp(ts) {
  if (!ts) return null;
  try {
    return new Date(ts).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return null;
  }
}

function buildWorkflowSummary({
  latestAnalysis,
  wasPreBlocked,
  isFailSafe,
  maliciousVotes,
  normalVotes,
  onlineVoted,
  consensusDecision,
  action,
}) {
  if (!latestAnalysis) return null;

  if (wasPreBlocked || action === 'DROPPED') {
    return `Source ${latestAnalysis.source_id} is already in the virtual blocklist. Model inference and consensus voting were skipped; traffic was dropped.`;
  }

  if (isFailSafe) {
    return `Fail-safe mode: fewer than 2 agents available (${onlineVoted} of 3 active). Automatic blocking is paused and traffic is permitted.`;
  }

  const totalAgents = 3;
  if (consensusDecision === 'MALICIOUS') {
    return `${maliciousVotes} of ${totalAgents} agents marked this traffic as malicious. Consensus reached: threat detected. Response: source virtually blocked.`;
  }

  if (consensusDecision === 'NORMAL') {
    return `${normalVotes} of ${onlineVoted} active agents classified this traffic as normal (${maliciousVotes} malicious). Consensus reached: normal traffic. Response: traffic permitted.`;
  }

  return latestAnalysis.consensus?.reason || null;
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
    latestAnalysis?.consensus_decision === 'SKIPPED_ALREADY_BLOCKED' ||
    latestAnalysis?.action === 'DROPPED';
  const consensusDecision = latestAnalysis?.consensus_decision;
  const isFailSafe =
    !wasPreBlocked &&
    (consensusDecision === 'INSUFFICIENT_AGENTS' ||
      latestAnalysis?.consensus_status === 'FAIL_SAFE');
  const action = latestAnalysis?.action;
  const maliciousVotes = latestAnalysis?.malicious_votes ?? 0;
  const normalVotes = latestAnalysis?.normal_votes ?? 0;
  const onlineVoted = latestAnalysis?.online_agents ?? onlineCount;
  const attackFamily = latestAnalysis?.attack_family?.predicted_family || null;
  const trafficMeta = latestAnalysis?.traffic_metadata || null;
  const formattedTime = formatTimestamp(latestAnalysis?.timestamp);
  const analysisKey = latestAnalysis
    ? `${latestAnalysis.incident_id || latestAnalysis.sample_id}-${latestAnalysis.timestamp || ''}`
    : 'empty';

  const readableConsensus = formatConsensusDecision(consensusDecision, wasPreBlocked);
  const readableAction = formatActionStatus(action, isFailSafe);
  const workflowSummary = buildWorkflowSummary({
    latestAnalysis,
    wasPreBlocked,
    isFailSafe,
    maliciousVotes,
    normalVotes,
    onlineVoted,
    consensusDecision,
    action,
  });

  // Resolve each agent's visual state strictly from real backend data
  const getAgentFlowState = (ag) => {
    const pred = predictionsMap[ag.agent_id];
    const isCurrentlyOnline = ag.is_online;
    const wasOfflineAtRun =
      Boolean(latestAnalysis) && !wasPreBlocked && pred && pred.is_online === false;
    const isOffline = !isCurrentlyOnline || wasOfflineAtRun;
    const hasVote =
      !isOffline &&
      !wasPreBlocked &&
      pred &&
      pred.prediction !== null &&
      pred.prediction !== undefined;
    const isMal = hasVote && pred.prediction === 1;
    const probText =
      hasVote && pred.malicious_probability !== undefined
        ? `${(Number(pred.malicious_probability) * 100).toFixed(1)}%`
        : null;

    if (wasPreBlocked) {
      return {
        state: 'skipped',
        label: 'Inference skipped',
        nodeClass: 'bg-[#0E1420]/70 border-[#FBBF24]/25 opacity-80',
        dotClass: 'bg-[#FBBF24]',
        textClass: 'text-[#FBBF24]',
        stroke: '#FBBF24',
        strokeOpacity: 0.35,
        dashed: true,
        animated: false,
      };
    }

    if (isOffline) {
      return {
        state: 'offline',
        label: 'Offline',
        nodeClass: 'bg-[#0E1420]/60 border-white/[0.08] opacity-70',
        dotClass: 'bg-[#71717A]',
        textClass: 'text-[#94A3B8]',
        stroke: '#71717A',
        strokeOpacity: 0.35,
        dashed: true,
        animated: false,
      };
    }

    if (hasVote) {
      if (isMal) {
        return {
          state: 'malicious',
          label: `Threat${probText ? ` · ${probText}` : ''}`,
          nodeClass: 'bg-[#FB7185]/10 border-[#FB7185]/35',
          dotClass: 'bg-[#FB7185]',
          textClass: 'text-[#FB7185]',
          stroke: '#FB7185',
          strokeOpacity: 0.85,
          dashed: false,
          animated: true,
        };
      }
      return {
        state: 'normal',
        label: `Normal${probText ? ` · ${probText}` : ''}`,
        nodeClass: 'bg-[#34D399]/10 border-[#34D399]/35',
        dotClass: 'bg-[#34D399]',
        textClass: 'text-[#34D399]',
        stroke: '#34D399',
        strokeOpacity: 0.85,
        dashed: false,
        animated: true,
      };
    }

    return {
      state: 'standby',
      label: 'Online · Ready',
      nodeClass: 'bg-[#0E1420] border-white/[0.08]',
      dotClass: 'bg-[#34D399]',
      textClass: 'text-[#94A3B8]',
      stroke: '#64748B',
      strokeOpacity: 0.45,
      dashed: false,
      animated: false,
    };
  };

  const responseTone = wasPreBlocked || isFailSafe
    ? 'warning'
    : action === 'MITIGATED'
    ? 'danger'
    : 'success';

  const responseLinkStroke =
    responseTone === 'danger'
      ? '#FB7185'
      : responseTone === 'warning'
      ? '#FBBF24'
      : '#34D399';

  const yCoords = [34, 108, 182];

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

      {/* Network Traffic Visualization (Reuses & Extends Consensus Topology) */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] pb-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <Network className="w-4 h-4 text-[#A5B4FC]" />
            <h3 className="text-sm font-semibold text-[#F1F5F9]">
              Network Traffic Visualization
            </h3>
            <HelpTooltip topic="consensusVoting" />
            <span className="text-xs text-[#94A3B8] hidden sm:inline">
              • Single-Process Pipeline
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs text-[#94A3B8]">
            {latestAnalysis ? (
              <>
                <span>
                  Sample:{' '}
                  <code className="font-mono text-[#F1F5F9]">{latestAnalysis.sample_id}</code>
                </span>
                {formattedTime && (
                  <span className="inline-flex items-center gap-1 text-[#94A3B8]">
                    <Clock className="w-3 h-3" />
                    {formattedTime}
                  </span>
                )}
              </>
            ) : (
              <span>No analysis yet • {onlineCount} of 3 agents online</span>
            )}
          </div>
        </div>

        {!latestAnalysis ? (
          <div className="soc-empty-state px-6 py-10 text-center space-y-3">
            <div className="inline-flex flex-wrap items-center justify-center gap-2 text-xs text-[#94A3B8]">
              <span className="px-2.5 py-1 rounded-lg bg-[#0E1420] border border-white/[0.08]">
                Traffic record
              </span>
              <span aria-hidden="true">→</span>
              <span className="px-2.5 py-1 rounded-lg bg-[#0E1420] border border-white/[0.08]">
                3 ML Agents
              </span>
              <span aria-hidden="true">→</span>
              <span className="px-2.5 py-1 rounded-lg bg-[#0E1420] border border-white/[0.08]">
                Consensus
              </span>
              <span aria-hidden="true">→</span>
              <span className="px-2.5 py-1 rounded-lg bg-[#0E1420] border border-white/[0.08]">
                Response
              </span>
            </div>
            <p className="text-sm font-medium text-[#F1F5F9]">
              No traffic analysis yet. Run an analysis to see the workflow.
            </p>
            <p className="text-xs text-[#94A3B8] max-w-md mx-auto">
              Evaluate a sample from Traffic Analysis or run an Attack Replay to trace how the three Random Forest agents reach consensus.
            </p>
          </div>
        ) : (
          <div key={analysisKey} className="space-y-4 soc-node-refresh">
            {/* 4-Stage Pipeline Flow */}
            <div className="flex flex-col lg:flex-row items-stretch lg:items-center gap-2 lg:gap-0 pt-1">
              {/* Stage 1: Input Traffic Record */}
              <div
                className={`lg:w-[21%] lg:min-w-[180px] p-3.5 rounded-xl border transition-all duration-200 space-y-2 ${
                  wasPreBlocked
                    ? 'bg-[#FBBF24]/10 border-[#FBBF24]/35'
                    : 'bg-[#0E1420] border-white/[0.08]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#94A3B8]">
                    <Activity className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
                    <span>Traffic record</span>
                  </span>
                  {wasPreBlocked && (
                    <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-[#FBBF24]/15 text-[#FBBF24] border border-[#FBBF24]/30">
                      Blocked
                    </span>
                  )}
                </div>

                <div className="space-y-1 min-w-0">
                  <div
                    className="text-xs font-mono font-semibold text-[#F1F5F9] truncate"
                    title={latestAnalysis.sample_id}
                  >
                    {latestAnalysis.sample_id}
                  </div>
                  <div
                    className="text-[11px] font-mono text-[#38BDF8] truncate"
                    title={latestAnalysis.source_id}
                  >
                    {latestAnalysis.source_id}
                  </div>
                </div>

                <div className="pt-1.5 border-t border-white/[0.06] flex flex-wrap items-center gap-1.5 text-[11px]">
                  {trafficMeta?.protocol_type && (
                    <span className="px-1.5 py-0.5 rounded bg-[#151C2B] text-[#94A3B8] border border-white/[0.06] uppercase">
                      {trafficMeta.protocol_type}
                      {trafficMeta.service ? ` · ${trafficMeta.service}` : ''}
                    </span>
                  )}
                  {attackFamily && !wasPreBlocked && (
                    <span
                      className={`px-1.5 py-0.5 rounded font-medium border ${
                        attackFamily === 'Normal'
                          ? 'bg-[#34D399]/10 text-[#34D399] border-[#34D399]/25'
                          : 'bg-[#FB7185]/10 text-[#FB7185] border-[#FB7185]/25'
                      }`}
                    >
                      {attackFamily}
                    </span>
                  )}
                </div>
              </div>

              {/* Mobile Connector 1 */}
              <div className="flex lg:hidden justify-center py-0.5 text-[#94A3B8]" aria-hidden="true">
                <ArrowDown className="w-4 h-4" />
              </div>

              {/* Desktop Connector 1: Traffic Record -> 3 ML Agents */}
              <div className="hidden lg:flex lg:w-[5.5%] lg:min-w-[38px] items-center justify-center">
                <svg
                  viewBox="0 0 60 216"
                  className="w-full h-[216px] overflow-visible"
                  aria-hidden="true"
                >
                  {agents.map((ag, idx) => {
                    const yEnd = yCoords[idx] ?? 108;
                    const flow = getAgentFlowState(ag);
                    const pathD = `M 2 108 C 30 108, 30 ${yEnd}, 58 ${yEnd}`;
                    const baseStroke = flow.state === 'offline' || flow.state === 'skipped'
                      ? flow.stroke
                      : '#4F8CFF';
                    return (
                      <g key={`in-${ag.agent_id}`}>
                        <path
                          d={pathD}
                          fill="none"
                          stroke={baseStroke}
                          strokeOpacity={flow.dashed ? 0.35 : 0.45}
                          strokeWidth={flow.dashed ? 1.5 : 2}
                          strokeDasharray={flow.dashed ? '4 4' : 'none'}
                          className="transition-all duration-200"
                        />
                        {flow.animated && (
                          <path
                            d={pathD}
                            fill="none"
                            stroke={baseStroke}
                            strokeOpacity={0.9}
                            strokeWidth={2}
                            className="soc-flow-animated"
                          />
                        )}
                      </g>
                    );
                  })}
                </svg>
              </div>

              {/* Stage 2: Three ML Agent Nodes */}
              <div className="lg:w-[27%] lg:min-w-[215px] space-y-2.5">
                {agents.map((ag, idx) => {
                  const flow = getAgentFlowState(ag);
                  const isCurrentlyOnline = ag.is_online;
                  const isToggling = togglingAgentId === ag.agent_id;
                  const spec = MODEL_SPECS[ag.model_key] || { name: ag.model_key };

                  return (
                    <div
                      key={ag.agent_id}
                      className={`px-3 py-2.5 rounded-xl border flex items-center justify-between gap-2.5 transition-all duration-200 ${flow.nodeClass}`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 transition-colors duration-200 ${flow.dotClass}`}
                        />
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="text-xs font-semibold text-[#F1F5F9]">
                              Agent {idx + 1}
                            </span>
                            <span className="text-[11px] text-[#94A3B8]">
                              {spec.name}
                            </span>
                          </div>
                          <span className={`text-xs font-medium block truncate ${flow.textClass}`}>
                            {flow.label}
                          </span>
                        </div>
                      </div>

                      <button
                        type="button"
                        disabled={isToggling}
                        onClick={() => onToggleAgent(ag.agent_id, !isCurrentlyOnline)}
                        title={isCurrentlyOnline ? 'Toggle agent offline' : 'Restore agent online'}
                        className={`px-2 py-1 rounded-md text-[11px] font-medium border transition-colors duration-150 cursor-pointer shrink-0 ${
                          isCurrentlyOnline
                            ? 'bg-[#151C2B] hover:bg-[#FB7185]/15 text-[#94A3B8] hover:text-[#FB7185] border-white/[0.08]'
                            : 'bg-[#34D399]/15 hover:bg-[#34D399]/25 text-[#34D399] border-[#34D399]/30'
                        }`}
                      >
                        {isToggling ? '...' : isCurrentlyOnline ? 'Online' : 'Offline'}
                      </button>
                    </div>
                  );
                })}
              </div>

              {/* Mobile Connector 2 */}
              <div className="flex lg:hidden justify-center py-0.5 text-[#94A3B8]" aria-hidden="true">
                <ArrowDown className="w-4 h-4" />
              </div>

              {/* Desktop Connector 2: 3 ML Agents -> Consensus Engine */}
              <div className="hidden lg:flex lg:w-[5.5%] lg:min-w-[38px] items-center justify-center">
                <svg
                  viewBox="0 0 60 216"
                  className="w-full h-[216px] overflow-visible"
                  aria-hidden="true"
                >
                  {agents.map((ag, idx) => {
                    const yStart = yCoords[idx] ?? 108;
                    const flow = getAgentFlowState(ag);
                    const pathD = `M 2 ${yStart} C 30 ${yStart}, 30 108, 58 108`;
                    return (
                      <g key={`out-${ag.agent_id}`}>
                        <path
                          d={pathD}
                          fill="none"
                          stroke={flow.stroke}
                          strokeOpacity={flow.dashed ? 0.35 : 0.45}
                          strokeWidth={flow.dashed ? 1.5 : 2}
                          strokeDasharray={flow.dashed ? '4 4' : 'none'}
                          className="transition-all duration-200"
                        />
                        {flow.animated && (
                          <path
                            d={pathD}
                            fill="none"
                            stroke={flow.stroke}
                            strokeOpacity={0.95}
                            strokeWidth={2.25}
                            className="soc-flow-animated"
                          />
                        )}
                      </g>
                    );
                  })}
                </svg>
              </div>

              {/* Stage 3: Consensus Engine */}
              <div
                className={`lg:w-[20%] lg:min-w-[175px] p-3.5 rounded-xl border text-center space-y-2.5 transition-all duration-200 ${
                  wasPreBlocked || isFailSafe
                    ? 'bg-[#FBBF24]/10 border-[#FBBF24]/35'
                    : consensusDecision === 'MALICIOUS'
                    ? 'bg-[#FB7185]/10 border-[#FB7185]/35'
                    : 'bg-[#0E1420] border-[#4F8CFF]/35'
                }`}
              >
                <div className="inline-flex items-center justify-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#94A3B8]">
                  <GitMerge className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
                  <span>Consensus</span>
                </div>

                {wasPreBlocked ? (
                  <div className="space-y-1 py-1">
                    <div className="text-xs font-semibold text-[#FBBF24]">
                      Skipped
                    </div>
                    <div className="text-[11px] text-[#94A3B8]">
                      Matched blocklist first
                    </div>
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    <div className="grid grid-cols-2 gap-1.5 text-xs">
                      <div className="px-2 py-1.5 rounded-lg bg-[#151C2B] border border-white/[0.06]">
                        <div className="text-[10px] text-[#94A3B8]">Malicious</div>
                        <div className="font-semibold text-[#FB7185] font-mono">
                          {maliciousVotes}
                        </div>
                      </div>
                      <div className="px-2 py-1.5 rounded-lg bg-[#151C2B] border border-white/[0.06]">
                        <div className="text-[10px] text-[#94A3B8]">Normal</div>
                        <div className="font-semibold text-[#34D399] font-mono">
                          {normalVotes}
                        </div>
                      </div>
                    </div>
                    <div className="text-[11px] text-[#94A3B8]">
                      {onlineVoted} of 3 active · 2 required
                    </div>
                  </div>
                )}

                <div>
                  <span
                    className={`inline-block text-xs font-semibold px-2.5 py-1 rounded-lg border ${
                      wasPreBlocked || isFailSafe
                        ? 'bg-[#FBBF24]/15 text-[#FBBF24] border-[#FBBF24]/30'
                        : consensusDecision === 'MALICIOUS'
                        ? 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/35'
                        : 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/35'
                    }`}
                  >
                    {readableConsensus}
                  </span>
                </div>
              </div>

              {/* Mobile Connector 3 */}
              <div className="flex lg:hidden justify-center py-0.5 text-[#94A3B8]" aria-hidden="true">
                <ArrowDown className="w-4 h-4" />
              </div>

              {/* Desktop Connector 3: Consensus -> Final Response */}
              <div className="hidden lg:flex lg:w-[4.5%] lg:min-w-[32px] items-center justify-center">
                <svg
                  viewBox="0 0 48 40"
                  className="w-full h-10 overflow-visible"
                  aria-hidden="true"
                >
                  <line
                    x1="2"
                    y1="20"
                    x2="38"
                    y2="20"
                    stroke={responseLinkStroke}
                    strokeOpacity={0.45}
                    strokeWidth="2"
                    strokeDasharray={wasPreBlocked ? '4 4' : 'none'}
                    className="transition-all duration-200"
                  />
                  {!wasPreBlocked && (
                    <line
                      x1="2"
                      y1="20"
                      x2="38"
                      y2="20"
                      stroke={responseLinkStroke}
                      strokeOpacity={0.95}
                      strokeWidth="2.25"
                      className="soc-flow-animated"
                    />
                  )}
                  <polygon
                    points="36,15 45,20 36,25"
                    fill={responseLinkStroke}
                    fillOpacity={0.9}
                  />
                </svg>
              </div>

              {/* Stage 4: Final Response */}
              <div
                className={`lg:w-[16.5%] lg:min-w-[155px] p-3.5 rounded-xl border text-center space-y-2 transition-all duration-200 ${
                  responseTone === 'danger'
                    ? 'bg-[#FB7185]/10 border-[#FB7185]/40'
                    : responseTone === 'warning'
                    ? 'bg-[#FBBF24]/10 border-[#FBBF24]/40'
                    : 'bg-[#34D399]/10 border-[#34D399]/40'
                }`}
              >
                <div className="inline-flex items-center justify-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#94A3B8]">
                  {responseTone === 'danger' ? (
                    <ShieldBan className="w-3.5 h-3.5 text-[#FB7185] shrink-0" />
                  ) : responseTone === 'warning' ? (
                    <AlertTriangle className="w-3.5 h-3.5 text-[#FBBF24] shrink-0" />
                  ) : (
                    <ShieldCheck className="w-3.5 h-3.5 text-[#34D399] shrink-0" />
                  )}
                  <span>Response</span>
                </div>

                <div
                  className={`text-sm font-semibold leading-snug ${
                    responseTone === 'danger'
                      ? 'text-[#FB7185]'
                      : responseTone === 'warning'
                      ? 'text-[#FBBF24]'
                      : 'text-[#34D399]'
                  }`}
                >
                  {readableAction}
                </div>

                <div
                  className="text-[11px] font-mono text-[#94A3B8] truncate"
                  title={latestAnalysis.source_id}
                >
                  {latestAnalysis.source_id}
                </div>
              </div>
            </div>

            {/* Concise Human-Readable Workflow Explanation */}
            {workflowSummary && (
              <div className="px-3.5 py-2.5 rounded-lg bg-[#0E1420] border border-white/[0.06] flex items-start gap-2.5 text-xs text-[#94A3B8]">
                <Info className="w-3.5 h-3.5 text-[#38BDF8] shrink-0 mt-0.5" />
                <p className="leading-relaxed">{workflowSummary}</p>
              </div>
            )}
          </div>
        )}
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
