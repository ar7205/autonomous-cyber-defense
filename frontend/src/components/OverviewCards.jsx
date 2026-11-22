import React from 'react';
import {
  Activity,
  ShieldAlert,
  ShieldBan,
  Cpu,
  Radio,
  PlayCircle,
  X,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Cell,
  ReferenceLine,
} from 'recharts';

function formatTime(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

export default function OverviewCards({
  sessionAnalyzedCount,
  sessionMaliciousCount,
  blockedCount,
  onlineAgentsCount,
  configuredAgentsCount = 3,
  sessionEvents = [],
  latestThreatAlert = null,
  onDismissAlert,
  onNavigate,
}) {
  const sessionNormalCount = Math.max(0, sessionAnalyzedCount - sessionMaliciousCount);

  const cards = [
    {
      title: 'Traffic Analyzed',
      value: sessionAnalyzedCount,
      status: 'Current session',
      dotColor: 'bg-[#A5B4FC]',
      icon: Activity,
      iconColor: 'text-[#A5B4FC]',
    },
    {
      title: 'Threats Detected',
      value: sessionMaliciousCount,
      status: sessionMaliciousCount > 0 ? 'Threats confirmed' : 'No threats',
      dotColor: sessionMaliciousCount > 0 ? 'bg-[#FB7185]' : 'bg-[#34D399]',
      icon: ShieldAlert,
      iconColor: sessionMaliciousCount > 0 ? 'text-[#FB7185]' : 'text-[#71717A]',
    },
    {
      title: 'Virtual Blocks',
      value: blockedCount,
      status: blockedCount > 0 ? 'Active isolation' : 'Blocklist clear',
      dotColor: blockedCount > 0 ? 'bg-[#FBBF24]' : 'bg-[#34D399]',
      icon: ShieldBan,
      iconColor: blockedCount > 0 ? 'text-[#FBBF24]' : 'text-[#71717A]',
    },
    {
      title: 'Agents Online',
      value: `${onlineAgentsCount} / ${configuredAgentsCount}`,
      status:
        onlineAgentsCount >= 2 ? 'Ready for Analysis' : 'Inactive (< 2 online)',
      dotColor:
        onlineAgentsCount === 3
          ? 'bg-[#34D399]'
          : onlineAgentsCount === 2
          ? 'bg-[#FBBF24]'
          : 'bg-[#FB7185]',
      icon: Cpu,
      iconColor:
        onlineAgentsCount < 2 ? 'text-[#FBBF24]' : 'text-[#A5B4FC]',
    },
  ];

  const chartEvents = sessionEvents.slice(-24).map((ev, index) => ({
    index: index + 1,
    label: ev.sample_id?.replace('sample-', '#') || `#${index + 1}`,
    sample_id: ev.sample_id,
    source_id: ev.source_id,
    decision: ev.consensus_decision,
    votes: Number(ev.malicious_votes ?? 0),
    online_agents: Number(ev.online_agents ?? 3),
    attack_family: ev.attack_family || 'Unspecified',
    action: ev.action || '—',
    time: formatTime(ev.timestamp),
  }));

  return (
    <section id="section-overview" className="scroll-mt-20 space-y-6">
      {/* Compact, Elegant Threat Alert Card */}
      {latestThreatAlert && (
        <div className="soc-card border-[#FB7185]/30 px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
              <div className="flex items-center gap-2.5">
                <span className="w-2 h-2 rounded-full bg-[#FB7185] animate-pulse" />
                <span className="text-sm font-semibold text-[#F3F4F6]">
                  Threat detected
                </span>
              </div>

              <div className="flex items-center gap-1.5 text-xs text-[#A1A1AA]">
                <span className="text-[#71717A]">Family:</span>
                <span className="font-medium text-[#FB7185]">
                  {latestThreatAlert.attack_family || 'Malicious'}
                </span>
              </div>

              <div className="flex items-center gap-1.5 text-xs text-[#A1A1AA]">
                <span className="text-[#71717A]">Response:</span>
                <span className="font-medium text-[#FBBF24]">
                  {latestThreatAlert.action === 'MITIGATED'
                    ? 'Source virtually blocked'
                    : latestThreatAlert.action === 'DROPPED'
                    ? 'Traffic Blocked'
                    : latestThreatAlert.action || 'Source virtually blocked'}
                </span>
              </div>

              <span className="text-xs text-[#71717A]">
                {formatTime(latestThreatAlert.timestamp)}
              </span>
            </div>

            <div className="flex items-center gap-3">
              {onDismissAlert && (
                <button
                  type="button"
                  onClick={onDismissAlert}
                  title="Dismiss alert"
                  className="p-1 rounded-lg text-[#71717A] hover:text-[#F3F4F6] hover:bg-[#20242B] transition-colors duration-150 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>

          <details className="group mt-2.5 pt-2.5 border-t border-white/[0.05] text-xs">
            <summary className="inline-flex items-center gap-1.5 text-[#71717A] hover:text-[#F3F4F6] cursor-pointer select-none transition-colors duration-150">
              <span>View details &amp; technical metadata</span>
              <span className="text-[10px] text-[#71717A] group-open:rotate-180 transition-transform">
                ▼
              </span>
            </summary>
            <div className="mt-2.5 space-y-2 text-[#F3F4F6]">
              <p className="leading-relaxed text-[#A1A1AA]">
                {latestThreatAlert.reason ||
                  `Threat confirmed by multi-agent consensus voting.`}
              </p>
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-[#A1A1AA]">
                <span>
                  Sample ID: <code className="font-mono text-[#F3F4F6]">{latestThreatAlert.sample_id}</code>
                </span>
                <span>
                  Source ID: <code className="font-mono text-[#A5B4FC]">{latestThreatAlert.source_id}</code>
                </span>
                <span>
                  Votes: <strong className="text-[#F3F4F6]">{latestThreatAlert.malicious_votes} of {latestThreatAlert.online_agents || 3}</strong>
                </span>
              </div>
            </div>
          </details>
        </div>
      )}

      {/* Four Minimal, Compact KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.title}
              className="soc-card soc-card-hover px-5 py-4 flex flex-col justify-between"
            >
              <div className="flex items-center justify-between">
                <span className="text-[13px] font-medium text-[#94A3B8]">
                  {card.title}
                </span>
                <Icon className={`w-4 h-4 ${card.iconColor}`} />
              </div>

              <div className="mt-3 flex items-baseline justify-between gap-2">
                <span className="text-2xl font-semibold tracking-tight text-[#F1F5F9]">
                  {card.value}
                </span>
                <span className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8]">
                  <span className={`w-1.5 h-1.5 rounded-full ${card.dotColor}`} />
                  {card.status}
                </span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Prominent, Clean Detection Activity Section */}
      <div className="soc-card p-6 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-[#F1F5F9] tracking-tight">
              Detection Activity
            </h3>
            <p className="text-xs text-[#94A3B8] mt-1">
              Real-time consensus voting across current session analyses
            </p>
          </div>

          {sessionEvents.length > 0 && (
            <div className="flex items-center gap-4 text-xs text-[#F1F5F9]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#FB7185]" />
                Malicious ({sessionMaliciousCount})
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#34D399]" />
                Normal ({sessionNormalCount})
              </span>
            </div>
          )}
        </div>

        {chartEvents.length === 0 ? (
          <div className="soc-empty-state py-7 px-4 text-center space-y-3">
            <div className="w-8 h-8 rounded-lg bg-[#20242B] border border-[#30343B] flex items-center justify-center mx-auto text-[#A5B4FC]">
              <Activity className="w-4 h-4" />
            </div>
            <div className="space-y-1 max-w-sm mx-auto">
              <h4 className="text-sm font-medium text-[#F3F4F6]">
                No activity yet
              </h4>
              <p className="text-xs text-[#A1A1AA] leading-relaxed">
                Analyze a benchmark record or run a traffic replay stream to visualize consensus decisions.
              </p>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2.5 pt-0.5">
              <button
                type="button"
                onClick={() => onNavigate && onNavigate('traffic')}
                className="soc-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs cursor-pointer"
              >
                <Radio className="w-3.5 h-3.5" />
                <span>Analyze Sample</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate && onNavigate('replay')}
                className="soc-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs cursor-pointer"
              >
                <PlayCircle className="w-3.5 h-3.5 text-[#A5B4FC]" />
                <span>Run Traffic Replay</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-center">
            <div className="xl:col-span-8 h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={chartEvents}
                  margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1B2636" vertical={false} />
                  <XAxis
                    dataKey="label"
                    stroke="#475569"
                    tick={{ fill: '#94A3B8', fontSize: 11 }}
                  />
                  <YAxis
                    domain={[0, 3]}
                    ticks={[0, 1, 2, 3]}
                    stroke="#475569"
                    tick={{ fill: '#94A3B8', fontSize: 11 }}
                  />
                  <ReferenceLine
                    y={2}
                    stroke="#FBBF24"
                    strokeDasharray="4 4"
                    strokeOpacity={0.7}
                  />
                  <Tooltip
                    cursor={{ fill: '#1B2636', opacity: 0.45 }}
                    content={({ active, payload }) => {
                      if (!active || !payload || !payload.length) return null;
                      const d = payload[0].payload;
                      const isMal = d.decision === 'MALICIOUS';
                      return (
                        <div className="rounded-lg bg-[#0E1420] border border-white/10 p-3 shadow-xl text-xs space-y-1.5">
                          <div className="flex items-center justify-between gap-4 border-b border-white/[0.06] pb-1.5">
                            <span className="font-mono font-medium text-[#F1F5F9]">{d.sample_id}</span>
                            <span className="text-[11px] text-[#94A3B8]">{d.time}</span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="text-[#94A3B8]">Consensus</span>
                            <span
                              className={`font-semibold ${
                                isMal ? 'text-[#FB7185]' : 'text-[#34D399]'
                              }`}
                            >
                              {isMal ? 'Threat Confirmed' : 'Normal Traffic'}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="text-[#94A3B8]">Malicious Votes</span>
                            <span className="text-[#F1F5F9]">
                              {d.votes} of {d.online_agents}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="text-[#94A3B8]">Attack Family</span>
                            <span className="text-[#38BDF8]">{d.attack_family}</span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="text-[#94A3B8]">Source ID</span>
                            <span className="font-mono text-[#F1F5F9]">{d.source_id}</span>
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Bar dataKey="votes" radius={[4, 4, 0, 0]} maxBarSize={32}>
                    {chartEvents.map((entry, idx) => (
                      <Cell
                        key={`cell-${idx}`}
                        fill={
                          entry.decision === 'MALICIOUS'
                            ? '#FB7185'
                            : entry.decision === 'NORMAL'
                            ? '#34D399'
                            : '#FBBF24'
                        }
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            {/* Clean Recent Verdicts List */}
            <div className="xl:col-span-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs text-[#94A3B8] px-1">
                <span className="font-medium text-[#F1F5F9]">Recent Verdicts</span>
                <span>Latest {Math.min(4, chartEvents.length)}</span>
              </div>
              <div className="space-y-2">
                {chartEvents
                  .slice(-4)
                  .reverse()
                  .map((ev, i) => {
                    const isMal = ev.decision === 'MALICIOUS';
                    return (
                      <div
                        key={`${ev.sample_id}-${ev.time}-${i}`}
                        className="px-3.5 py-2.5 rounded-lg bg-[#0E1420] border border-white/[0.06] flex items-center justify-between gap-3 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            {isMal ? (
                              <AlertTriangle className="w-3.5 h-3.5 text-[#FB7185] shrink-0" />
                            ) : (
                              <CheckCircle2 className="w-3.5 h-3.5 text-[#34D399] shrink-0" />
                            )}
                            <span className="font-mono text-[#F1F5F9] truncate">
                              {ev.sample_id}
                            </span>
                            <span className="text-[#94A3B8]">•</span>
                            <span className="text-[#38BDF8] truncate">
                              {ev.attack_family}
                            </span>
                          </div>
                          <p className="text-[11px] font-mono text-[#94A3B8] truncate mt-0.5">
                            {ev.source_id}
                          </p>
                        </div>

                        <span
                          className={`text-[11px] font-medium px-2 py-0.5 rounded shrink-0 ${
                            isMal
                              ? 'bg-[#FB7185]/15 text-[#FB7185]'
                              : 'bg-[#34D399]/15 text-[#34D399]'
                          }`}
                        >
                          {ev.votes}/3 votes
                        </span>
                      </div>
                    );
                  })}
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
