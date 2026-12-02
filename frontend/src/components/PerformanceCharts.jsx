import React, { useState, useMemo, useEffect } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  AreaChart,
  Area,
} from 'recharts';
import {
  BarChart3,
  Info,
  Database,
  PieChart as PieChartIcon,
  Activity,
  Layers,
  Eye,
  X,
  Grid,
  CheckCircle2,
  AlertTriangle,
  Users,
} from 'lucide-react';
import HelpTooltip from './HelpTooltip.jsx';

function toPct(val) {
  if (val === null || val === undefined) return 0;
  return Number((Number(val) * 100).toFixed(2));
}

const METRIC_OPTIONS = [
  { id: 'all', label: 'All Core Metrics', unit: '%' },
  { id: 'Accuracy', label: 'Accuracy', color: '#A5B4FC', domain: [0, 100] },
  { id: 'Precision', label: 'Precision', color: '#34D399', domain: [0, 100] },
  { id: 'Recall', label: 'Recall', color: '#38BDF8', domain: [0, 100] },
  { id: 'F1-Score', label: 'F1-Score', color: '#818CF8', domain: [0, 100] },
  { id: 'FPR', label: 'False-Positive Rate', color: '#FBBF24', domain: [0, 15] },
];

const FAMILY_COLORS = {
  Normal: '#34D399',
  DoS: '#FB7185',
  Probe: '#A5B4FC',
  R2L: '#FBBF24',
  U2R: '#F43F5E',
  Unspecified: '#71717A',
};

function formatShortTime(iso) {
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

export default function PerformanceCharts({
  metricsData,
  isLoadingMetrics,
  incidentsSummary,
  incidentsList = [],
  sessionEvents = [],
  theme = 'dark',
}) {
  const [selectedMetric, setSelectedMetric] = useState('all');
  const [activeMatrixModel, setActiveMatrixModel] = useState(null);

  // Close modal on Escape
  useEffect(() => {
    if (!activeMatrixModel) return undefined;
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') setActiveMatrixModel(null);
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [activeMatrixModel]);

  const isLight = theme === 'light';
  const gridStroke = isLight ? '#E4E4E7' : '#30343B';
  const axisColor = isLight ? '#71717A' : '#A1A1AA';
  const tickColor = isLight ? '#18181B' : '#F3F4F6';
  const tooltipStyle = {
    backgroundColor: isLight ? '#FFFFFF' : '#181B20',
    borderColor: isLight ? '#E4E4E7' : '#30343B',
    borderRadius: '0.5rem',
    fontSize: '12px',
    color: isLight ? '#18181B' : '#F3F4F6',
    boxShadow: isLight ? '0 4px 16px rgba(15,23,42,0.08)' : '0 8px 24px rgba(0,0,0,0.5)',
  };
  const tooltipItemStyle = {
    color: isLight ? '#18181B' : '#F3F4F6',
    fontSize: '12px',
    fontWeight: 500,
  };
  const tooltipLabelStyle = {
    color: isLight ? '#71717A' : '#A1A1AA',
    fontSize: '11px',
    fontWeight: 600,
    marginBottom: '4px',
  };

  const indiv = metricsData?.individual_models || {};
  const consensus = metricsData?.multi_agent_consensus || {};
  const ds = metricsData?.dataset_summary || {};
  const multiclassEval = metricsData?.multiclass_evaluation;

  const rows = useMemo(
    () => [
      {
        key: 'model_a',
        shortName: 'Model A',
        fullName: indiv.model_a?.agent_name || 'Agent 1 — Model A',
        metrics: indiv.model_a?.metrics || {},
        isEnsemble: false,
      },
      {
        key: 'model_b',
        shortName: 'Model B',
        fullName: indiv.model_b?.agent_name || 'Agent 2 — Model B',
        metrics: indiv.model_b?.metrics || {},
        isEnsemble: false,
      },
      {
        key: 'model_c',
        shortName: 'Model C',
        fullName: indiv.model_c?.agent_name || 'Agent 3 — Model C',
        metrics: indiv.model_c?.metrics || {},
        isEnsemble: false,
      },
      {
        key: 'consensus',
        shortName: '3-Agent Consensus',
        fullName: consensus.ensemble_name || 'Three-Agent Consensus (2-of-3)',
        metrics: consensus.metrics || {},
        isEnsemble: true,
      },
    ],
    [indiv, consensus]
  );

  const chartData = useMemo(
    () =>
      rows.map((r) => ({
        name: r.shortName,
        fullName: r.fullName,
        Accuracy: toPct(r.metrics.accuracy),
        Precision: toPct(r.metrics.precision),
        Recall: toPct(r.metrics.recall),
        'F1-Score': toPct(r.metrics.f1_score),
        FPR: toPct(r.metrics.false_positive_rate),
      })),
    [rows]
  );

  const currentMatrixRow = useMemo(
    () => rows.find((r) => r.key === activeMatrixModel) || rows[0],
    [rows, activeMatrixModel]
  );
  const matrixCm = currentMatrixRow?.metrics?.confusion_matrix || {};
  const matrixTn = matrixCm.tn ?? 0;
  const matrixFp = matrixCm.fp ?? 0;
  const matrixFn = matrixCm.fn ?? 0;
  const matrixTp = matrixCm.tp ?? 0;
  const matrixTotal = matrixTn + matrixFp + matrixFn + matrixTp;

  // B. Incident Attack-Family Breakdown Data (from SQLite summary)
  const attackFamilyData = useMemo(() => {
    const counts = incidentsSummary?.attack_family_counts || {};
    const entries = Object.entries(counts)
      .map(([name, count]) => ({
        name,
        count: Number(count),
        color: FAMILY_COLORS[name] || '#38bdf8',
      }))
      .filter((item) => item.count > 0)
      .sort((a, b) => b.count - a.count);
    return entries;
  }, [incidentsSummary]);

  const totalFamilyEvents = useMemo(
    () => attackFamilyData.reduce((acc, item) => acc + item.count, 0),
    [attackFamilyData]
  );

  // 1. Threat Detection Timeline Data (chronological sequence across samples)
  const timelineData = useMemo(() => {
    // Prioritize chronological sequence of session events; if < 2, use chronological incidentsList
    const source =
      sessionEvents && sessionEvents.length >= 2
        ? sessionEvents
        : incidentsList && incidentsList.length >= 2
        ? [...incidentsList].reverse()
        : [];

    if (!source || source.length < 2) return [];

    let runningThreats = 0;
    let runningNormal = 0;

    return source.slice(-30).map((ev, i) => {
      const isMal = ev.consensus_decision === 'MALICIOUS';
      if (isMal) runningThreats += 1;
      else runningNormal += 1;

      return {
        step: `#${i + 1}`,
        sample_id: ev.sample_id,
        time: formatShortTime(ev.timestamp),
        decision: isMal ? 'Threat Detected' : 'Normal Traffic',
        isThreat: isMal,
        cumulativeThreats: runningThreats,
        cumulativeNormal: runningNormal,
        maliciousVotes: Number(ev.malicious_votes ?? 0),
        onlineAgents: Number(ev.online_agents ?? 3),
      };
    });
  }, [sessionEvents, incidentsList]);

  // 2. Agent Availability & Decision Outcomes Data (multi-agent resilience breakdown)
  const availabilityData = useMemo(() => {
    const buckets = {
      three: {
        agentGroup: '3 Agents Online',
        shortLabel: '3 Agents',
        description: 'Full Quorum',
        threat: 0,
        normal: 0,
        failsafe: 0,
        total: 0,
      },
      two: {
        agentGroup: '2 Agents Online',
        shortLabel: '2 Agents',
        description: 'Minimum Quorum (Tolerant)',
        threat: 0,
        normal: 0,
        failsafe: 0,
        total: 0,
      },
      oneOrZero: {
        agentGroup: '< 2 Agents (Fault)',
        shortLabel: '< 2 Agents',
        description: 'Fail-Safe Protection',
        threat: 0,
        normal: 0,
        failsafe: 0,
        total: 0,
      },
    };

    const backendOutcomes = incidentsSummary?.agent_availability_outcomes;

    if (Array.isArray(backendOutcomes) && backendOutcomes.length > 0) {
      for (const item of backendOutcomes) {
        const online = Number(item.online_agents);
        const count = Number(item.count) || 0;
        const dec = String(item.consensus_decision || '').toUpperCase();

        const bucket = online >= 3 ? buckets.three : online === 2 ? buckets.two : buckets.oneOrZero;

        if (dec === 'MALICIOUS') {
          bucket.threat += count;
        } else if (dec === 'NORMAL') {
          bucket.normal += count;
        } else {
          bucket.failsafe += count;
        }
        bucket.total += count;
      }
    } else if (Array.isArray(incidentsList) && incidentsList.length > 0) {
      for (const item of incidentsList) {
        const online = Number(item.online_agents ?? 3);
        const dec = String(item.consensus_decision || '').toUpperCase();
        const bucket = online >= 3 ? buckets.three : online === 2 ? buckets.two : buckets.oneOrZero;

        if (dec === 'MALICIOUS') {
          bucket.threat += 1;
        } else if (dec === 'NORMAL') {
          bucket.normal += 1;
        } else {
          bucket.failsafe += 1;
        }
        bucket.total += 1;
      }
    }

    const totalRecords = buckets.three.total + buckets.two.total + buckets.oneOrZero.total;
    if (totalRecords === 0) return [];

    return [buckets.three, buckets.two, buckets.oneOrZero];
  }, [incidentsSummary, incidentsList]);

  if (isLoadingMetrics && !metricsData) {
    return (
      <section
        id="section-analytics"
        className="scroll-mt-20 soc-card p-6 text-center py-14"
      >
        <p className="text-xs font-medium text-[#38BDF8]">
          Loading model evaluation benchmarks &amp; analytics...
        </p>
      </section>
    );
  }

  const activeMetricConfig = METRIC_OPTIONS.find((m) => m.id === selectedMetric) || METRIC_OPTIONS[0];
  const disagreementPct =
    metricsData?.disagreement_rate !== undefined
      ? (Number(metricsData.disagreement_rate) * 100).toFixed(2)
      : null;

  return (
    <section id="section-analytics" className="scroll-mt-20 space-y-6">
      {/* Section Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-[#F3F4F6] flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-[#A5B4FC]" />
            <span>Interactive Analytics &amp; Benchmark Evaluation</span>
          </h2>
          <p className="text-xs text-[#A1A1AA] mt-0.5">
            Official NSL-KDD test partition benchmarks (22,544 records) and live simulation telemetry distributions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#20242B] border border-[#30343B] text-[#F3F4F6]">
            <Database className="w-3.5 h-3.5 text-[#A5B4FC]" />
            <span>Test Set: {(ds.test_records || 22544).toLocaleString()} records</span>
          </span>
          {disagreementPct !== null && (
            <span className="px-2.5 py-1 rounded-md bg-[#20242B] border border-[#30343B] text-[#A1A1AA]">
              Disagreement: <strong className="text-[#F3F4F6] font-medium">{disagreementPct}%</strong> ({metricsData.disagreement_count} records)
            </span>
          )}
        </div>
      </div>

      {/* CHART A: Model Performance Comparison */}
      <div className="soc-card p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#30343B]/60 pb-4">
          <div>
            <h3 className="text-sm font-semibold text-[#F3F4F6] flex items-center gap-2">
              <span>Model Performance Comparison (KDDTest+ Benchmark)</span>
              <HelpTooltip topic="consensusVoting" />
            </h3>
            <p className="text-xs text-[#A1A1AA] mt-0.5">
              Compare standalone Random Forest models against 2 of 3 agent voting.
            </p>
          </div>

          {/* Interactive Metric Selector Pills */}
          <div className="flex flex-wrap items-center gap-1 bg-[#20242B] p-1 rounded-lg border border-[#30343B]">
            {METRIC_OPTIONS.map((opt) => {
              const active = selectedMetric === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setSelectedMetric(opt.id)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#292E36] text-[#F3F4F6] border border-[#A5B4FC]/40'
                      : 'text-[#A1A1AA] hover:text-[#F3F4F6] border border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Bar Chart */}
        <div className="h-72 w-full bg-[#20242B] border border-[#30343B] rounded-lg p-4">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={chartData}
              margin={{ top: 12, right: 20, left: 0, bottom: 5 }}
              barGap={6}
            >
              <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
              <XAxis
                dataKey="name"
                stroke={axisColor}
                tick={{ fill: tickColor, fontSize: 12, fontWeight: 500 }}
              />
              <YAxis
                domain={selectedMetric === 'FPR' ? [0, 10] : [0, 100]}
                unit="%"
                stroke={axisColor}
                tick={{ fill: axisColor, fontSize: 11 }}
              />
              <Tooltip
                cursor={{ fill: isLight ? 'rgba(0,0,0,0.04)' : '#292E36', opacity: 0.45 }}
                contentStyle={tooltipStyle}
                itemStyle={tooltipItemStyle}
                labelStyle={tooltipLabelStyle}
                formatter={(value, name) => [`${Number(value).toFixed(2)}%`, name]}
              />
              <Legend wrapperStyle={{ fontSize: '12px', paddingTop: '8px' }} />
              {selectedMetric === 'all' ? (
                <>
                  <Bar dataKey="Accuracy" fill="#A5B4FC" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="Precision" fill="#34D399" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="Recall" fill="#38BDF8" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="F1-Score" fill="#818CF8" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="FPR" name="False-Positive Rate" fill="#FBBF24" radius={[3, 3, 0, 0]} />
                </>
              ) : (
                <Bar
                  dataKey={activeMetricConfig.id}
                  name={activeMetricConfig.label}
                  fill={activeMetricConfig.color || '#A5B4FC'}
                  radius={[4, 4, 0, 0]}
                  maxBarSize={64}
                />
              )}
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Comparative Metrics Table */}
        <div className="overflow-x-auto rounded-lg border border-[#30343B]">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-[#20242B] text-[#A1A1AA] font-medium text-xs border-b border-[#30343B]">
              <tr>
                <th className="py-2.5 px-3.5">Classifier / Voting Mechanism</th>
                <th className="py-2.5 px-3.5 text-right">Accuracy</th>
                <th className="py-2.5 px-3.5 text-right">
                  <span className="inline-flex items-center justify-end gap-1">
                    <span>Precision</span>
                    <HelpTooltip topic="precisionRecall" />
                  </span>
                </th>
                <th className="py-2.5 px-3.5 text-right">
                  <span className="inline-flex items-center justify-end gap-1">
                    <span>Recall</span>
                    <HelpTooltip topic="precisionRecall" />
                  </span>
                </th>
                <th className="py-2.5 px-3.5 text-right">F1-Score</th>
                <th className="py-2.5 px-3.5 text-right">
                  <span className="inline-flex items-center justify-end gap-1">
                    <span>False-Positive Rate</span>
                    <HelpTooltip topic="falsePositiveRate" />
                  </span>
                </th>
                <th className="py-2.5 px-3.5 text-right">Confusion Matrix</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#30343B]/60 bg-[#181B20]">
              {rows.map((r) => {
                const m = r.metrics;
                return (
                  <tr
                    key={r.key}
                    className={
                      r.isEnsemble
                        ? 'bg-[#20242B]/80 font-medium text-[#F3F4F6]'
                        : 'hover:bg-[#20242B]/50 text-[#F3F4F6]'
                    }
                  >
                    <td className="py-2.5 px-3.5 font-medium">
                      <div className="flex items-center gap-2">
                        <span>{r.fullName}</span>
                        {r.isEnsemble && (
                          <span className="text-[11px] font-medium px-2 py-0.5 rounded bg-[#292E36] text-[#A5B4FC] border border-[#30343B]">
                            2 of 3 Voting
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3.5 text-right font-medium">{toPct(m.accuracy).toFixed(2)}%</td>
                    <td className="py-2.5 px-3.5 text-right font-medium text-[#34D399]">
                      {toPct(m.precision).toFixed(2)}%
                    </td>
                    <td className="py-2.5 px-3.5 text-right font-medium">{toPct(m.recall).toFixed(2)}%</td>
                    <td className="py-2.5 px-3.5 text-right font-medium">{toPct(m.f1_score).toFixed(2)}%</td>
                    <td className="py-2.5 px-3.5 text-right font-medium text-[#FBBF24]">
                      {toPct(m.false_positive_rate).toFixed(2)}%
                    </td>
                    <td className="py-2.5 px-3.5 text-right">
                      <button
                        type="button"
                        onClick={() => setActiveMatrixModel(r.key)}
                        className="soc-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 text-xs cursor-pointer"
                        title={`View 2×2 confusion matrix for ${r.shortName}`}
                      >
                        <Eye className="w-3.5 h-3.5 text-[#A5B4FC]" />
                        <span>View Matrix</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Honest Benchmark Note */}
        <div className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B] flex items-start gap-3 text-xs text-[#F3F4F6]">
          <Info className="w-4 h-4 text-[#A5B4FC] shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="font-semibold text-[#F3F4F6]">
              Empirical Finding: Consensus Provides Single-Agent Fault Tolerance Rather Than Accuracy Gain
            </p>
            <p className="text-xs text-[#A1A1AA] leading-relaxed">
              On the NSL-KDD KDDTest+ benchmark, 2-of-3 majority voting achieves 76.34% accuracy (74.42% F1-score) and 96.73% precision. Model B achieves the highest individual accuracy at 77.06% (75.39% F1-score). Majority voting does not outperform the strongest individual classifier on this benchmark, but it prevents a single agent from independently determining the final mitigation decision.
            </p>
          </div>
        </div>
      </div>

      {/* CHARTS ROW: Attack-Family Breakdown & Threat Detection Timeline */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* CHART: Incident Attack-Family Breakdown (Donut Chart) */}
        <div className="xl:col-span-6 soc-card p-6 flex flex-col justify-between space-y-4">
          <div className="border-b border-[#30343B]/60 pb-3.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-[#F3F4F6] flex items-center gap-2">
                <PieChartIcon className="w-4 h-4 text-[#A5B4FC]" />
                <span>Predicted Attack Families</span>
              </h3>
              <span className="text-xs px-2.5 py-0.5 rounded-md bg-[#20242B] text-[#A5B4FC] border border-[#30343B]">
                Saved Incidents
              </span>
            </div>
            <p className="text-xs text-[#A1A1AA] mt-0.5">
              Distribution of ML-predicted attack categories across stored simulation incidents.
            </p>
          </div>

          {attackFamilyData.length === 0 ? (
            <div className="my-auto py-12 text-center space-y-2">
              <Layers className="w-6 h-6 text-[#71717A] mx-auto" />
              <p className={`text-xs font-medium ${isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}`}>
                No recorded simulation incidents yet
              </p>
              <p className={`text-xs max-w-xs mx-auto leading-relaxed ${isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}`}>
                Run manual traffic analyses or automated replay sessions to populate predicted attack-family counts.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-4 items-center my-auto">
              <div className="sm:col-span-6 h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={attackFamilyData}
                      dataKey="count"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={48}
                      outerRadius={78}
                      paddingAngle={3}
                    >
                      {attackFamilyData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} stroke={isLight ? '#FFFFFF' : '#181B20'} strokeWidth={2} />
                      ))}
                    </Pie>
                    <text
                      x="50%"
                      y="48%"
                      textAnchor="middle"
                      dominantBaseline="middle"
                      className={`text-base font-bold font-mono ${isLight ? 'fill-[#18181B]' : 'fill-[#F3F4F6]'}`}
                    >
                      {totalFamilyEvents}
                    </text>
                    <text
                      x="50%"
                      y="58%"
                      textAnchor="middle"
                      dominantBaseline="middle"
                      className={`text-[10px] uppercase tracking-wider ${isLight ? 'fill-[#71717A]' : 'fill-[#A1A1AA]'}`}
                    >
                      Records
                    </text>
                    <Tooltip
                      content={({ active, payload }) => {
                        if (!active || !payload || !payload.length) return null;
                        const p = payload[0];
                        const name = p.name;
                        const count = Number(p.value);
                        const pct = totalFamilyEvents > 0 ? ((count / totalFamilyEvents) * 100).toFixed(1) : '0.0';
                        const color = p.payload?.color || p.color;
                        return (
                          <div
                            className={`px-3 py-2.5 rounded-lg border text-xs shadow-xl min-w-[170px] ${
                              isLight
                                ? 'bg-white border-[#E4E4E7] text-[#18181B]'
                                : 'bg-[#181B20] border-[#30343B] text-[#F3F4F6]'
                            }`}
                          >
                            <div className="flex items-center gap-2 mb-1.5 pb-1 border-b border-inherit/20">
                              <span
                                className="w-2.5 h-2.5 rounded-full shrink-0"
                                style={{ backgroundColor: color }}
                              />
                              <span className={`font-semibold ${isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}`}>
                                {name}
                              </span>
                            </div>
                            <div className="flex items-center justify-between gap-4 text-xs">
                              <span className={isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}>Count:</span>
                              <span className={`font-semibold font-mono ${isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}`}>
                                {count.toLocaleString()}
                              </span>
                            </div>
                            <div className="flex items-center justify-between gap-4 text-xs mt-1">
                              <span className={isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}>Proportion:</span>
                              <span className="font-semibold text-[#A5B4FC]">
                                {pct}%
                              </span>
                            </div>
                          </div>
                        );
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>

              <div className="sm:col-span-6 space-y-2.5">
                {attackFamilyData.map((item) => {
                  const pct =
                    totalFamilyEvents > 0
                      ? ((item.count / totalFamilyEvents) * 100).toFixed(1)
                      : '0.0';
                  return (
                    <div key={item.name} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className={`flex items-center gap-2 font-medium ${isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}`}>
                          <span
                            className="w-2.5 h-2.5 rounded-full shrink-0"
                            style={{ backgroundColor: item.color }}
                          />
                          {item.name}
                        </span>
                        <span className={`font-mono text-xs ${isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}`}>
                          {item.count} <span className="opacity-75">({pct}%)</span>
                        </span>
                      </div>
                      <div className={`w-full h-1.5 rounded-full overflow-hidden ${isLight ? 'bg-[#E4E4E7]' : 'bg-[#20242B]'}`}>
                        <div
                          className="h-full rounded-full transition-all duration-300"
                          style={{
                            width: `${Math.min(100, Math.max(3, Number(pct)))}%`,
                            backgroundColor: item.color,
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Expandable Multiclass Model Benchmark Reference */}
          {multiclassEval && (
            <details className="group pt-3 border-t border-[#30343B]/60 text-xs text-[#A1A1AA]">
              <summary className="flex items-center justify-between cursor-pointer hover:text-[#F3F4F6] select-none transition-colors">
                <span>Held-Out 5-Class Random Forest Benchmark Metrics</span>
                <span className="text-[9px] text-[#71717A] group-open:rotate-180 transition-transform">
                  ▼
                </span>
              </summary>
              <div className="mt-2 p-3 rounded-lg bg-[#20242B] border border-[#30343B] space-y-1.5">
                <div className="flex justify-between">
                  <span>Overall 5-Class Accuracy:</span>
                  <span className="text-[#A5B4FC] font-medium">
                    {toPct(multiclassEval.overall_metrics?.accuracy).toFixed(2)}%
                  </span>
                </div>
                <div className="flex justify-between">
                  <span>Weighted F1-Score:</span>
                  <span className="text-[#F3F4F6] font-medium">
                    {toPct(multiclassEval.overall_metrics?.weighted_f1).toFixed(2)}%
                  </span>
                </div>
                <p className="text-xs text-[#71717A] pt-1 leading-relaxed">
                  Note: Rare attack classes (R2L and U2R) exhibit lower recall on KDDTest+ due to severe training-set class imbalance and novel test subtypes.
                </p>
              </div>
            </details>
          )}
        </div>

        {/* CHART 1: Threat Detection Timeline */}
        <div className="xl:col-span-6 soc-card p-6 flex flex-col justify-between space-y-4">
          <div className="border-b border-[#30343B]/60 pb-3.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-[#F3F4F6] flex items-center gap-2">
                <Activity className="w-4 h-4 text-[#A5B4FC]" />
                <span>Threat Detection Timeline</span>
              </h3>
              <span className="text-xs px-2.5 py-0.5 rounded-md bg-[#20242B] text-[#A5B4FC] border border-[#30343B]">
                {timelineData.length >= 2 ? `${timelineData.length} Sample Points` : 'Live Telemetry'}
              </span>
            </div>
            <p className="text-xs text-[#A1A1AA] mt-0.5">
              Chronological evolution of threat vs normal consensus decisions across analyzed samples.
            </p>
          </div>

          {timelineData.length === 0 ? (
            <div className="my-auto py-12 text-center space-y-2">
              <Activity className="w-6 h-6 text-[#71717A] mx-auto" />
              <p className={`text-xs font-medium ${isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}`}>
                No activity yet
              </p>
              <p className={`text-xs max-w-xs mx-auto leading-relaxed ${isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}`}>
                Analyze traffic samples or run an automated replay session to chart the detection timeline.
              </p>
            </div>
          ) : (
            <div className="h-60 w-full my-auto">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={timelineData}
                  margin={{ top: 10, right: 16, left: -14, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                  <XAxis
                    dataKey="step"
                    stroke={axisColor}
                    tick={{ fill: axisColor, fontSize: 11 }}
                  />
                  <YAxis
                    allowDecimals={false}
                    stroke={axisColor}
                    tick={{ fill: axisColor, fontSize: 11 }}
                  />
                  <Tooltip
                    content={({ active, payload }) => {
                      if (!active || !payload || !payload.length) return null;
                      const d = payload[0]?.payload;
                      if (!d) return null;
                      return (
                        <div
                          className={`px-3.5 py-2.5 rounded-lg border text-xs shadow-xl min-w-[190px] space-y-1.5 ${
                            isLight
                              ? 'bg-white border-[#E4E4E7] text-[#18181B]'
                              : 'bg-[#181B20] border-[#30343B] text-[#F3F4F6]'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-3 border-b border-inherit/20 pb-1">
                            <span className="font-mono font-semibold">{d.sample_id || d.step}</span>
                            <span className={isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}>{d.time}</span>
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className={isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}>Sample Verdict:</span>
                            <span className={`font-semibold ${d.isThreat ? 'text-[#FB7185]' : 'text-[#34D399]'}`}>
                              {d.decision}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-3 pt-0.5">
                            <span className="text-[#FB7185]">Cumulative Threats:</span>
                            <span className="font-mono font-semibold text-[#FB7185]">{d.cumulativeThreats}</span>
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-[#34D399]">Cumulative Normal:</span>
                            <span className="font-mono font-semibold text-[#34D399]">{d.cumulativeNormal}</span>
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Legend
                    wrapperStyle={{ fontSize: '12px', paddingTop: '6px' }}
                    formatter={(value) => <span className={isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}>{value}</span>}
                  />
                  <Area
                    type="monotone"
                    dataKey="cumulativeThreats"
                    name="Threats Detected"
                    stroke="#FB7185"
                    fill="#FB7185"
                    fillOpacity={isLight ? 0.12 : 0.18}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="cumulativeNormal"
                    name="Normal Permitted"
                    stroke="#34D399"
                    fill="#34D399"
                    fillOpacity={isLight ? 0.12 : 0.16}
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}

          <div className="pt-3 border-t border-[#30343B]/60 flex items-center justify-between text-xs text-[#71717A]">
            <span>Source: Real Evaluated Traffic Samples</span>
            <span>Chronological Order</span>
          </div>
        </div>
      </div>

      {/* CHART 2: Agent Availability & Decision Outcomes */}
      <div className="soc-card p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#30343B]/60 pb-4">
          <div>
            <h3 className="text-sm font-semibold text-[#F3F4F6] flex items-center gap-2">
              <Users className="w-4 h-4 text-[#A5B4FC]" />
              <span>Agent Availability &amp; Decision Outcomes</span>
              <HelpTooltip topic="simulatedAgentFailure" />
            </h3>
            <p className="text-xs text-[#A1A1AA] mt-0.5">
              How multi-agent consensus verdicts behave when 3 agents are online, 2 agents are online, or &lt; 2 agents are available.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs px-2.5 py-0.5 rounded-md bg-[#20242B] text-[#A5B4FC] border border-[#30343B]">
              Multi-Agent Resilience Analysis
            </span>
          </div>
        </div>

        {availabilityData.length === 0 ? (
          <div className="soc-empty-state py-12 px-4 text-center space-y-2">
            <Users className="w-6 h-6 text-[#71717A] mx-auto" />
            <h4 className={`text-xs font-medium ${isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}`}>
              No availability records yet
            </h4>
            <p className={`text-xs max-w-sm mx-auto leading-relaxed ${isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}`}>
              Simulate traffic with varying active agent counts or run Challenge Mode fault injections to visualize resilience.
            </p>
          </div>
        ) : (
          <>
            <div className="h-64 w-full bg-[#20242B] border border-[#30343B] rounded-lg p-4">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={availabilityData}
                  margin={{ top: 12, right: 20, left: -10, bottom: 5 }}
                  barGap={8}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                  <XAxis
                    dataKey="agentGroup"
                    stroke={axisColor}
                    tick={{ fill: tickColor, fontSize: 12, fontWeight: 500 }}
                  />
                  <YAxis
                    allowDecimals={false}
                    stroke={axisColor}
                    tick={{ fill: axisColor, fontSize: 11 }}
                  />
                  <Tooltip
                    content={({ active, payload }) => {
                      if (!active || !payload || !payload.length) return null;
                      const d = payload[0]?.payload;
                      if (!d) return null;
                      return (
                        <div
                          className={`px-3.5 py-2.5 rounded-lg border text-xs shadow-xl min-w-[210px] space-y-1.5 ${
                            isLight
                              ? 'bg-white border-[#E4E4E7] text-[#18181B]'
                              : 'bg-[#181B20] border-[#30343B] text-[#F3F4F6]'
                          }`}
                        >
                          <div className="border-b border-inherit/20 pb-1">
                            <div className="font-semibold">{d.agentGroup}</div>
                            <div className={`text-[11px] ${isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}`}>{d.description}</div>
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-[#FB7185]">Threat Detected:</span>
                            <span className="font-mono font-semibold text-[#FB7185]">{d.threat.toLocaleString()}</span>
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-[#34D399]">Normal / Permitted:</span>
                            <span className="font-mono font-semibold text-[#34D399]">{d.normal.toLocaleString()}</span>
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-[#FBBF24]">Fail-Safe / Filtered:</span>
                            <span className="font-mono font-semibold text-[#FBBF24]">{d.failsafe.toLocaleString()}</span>
                          </div>
                          <div className="flex items-center justify-between gap-3 pt-1 border-t border-inherit/20 font-medium">
                            <span className={isLight ? 'text-[#71717A]' : 'text-[#A1A1AA]'}>Total Decisions:</span>
                            <span className="font-mono">{d.total.toLocaleString()}</span>
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Legend
                    wrapperStyle={{ fontSize: '12px', paddingTop: '8px' }}
                    formatter={(value) => <span className={isLight ? 'text-[#18181B]' : 'text-[#F3F4F6]'}>{value}</span>}
                  />
                  <Bar dataKey="threat" name="Threat Detected" fill="#FB7185" radius={[3, 3, 0, 0]} maxBarSize={48} />
                  <Bar dataKey="normal" name="Normal / Permitted" fill="#34D399" radius={[3, 3, 0, 0]} maxBarSize={48} />
                  <Bar dataKey="failsafe" name="Fail-Safe / Filtered" fill="#FBBF24" radius={[3, 3, 0, 0]} maxBarSize={48} />
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B] flex items-start gap-3 text-xs text-[#F3F4F6]">
              <Info className="w-4 h-4 text-[#A5B4FC] shrink-0 mt-0.5" />
              <p className="text-xs text-[#A1A1AA] leading-relaxed">
                <strong className="text-[#F3F4F6] font-medium">Multi-Agent Resilience Insight: </strong>
                With 3 or 2 active agents, the 2-of-3 voting threshold resolves consensus decisions accurately. When active agents drop below 2, fail-safe rules automatically engage—preventing partial quorum compromise from altering network policy.
              </p>
            </div>
          </>
        )}
      </div>

      {/* Dedicated 2x2 Confusion Matrix Modal */}
      {activeMatrixModel && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6">
          {/* Backdrop */}
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-[2px] transition-opacity"
            onClick={() => setActiveMatrixModel(null)}
            aria-hidden="true"
          />

          {/* Modal Container */}
          <div className="relative w-full max-w-2xl soc-card bg-[#101216] border border-[#30343B] rounded-xl p-6 shadow-2xl z-10 space-y-5 animate-in fade-in zoom-in-95 duration-150">
            {/* Modal Header */}
            <div className="flex items-start justify-between gap-4 border-b border-[#30343B]/60 pb-4">
              <div>
                <div className="flex items-center gap-2">
                  <Grid className="w-4 h-4 text-[#A5B4FC]" />
                  <h3 className="text-base font-semibold text-[#F3F4F6]">
                    Confusion Matrix: {currentMatrixRow.fullName}
                  </h3>
                  {currentMatrixRow.isEnsemble && (
                    <span className="text-[11px] font-medium px-2 py-0.5 rounded bg-[#20242B] text-[#A5B4FC] border border-[#30343B]">
                      2 of 3 Agent Voting
                    </span>
                  )}
                </div>
                <p className="text-xs text-[#A1A1AA] mt-1">
                  Evaluated on {matrixTotal > 0 ? matrixTotal.toLocaleString() : (22544).toLocaleString()} held-out test records (KDDTest+ benchmark partition).
                </p>
              </div>
              <button
                type="button"
                onClick={() => setActiveMatrixModel(null)}
                className="p-1.5 rounded-lg text-[#A1A1AA] hover:text-[#F3F4F6] hover:bg-white/[0.06] transition-colors cursor-pointer"
                title="Close (Esc)"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Model Switcher Tabs */}
            <div className="flex flex-wrap items-center gap-1.5 bg-[#181B20] p-1.5 rounded-lg border border-[#30343B]">
              {rows.map((r) => {
                const isActive = r.key === activeMatrixModel;
                return (
                  <button
                    key={r.key}
                    type="button"
                    onClick={() => setActiveMatrixModel(r.key)}
                    className={`flex-1 min-w-[120px] py-1.5 px-3 rounded-md text-xs font-medium transition-colors cursor-pointer text-center ${
                      isActive
                        ? 'bg-[#292E36] text-[#F3F4F6] border border-[#A5B4FC]/40 font-semibold shadow-sm'
                        : 'text-[#A1A1AA] hover:text-[#F3F4F6] border border-transparent'
                    }`}
                  >
                    {r.shortName}
                  </button>
                );
              })}
            </div>

            {/* 2x2 Grid with Predicted vs Actual Axes */}
            <div className="space-y-2">
              <div className="flex justify-between items-center text-xs text-[#A1A1AA] px-1">
                <span className="font-medium text-[#F3F4F6]">Classification Breakdown</span>
                <span className="text-[#71717A]">Columns: Predicted Class • Rows: Actual Class</span>
              </div>

              <div className="overflow-hidden rounded-lg border border-[#30343B] bg-[#181B20]">
                <div className="grid grid-cols-12 text-center text-xs font-medium border-b border-[#30343B] bg-[#20242B]">
                  <div className="col-span-3 py-2 px-2 text-[#A1A1AA] flex items-center justify-center border-r border-[#30343B]">
                    Actual \ Predicted
                  </div>
                  <div className="col-span-4 py-2 px-2 text-[#34D399] font-medium border-r border-[#30343B]">
                    Predicted Normal
                  </div>
                  <div className="col-span-5 py-2 px-2 text-[#FB7185] font-medium">
                    Predicted Threat (Malicious)
                  </div>
                </div>

                {/* Row 1: Actual Normal */}
                <div className="grid grid-cols-12 text-xs border-b border-[#30343B]/60">
                  <div className="col-span-3 p-3 flex flex-col justify-center items-center bg-[#20242B]/50 border-r border-[#30343B]">
                    <span className="font-medium text-[#F3F4F6]">Actual Normal</span>
                    <span className="text-[11px] text-[#71717A]">{(matrixTn + matrixFp).toLocaleString()} samples</span>
                  </div>

                  {/* True Negative */}
                  <div className="col-span-4 p-3 bg-[#34D399]/5 border-r border-[#30343B] flex flex-col justify-between">
                    <div>
                      <span className="inline-block text-[10px] font-medium tracking-wider text-[#34D399] uppercase">
                        True Negative (TN)
                      </span>
                      <p className="text-lg font-semibold text-[#34D399] mt-1 font-mono">
                        {matrixTn.toLocaleString()}
                      </p>
                    </div>
                    <p className="text-[11px] text-[#71717A] mt-1.5 leading-relaxed">
                      Legitimate traffic correctly allowed.
                    </p>
                  </div>

                  {/* False Positive */}
                  <div className="col-span-5 p-3 bg-[#FBBF24]/5 flex flex-col justify-between">
                    <div>
                      <span className="inline-block text-[10px] font-medium tracking-wider text-[#FBBF24] uppercase">
                        False Positive (FP)
                      </span>
                      <p className="text-lg font-semibold text-[#FBBF24] mt-1 font-mono">
                        {matrixFp.toLocaleString()}
                      </p>
                    </div>
                    <p className="text-[11px] text-[#71717A] mt-1.5 leading-relaxed">
                      Benign traffic flagged as threat (false alarm).
                    </p>
                  </div>
                </div>

                {/* Row 2: Actual Threat */}
                <div className="grid grid-cols-12 text-xs">
                  <div className="col-span-3 p-3 flex flex-col justify-center items-center bg-[#20242B]/50 border-r border-[#30343B]">
                    <span className="font-medium text-[#F3F4F6]">Actual Threat</span>
                    <span className="text-[11px] text-[#71717A]">{(matrixFn + matrixTp).toLocaleString()} samples</span>
                  </div>

                  {/* False Negative */}
                  <div className="col-span-4 p-3 bg-[#FB7185]/5 border-r border-[#30343B] flex flex-col justify-between">
                    <div>
                      <span className="inline-block text-[10px] font-medium tracking-wider text-[#FB7185] uppercase">
                        False Negative (FN)
                      </span>
                      <p className="text-lg font-semibold text-[#FB7185] mt-1 font-mono">
                        {matrixFn.toLocaleString()}
                      </p>
                    </div>
                    <p className="text-[11px] text-[#71717A] mt-1.5 leading-relaxed">
                      Malicious traffic missed (critical risk).
                    </p>
                  </div>

                  {/* True Positive */}
                  <div className="col-span-5 p-3 bg-[#A5B4FC]/5 flex flex-col justify-between">
                    <div>
                      <span className="inline-block text-[10px] font-medium tracking-wider text-[#A5B4FC] uppercase">
                        True Positive (TP)
                      </span>
                      <p className="text-lg font-semibold text-[#A5B4FC] mt-1 font-mono">
                        {matrixTp.toLocaleString()}
                      </p>
                    </div>
                    <p className="text-[11px] text-[#71717A] mt-1.5 leading-relaxed">
                      Attack traffic correctly intercepted.
                    </p>
                  </div>
                </div>
              </div>
            </div>

            {/* Performance Summary Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-1">
              <div className="p-2.5 rounded-lg bg-[#181B20] border border-[#30343B] text-center">
                <span className="text-[11px] text-[#71717A] block">Accuracy</span>
                <span className="text-sm font-semibold text-[#F3F4F6] mt-0.5 block">
                  {toPct(currentMatrixRow.metrics.accuracy).toFixed(2)}%
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#181B20] border border-[#30343B] text-center">
                <span className="text-[11px] text-[#71717A] block">Precision</span>
                <span className="text-sm font-semibold text-[#34D399] mt-0.5 block">
                  {toPct(currentMatrixRow.metrics.precision).toFixed(2)}%
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#181B20] border border-[#30343B] text-center">
                <span className="text-[11px] text-[#71717A] block">Recall</span>
                <span className="text-sm font-semibold text-[#38BDF8] mt-0.5 block">
                  {toPct(currentMatrixRow.metrics.recall).toFixed(2)}%
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#181B20] border border-[#30343B] text-center">
                <span className="text-[11px] text-[#71717A] block">False-Positive Rate</span>
                <span className="text-sm font-semibold text-[#FBBF24] mt-0.5 block">
                  {toPct(currentMatrixRow.metrics.false_positive_rate).toFixed(2)}%
                </span>
              </div>
            </div>

            {/* Operational Context & Footer */}
            <div className="p-3 rounded-lg bg-[#181B20] border border-[#30343B] text-xs text-[#71717A] flex flex-wrap items-center justify-between gap-3">
              <span>
                Empirical evaluation across all <strong>{matrixTotal > 0 ? matrixTotal.toLocaleString() : (22544).toLocaleString()}</strong> records in KDDTest+.
              </span>
              <button
                type="button"
                onClick={() => setActiveMatrixModel(null)}
                className="soc-btn-secondary px-3 py-1 text-xs cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
