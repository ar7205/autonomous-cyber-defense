import React from 'react';
import {
  Radio,
  Play,
  Filter,
  Tag,
  Server,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  Sliders,
} from 'lucide-react';
import HelpTooltip from './HelpTooltip.jsx';

const CATEGORIES = [
  { id: 'mixed', label: 'Mixed Samples' },
  { id: 'malicious', label: 'Malicious Only' },
  { id: 'normal', label: 'Normal Only' },
];

export default function TrafficAnalyzer({
  samples,
  selectedCategory,
  onSelectCategory,
  selectedSample,
  onSelectSample,
  customSourceId,
  onChangeSourceId,
  isLoadingSamples,
  isAnalyzing,
  onAnalyze,
  analysisFeedback,
  blockedIds = [],
}) {
  const effectiveSourceId =
    customSourceId && customSourceId.trim()
      ? customSourceId.trim()
      : selectedSample?.default_source_id || 'sim-source-001';

  const isSourceCurrentlyBlocked = blockedIds.includes(effectiveSourceId);

  return (
    <div className="soc-card p-5 sm:p-6 flex flex-col justify-between space-y-5 w-full">
      {/* Header & Category Filter */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.05] pb-4">
        <div>
          <h3 className="text-base font-semibold text-[#F3F4F6] flex items-center gap-2">
            <Radio className="w-4 h-4 text-[#A5B4FC]" />
            <span>Traffic Samples</span>
            <HelpTooltip topic="nslKdd" />
          </h3>
          <p className="text-xs text-[#A1A1AA] mt-1">
            Select a benchmark record to evaluate through the multi-agent detection pipeline.
          </p>
        </div>

        {/* Category Filter Pills */}
        <div className="flex items-center gap-1 bg-[#101216] p-1 rounded-lg border border-white/[0.05]">
          <Filter className="w-3.5 h-3.5 text-[#71717A] ml-2 mr-1" />
          {CATEGORIES.map((cat) => {
            const active = selectedCategory === cat.id;
            return (
              <button
                key={cat.id}
                type="button"
                disabled={isLoadingSamples || isAnalyzing}
                onClick={() => onSelectCategory(cat.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors duration-150 disabled:opacity-50 cursor-pointer ${
                  active
                    ? 'bg-[#20242B] text-[#F3F4F6] border border-[#30343B]'
                    : 'text-[#71717A] hover:text-[#F3F4F6] border border-transparent'
                }`}
              >
                {cat.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Sample Selector List */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between text-xs">
          <div className="flex items-center gap-1.5 font-medium text-[#F3F4F6]">
            <span>Select Benchmark Record</span>
            <HelpTooltip topic="nslKdd" />
          </div>
          {isLoadingSamples ? (
            <span className="inline-flex items-center gap-1.5 text-[#A5B4FC] text-xs">
              <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Loading samples...
            </span>
          ) : (
            <span className="text-xs text-[#71717A]">
              {samples.length} Curated Records
            </span>
          )}
        </div>

        {/* Responsive, Uncramped Sample Cards List */}
        <div className="grid grid-cols-1 gap-2 max-h-72 overflow-y-auto pr-1">
          {samples.map((s) => {
            const isSelected = selectedSample?.sample_id === s.sample_id;
            const isMal = s.ground_truth_label === 'Malicious';
            const isSampleSourceBlocked = blockedIds.includes(s.default_source_id);

            return (
              <button
                key={s.sample_id}
                type="button"
                disabled={isAnalyzing}
                onClick={() => onSelectSample(s)}
                className={`w-full text-left px-3.5 py-2.5 rounded-xl border transition-all duration-150 flex flex-col justify-between gap-2 cursor-pointer select-none ${
                  isSelected
                    ? 'bg-[#20242B] border-[#30343B] shadow-sm'
                    : 'bg-[#181B20] hover:bg-[#20242B]/75 border-[#272A30]'
                }`}
              >
                {/* Top Row: Full Sample ID & Clean Status Label */}
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        isSelected ? 'bg-[#A5B4FC]' : 'bg-[#71717A]'
                      }`}
                    />
                    <span className="font-mono text-xs font-semibold text-[#F3F4F6] tracking-wide whitespace-nowrap">
                      {s.sample_id}
                    </span>
                  </div>

                  <span
                    className={`text-[11px] font-medium px-2 py-0.5 rounded-md border shrink-0 ${
                      isMal
                        ? 'bg-[#FB7185]/10 text-[#FB7185] border-[#FB7185]/25'
                        : 'bg-[#34D399]/10 text-[#34D399] border-[#34D399]/25'
                    }`}
                  >
                    {isMal ? 'Malicious' : 'Normal'}
                  </span>
                </div>

                {/* Secondary Row: Protocol/Service & Full Synthetic Source ID */}
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs text-[#A1A1AA] pt-1.5 border-t border-white/[0.05]">
                  <span className="text-[#F3F4F6] text-[11px]">
                    {s.metadata.protocol_type.toUpperCase()} • {s.metadata.service}
                  </span>
                  <div className="flex items-center gap-1.5 text-[11px]">
                    <span className="text-[#71717A]">Source:</span>
                    <span className="font-mono text-[#F3F4F6] font-medium select-all">
                      {s.default_source_id}
                    </span>
                    {isSampleSourceBlocked && (
                      <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-[#FBBF24]/15 text-[#FBBF24] border border-[#FBBF24]/30">
                        Blocked
                      </span>
                    )}
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Selected Sample Inspection & Simulated Source Control */}
      {selectedSample && (
        <div className="rounded-xl bg-[#0E1420] border border-white/[0.07] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] pb-3">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-[#38BDF8]" />
              <span className="text-xs font-medium text-[#94A3B8]">
                Active Benchmark Record:{' '}
                <span className="font-mono font-semibold text-[#F1F5F9]">
                  {selectedSample.sample_id}
                </span>
              </span>
            </div>

            <div className="flex items-center gap-2">
              <Tag className="w-3.5 h-3.5 text-[#94A3B8]" />
              <span className="text-xs text-[#94A3B8]">Actual Dataset Label:</span>
              <span
                className={`text-xs font-semibold px-2.5 py-0.5 rounded-md border ${
                  selectedSample.ground_truth_label === 'Malicious'
                    ? 'bg-[#FB7185]/15 text-[#FB7185] border-[#FB7185]/30'
                    : 'bg-[#34D399]/15 text-[#34D399] border-[#34D399]/30'
                }`}
              >
                {selectedSample.ground_truth_label}
              </span>
            </div>
          </div>

          {/* Key Network Metadata Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
            <div className="bg-[#151C2B] p-3 rounded-lg border border-white/[0.06]">
              <span className="text-[11px] text-[#94A3B8] block">Protocol &amp; Service</span>
              <span className="font-medium text-[#F1F5F9] mt-0.5 block">
                {selectedSample.metadata.protocol_type.toUpperCase()} • {selectedSample.metadata.service}
              </span>
            </div>
            <div className="bg-[#151C2B] p-3 rounded-lg border border-white/[0.06]">
              <span className="text-[11px] text-[#94A3B8] block">Flag &amp; Duration</span>
              <span className="font-medium text-[#F1F5F9] mt-0.5 block">
                {selectedSample.metadata.flag} ({selectedSample.metadata.duration}s)
              </span>
            </div>
            <div className="bg-[#151C2B] p-3 rounded-lg border border-white/[0.06]">
              <span className="text-[11px] text-[#94A3B8] block">Traffic Volume</span>
              <span className="font-medium text-[#F1F5F9] mt-0.5 block">
                {selectedSample.metadata.src_bytes} B src → {selectedSample.metadata.dst_bytes} B dst
              </span>
            </div>
            <div className="bg-[#151C2B] p-3 rounded-lg border border-white/[0.06]">
              <span className="text-[11px] text-[#94A3B8] block">Connections</span>
              <span className="font-medium text-[#F1F5F9] mt-0.5 block">
                {selectedSample.metadata.count} host, {selectedSample.metadata.srv_count} service
              </span>
            </div>
          </div>

          {/* Expandable Technical Details for 41-Feature Vector */}
          <details className="group rounded-lg bg-[#151C2B] border border-white/[0.06] px-3.5 py-2.5 text-xs">
            <summary className="flex items-center justify-between cursor-pointer font-medium text-[#94A3B8] hover:text-[#F1F5F9] select-none transition-colors">
              <span className="flex items-center gap-1.5">
                <Sliders className="w-3.5 h-3.5 text-[#38BDF8]" />
                Feature Vector &amp; Technical Details
              </span>
              <span className="text-[9px] text-[#94A3B8] group-open:rotate-180 transition-transform">
                ▼
              </span>
            </summary>
            <div className="mt-2.5 pt-2 border-t border-white/[0.06] text-xs text-[#94A3B8] space-y-1.5">
              <div className="flex justify-between">
                <span>Held-Out Partition Index:</span>
                <span className="font-mono text-[#F1F5F9]">#{selectedSample.row_index}</span>
              </div>
              <div className="flex justify-between">
                <span>Input Feature Vector:</span>
                <span className="text-[#F1F5F9]">41 network features (ground-truth stripped)</span>
              </div>
              <div className="flex justify-between">
                <span>Default Synthetic Source ID:</span>
                <span className="font-mono text-[#38BDF8]">{selectedSample.default_source_id}</span>
              </div>
            </div>
          </details>

          {/* Synthetic Source Identifier Input & Analyze Traffic CTA */}
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3 pt-1">
            <div className="flex-1">
              <label
                htmlFor="synthetic-source-input"
                className="block text-xs font-medium text-[#F1F5F9] mb-1.5"
              >
                Simulated Source Identifier
              </label>
              <div className="flex items-center gap-2">
                <input
                  id="synthetic-source-input"
                  type="text"
                  value={customSourceId}
                  onChange={(e) => onChangeSourceId(e.target.value)}
                  placeholder={selectedSample.default_source_id}
                  disabled={isAnalyzing}
                  className="soc-input w-full px-3.5 py-2 text-xs font-mono"
                />
                {isSourceCurrentlyBlocked && (
                  <span className="text-xs font-medium px-2.5 py-1.5 rounded-lg bg-[#FBBF24]/15 text-[#FBBF24] border border-[#FBBF24]/35 shrink-0">
                    Previously Blocked
                  </span>
                )}
              </div>
            </div>

            <button
              type="button"
              onClick={onAnalyze}
              disabled={isAnalyzing || !selectedSample}
              className="soc-btn-primary inline-flex items-center justify-center gap-2 px-6 py-2.5 text-xs disabled:opacity-50 shrink-0 cursor-pointer"
            >
              {isAnalyzing ? (
                <>
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  <span>Analyzing Traffic...</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>Analyze Traffic</span>
                </>
              )}
            </button>
          </div>
        </div>
      )}

      {/* Feedback Banner */}
      {analysisFeedback && (
        <div
          className={`flex items-center gap-2.5 px-4 py-3 rounded-lg border text-xs ${
            analysisFeedback.type === 'error'
              ? 'bg-[#FB7185]/10 border-[#FB7185]/30 text-[#FB7185]'
              : 'bg-[#20242B] border-[#30343B] text-[#F3F4F6]'
          }`}
        >
          {analysisFeedback.type === 'error' ? (
            <AlertCircle className="w-4 h-4 text-[#FB7185] shrink-0" />
          ) : (
            <CheckCircle2 className="w-4 h-4 text-[#34D399] shrink-0" />
          )}
          <span className="leading-relaxed">{analysisFeedback.message}</span>
        </div>
      )}
    </div>
  );
}
