import React, { useState, useEffect } from 'react';
import {
  FlaskConical,
  Play,
  RefreshCw,
  AlertTriangle,
  WifiOff,
  CheckCircle2,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../services/api.js';
import { useToast } from '../context/ToastContext.jsx';

const SCENARIOS = [
  {
    id: 'none',
    label: 'Normal Operation',
    subtitle: 'No Fault — Genuine ML votes',
  },
  {
    id: 'one_fault',
    label: 'One Faulty Agent',
    subtitle: 'Flips Agent 2 binary vote',
  },
  {
    id: 'two_faults',
    label: 'Two Faulty Agents',
    subtitle: 'Flips Agents 2 & 3 votes',
  },
];

export default function ChallengePanel({ samples = [], activeSample = null }) {
  const [selectedSampleId, setSelectedSampleId] = useState(
    () => (activeSample?.sample_id ? String(activeSample.sample_id) : samples[0]?.sample_id ? String(samples[0].sample_id) : '')
  );
  const [scenario, setScenario] = useState('one_fault');
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const { showToast } = useToast();

  useEffect(() => {
    setSelectedSampleId((prev) => {
      if (prev && samples.some((s) => String(s.sample_id) === String(prev))) {
        return prev;
      }
      if (
        activeSample?.sample_id &&
        samples.some((s) => String(s.sample_id) === String(activeSample.sample_id))
      ) {
        return String(activeSample.sample_id);
      }
      return samples.length > 0 ? String(samples[0].sample_id) : '';
    });
  }, [samples, activeSample?.sample_id]);

  const handleRunChallenge = async () => {
    if (!selectedSampleId) return;
    setIsLoading(true);
    setError(null);
    try {
      const res = await api.runChallenge(selectedSampleId, scenario);
      setResult(res);
      showToast({
        type: res.consensus_decision === 'MALICIOUS' ? 'warning' : 'info',
        title: 'Challenge Mode Completed',
        message: `Fault scenario '${scenario}' on ${selectedSampleId}: Consensus = ${res.consensus_decision} (${res.malicious_votes}/3 votes).`,
      });
    } catch (err) {
      setError(err.message || 'Challenge experiment failed.');
      showToast({
        type: 'error',
        title: 'Challenge Failed',
        message: err.message || 'Challenge experiment failed.',
      });
    } finally {
      setIsLoading(false);
    }
  };

  const agentOrder = ['agent_1', 'agent_2', 'agent_3'];

  const formatDecisionLabel = (decision) => {
    if (decision === 'MALICIOUS') return 'Malicious';
    if (decision === 'NORMAL') return 'Normal';
    if (decision === 'INSUFFICIENT_AGENTS') return 'Fail-Safe (Insufficient Agents)';
    return decision || 'Unknown';
  };

  const buildExplanation = (res) => {
    if (!res) return '';
    const origCons = res.original_consensus || {};
    const chalCons = res.challenge_consensus || {};
    const origVotes = origCons.malicious_votes ?? 0;
    const chalVotes = chalCons.malicious_votes ?? 0;
    const threshold = origCons.required_threshold ?? 2;
    const onlineCount = origCons.online_agents ?? 0;
    const origDec = formatDecisionLabel(origCons.consensus_decision);
    const chalDec = formatDecisionLabel(chalCons.consensus_decision);
    const affected = res.affected_agents || [];

    if (res.scenario === 'none') {
      return `Baseline run (no faults injected). All ${onlineCount} online agents cast genuine ML predictions. The malicious vote count is ${origVotes} of 3 with the consensus threshold at ${threshold}, resulting in a ${origDec} decision.`;
    }

    if (onlineCount < threshold) {
      return `Fewer than ${threshold} agents are online (${onlineCount} of 3). Consensus remains in ${chalDec} mode, and simulated fault injection does not override fail-safe protection.`;
    }

    if (affected.length === 0) {
      return `Targeted agent(s) were offline, so no votes were flipped. The malicious vote count remained ${chalVotes} while the consensus threshold remained at ${threshold}, keeping the decision as ${chalDec}.`;
    }

    const nums = affected.map((id) => id.replace('agent_', ''));
    const agentPhrase =
      nums.length === 1
        ? `Agent ${nums[0]}`
        : `Agents ${nums.slice(0, -1).join(', ')} and ${nums[nums.length - 1]}`;
    const faultSubject = nums.length === 1 ? 'A simulated fault was' : 'Simulated faults were';

    const origPreds = res.original_predictions || {};
    const chalPreds = res.challenge_predictions || {};
    const transitions = affected.map((id) => {
      const fromLbl = origPreds[id]?.prediction === 1 ? 'Threat (1)' : 'Normal (0)';
      const toLbl = chalPreds[id]?.prediction === 1 ? 'Threat (1)' : 'Normal (0)';
      return `${fromLbl} to ${toLbl}`;
    });
    const uniqueTransitions = [...new Set(transitions)];
    const voteChangePhrase =
      uniqueTransitions.length === 1
        ? `changing ${nums.length === 1 ? 'its vote' : 'their votes'} from ${uniqueTransitions[0]}`
        : `flipping ${nums.length === 1 ? 'its vote' : 'their binary votes'}`;

    const voteDirection =
      chalVotes < origVotes
        ? `decreased from ${origVotes} to ${chalVotes}`
        : chalVotes > origVotes
        ? `increased from ${origVotes} to ${chalVotes}`
        : `remained at ${chalVotes}`;

    const outcomePhrase = res.consensus_changed
      ? `As a result, the final decision changed from ${origDec} to ${chalDec}.`
      : `As a result, the final decision remained ${chalDec}.`;

    return `${faultSubject} injected into ${agentPhrase}, ${voteChangePhrase}. The malicious vote count ${voteDirection} while the consensus threshold remained at ${threshold}. ${outcomePhrase}`;
  };

  return (
    <section
      id="section-challenge"
      className="scroll-mt-20 soc-card p-6 space-y-6"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#30343B]/60 pb-4">
        <div>
          <div className="flex items-center gap-2.5">
            <FlaskConical className="w-4 h-4 text-[#A5B4FC]" />
            <h2 className="text-base font-semibold text-[#F3F4F6]">
              Challenge Mode — Consensus Fault Injection
            </h2>
          </div>
          <p className="text-xs text-[#A1A1AA] mt-1">
            Demonstrate how the 2 of 3 agent voting system responds when one or two agents produce deliberately perturbed votes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <span className="text-xs text-[#71717A]">• Simulation dry run</span>
          <span className="text-xs text-[#71717A]">No blocklist or DB side effects</span>
        </div>
      </div>

      {/* Controls: Sample Selection, Scenario Options & Run Button */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end bg-[#20242B] border border-[#30343B] rounded-lg p-4">
        {/* Sample Dropdown */}
        <div className="lg:col-span-4">
          <label
            htmlFor="challenge-sample-select"
            className="block text-xs font-medium text-[#F3F4F6] mb-1.5"
          >
            Select NSL-KDD Test Sample
          </label>
          <select
            id="challenge-sample-select"
            value={selectedSampleId}
            onChange={(e) => setSelectedSampleId(e.target.value)}
            disabled={isLoading || samples.length === 0}
            className="soc-input w-full px-3 py-2 text-xs font-medium"
          >
            {samples.map((s) => (
              <option key={s.sample_id} value={s.sample_id}>
                {s.sample_id} — Actual: {s.ground_truth_label} ({s.metadata.protocol_type.toUpperCase()} / {s.metadata.service})
              </option>
            ))}
          </select>
        </div>

        {/* Scenario Pills */}
        <div className="lg:col-span-6">
          <label className="block text-xs font-medium text-[#F3F4F6] mb-1.5">
            Fault Scenario Selection
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            {SCENARIOS.map((sc) => {
              const active = scenario === sc.id;
              return (
                <button
                  key={sc.id}
                  type="button"
                  disabled={isLoading}
                  onClick={() => setScenario(sc.id)}
                  className={`p-2.5 rounded-lg border text-left transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#292E36] border-[#A5B4FC]/40 text-[#F3F4F6]'
                      : 'bg-[#181B20] hover:bg-[#20242B] border-[#30343B] text-[#A1A1AA] hover:text-[#F3F4F6]'
                  }`}
                >
                  <div className="text-xs font-medium">{sc.label}</div>
                  <div className="text-[11px] opacity-75 truncate mt-0.5">{sc.subtitle}</div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Action Button */}
        <div className="lg:col-span-2">
          <button
            type="button"
            onClick={handleRunChallenge}
            disabled={isLoading || !selectedSampleId}
            className="soc-btn-primary w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs disabled:opacity-50 cursor-pointer"
          >
            {isLoading ? (
              <>
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                <span>Running...</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>Run Challenge</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Error Banner */}
      {error && (
        <div className="p-3 rounded-lg bg-[#FB7185]/10 border border-[#FB7185]/30 text-[#F3F4F6] flex items-center gap-2.5 text-xs">
          <AlertTriangle className="w-4 h-4 text-[#FB7185] shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Results View */}
      {result && (
        <div className="space-y-4">
          {/* Decision Comparison Cards: Original vs Modified Consensus */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Original Consensus */}
            <div className="p-4 rounded-lg bg-[#20242B] border border-[#30343B] space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#A1A1AA]">
                  Original Consensus (Genuine ML)
                </span>
                <span className="text-xs text-[#71717A]">
                  Sample: <strong className="font-mono text-[#F3F4F6] font-medium">{result.sample_id}</strong>
                </span>
              </div>
              <div className="flex items-center justify-between pt-1">
                <div className="flex items-center gap-2">
                  <span
                    className={`w-2 h-2 rounded-full ${
                      result.original_consensus.consensus_decision === 'MALICIOUS'
                        ? 'bg-[#FB7185]'
                        : 'bg-[#34D399]'
                    }`}
                  />
                  <span className="font-medium text-sm text-[#F3F4F6]">
                    {result.original_consensus.consensus_decision === 'MALICIOUS' ? 'Threat detected' : 'Normal traffic'}
                  </span>
                </div>
                <span className="text-xs text-[#71717A]">
                  Malicious votes: <strong className="text-[#F3F4F6] font-medium">{result.original_consensus.malicious_votes} of 3</strong>
                </span>
              </div>
            </div>

            {/* Modified Consensus */}
            <div
              className={`p-4 rounded-lg border space-y-2 ${
                result.consensus_changed
                  ? 'bg-[#20242B] border-[#FBBF24]/40'
                  : 'bg-[#20242B] border-[#30343B]'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#A5B4FC]">
                  Modified Consensus (Under Challenge)
                </span>
                <span className="text-xs text-[#A1A1AA]">
                  {result.consensus_changed ? '• Decision Altered' : '• Decision Held (Tolerant)'}
                </span>
              </div>
              <div className="flex items-center justify-between pt-1">
                <div className="flex items-center gap-2">
                  <span
                    className={`w-2 h-2 rounded-full ${
                      result.challenge_consensus.consensus_decision === 'MALICIOUS'
                        ? 'bg-[#FB7185]'
                        : 'bg-[#34D399]'
                    }`}
                  />
                  <span className="font-medium text-sm text-[#F3F4F6]">
                    {result.challenge_consensus.consensus_decision === 'MALICIOUS' ? 'Threat detected' : 'Normal traffic'}
                  </span>
                </div>
                <span className="text-xs text-[#71717A]">
                  Malicious votes: <strong className="text-[#F3F4F6] font-medium">{result.challenge_consensus.malicious_votes} of 3</strong>
                </span>
              </div>
            </div>
          </div>

          {/* Three Agent Vote Breakdown: Genuine vs Simulated Overridden Votes */}
          <div className="space-y-2">
            <span className="text-xs font-medium text-[#F3F4F6] block">
              Agent Vote Comparison (Genuine ML Prediction vs Simulated Override)
            </span>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {agentOrder.map((aid, idx) => {
                const orig = result.original_predictions[aid];
                const chal = result.challenge_predictions[aid];
                const isOverridden = chal?.is_fault_injected;

                if (!orig || !orig.is_online) {
                  return (
                    <div
                      key={aid}
                      className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B] text-center space-y-1"
                    >
                      <span className="text-xs text-[#71717A] block">
                        Agent {idx + 1}
                      </span>
                      <span className="inline-flex items-center gap-1.5 text-xs text-[#FBBF24]">
                        <WifiOff className="w-3.5 h-3.5" /> Offline
                      </span>
                    </div>
                  );
                }

                return (
                  <div
                    key={aid}
                    className={`p-3.5 rounded-lg border text-xs space-y-2.5 transition-colors ${
                      isOverridden
                        ? 'bg-[#20242B] border-[#FBBF24]/40'
                        : 'bg-[#20242B] border-[#30343B]'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-[#F3F4F6]">
                        Agent {idx + 1} ({orig.model_key.replace('model_', 'Model ').toUpperCase()})
                      </span>
                      {isOverridden ? (
                        <span className="text-[11px] text-[#FBBF24] font-medium">
                          • Fault Injected
                        </span>
                      ) : (
                        <span className="text-[11px] text-[#71717A]">
                          Genuine ML
                        </span>
                      )}
                    </div>

                    <div className="space-y-1.5 pt-1">
                      <div className="flex items-center justify-between text-[#A1A1AA]">
                        <span>Original ML vote:</span>
                        <span
                          className={
                            orig.prediction === 1
                              ? 'text-[#FB7185] font-medium'
                              : 'text-[#34D399] font-medium'
                          }
                        >
                          {orig.prediction === 1 ? 'Threat (1)' : 'Normal (0)'}
                        </span>
                      </div>

                      <div className="flex items-center justify-between pt-1.5 border-t border-[#30343B]/60">
                        <span
                          className={
                            isOverridden ? 'text-[#FBBF24]' : 'text-[#A1A1AA]'
                          }
                        >
                          Simulated vote:
                        </span>
                        <span
                          className={
                            chal.prediction === 1
                              ? 'text-[#FB7185] font-medium'
                              : 'text-[#34D399] font-medium'
                          }
                        >
                          {chal.prediction === 1 ? 'Threat (1)' : 'Normal (0)'}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Explanation Box */}
          <div className="p-3.5 rounded-lg bg-[#20242B] border border-[#30343B] flex items-start gap-3 text-xs">
            {result.consensus_changed ? (
              <ShieldAlert className="w-4 h-4 text-[#FBBF24] shrink-0 mt-0.5" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-[#34D399] shrink-0 mt-0.5" />
            )}
            <div className="space-y-0.5">
              <span className="text-xs font-medium text-[#F3F4F6] block">
                Decision Outcome Explanation
              </span>
              <p className="text-[#A1A1AA] leading-relaxed">{buildExplanation(result)}</p>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
