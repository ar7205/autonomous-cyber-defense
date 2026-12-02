import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  AlertTriangle,
  RefreshCw,
  BookOpen,
  X,
  ArrowRight,
  Sun,
  Moon,
  Settings,
} from 'lucide-react';
import { api } from './services/api.js';
import { useToast } from './context/ToastContext.jsx';
import Sidebar, { NAV_ITEMS } from './components/Sidebar.jsx';
import OverviewCards from './components/OverviewCards.jsx';
import TrafficAnalyzer from './components/TrafficAnalyzer.jsx';
import ConsensusPanel from './components/ConsensusPanel.jsx';
import AgentPanel from './components/AgentPanel.jsx';
import MitigationPanel from './components/MitigationPanel.jsx';
import ReplayPanel from './components/ReplayPanel.jsx';
import ChallengePanel from './components/ChallengePanel.jsx';
import IncidentHistoryPanel from './components/IncidentHistoryPanel.jsx';
import ActivityLog from './components/ActivityLog.jsx';
import PerformanceCharts from './components/PerformanceCharts.jsx';
import PhysicalSecurityPanel from './components/PhysicalSecurityPanel.jsx';
import HelpTooltip from './components/HelpTooltip.jsx';

const INCIDENTS_PAGE_SIZE = 10;

const DEMO_STEPS = [
  {
    step: 1,
    title: 'Analyze a traffic sample',
    description: 'Select an NSL-KDD test record and dispatch it for evaluation.',
    sectionId: 'traffic',
    actionLabel: 'Open Traffic Analysis',
  },
  {
    step: 2,
    title: 'Inspect the three-agent consensus',
    description: 'View the interactive topology, individual agent votes, and simulated response.',
    sectionId: 'agents',
    actionLabel: 'Open Security Agents',
  },
  {
    step: 3,
    title: 'Run a short prerecorded traffic replay',
    description: 'Stream a batch of test records sequentially through the consensus pipeline.',
    sectionId: 'replay',
    actionLabel: 'Open Attack Replay',
  },
  {
    step: 4,
    title: 'Try the one-agent fault challenge',
    description: 'Inject a simulated agent vote flip to verify 2-of-3 fault tolerance.',
    sectionId: 'challenge',
    actionLabel: 'Open Challenge Mode',
  },
  {
    step: 5,
    title: 'Review stored incident history',
    description: 'Click any recorded event to open the incident details drawer.',
    sectionId: 'incidents',
    actionLabel: 'Open Incident History',
  },
];

export default function App() {
  const [activeSection, setActiveSection] = useState('overview');
  const [showDemoGuide, setShowDemoGuide] = useState(false);

  // Settings Menu State
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const settingsMenuRef = useRef(null);
  const settingsButtonRef = useRef(null);

  // Close Settings on click outside or Escape
  useEffect(() => {
    if (!isSettingsOpen) return undefined;
    const handleClickOutside = (e) => {
      if (
        settingsMenuRef.current &&
        !settingsMenuRef.current.contains(e.target) &&
        settingsButtonRef.current &&
        !settingsButtonRef.current.contains(e.target)
      ) {
        setIsSettingsOpen(false);
      }
    };
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        setIsSettingsOpen(false);
        settingsButtonRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isSettingsOpen]);

  // Collapsible Sidebar State
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(() => {
    try {
      return localStorage.getItem('acd-sidebar-collapsed') === 'true';
    } catch {
      return false;
    }
  });

  const toggleSidebar = useCallback(() => {
    setIsSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('acd-sidebar-collapsed', String(next));
      } catch {}
      return next;
    });
  }, []);

  // Keyboard shortcut Ctrl+B / Cmd+B for sidebar toggle
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') {
        e.preventDefault();
        toggleSidebar();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [toggleSidebar]);

  // Dual-Theme State (Comfortable layout is permanent default)
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('acd-theme') === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });

  const { showToast } = useToast();

  useEffect(() => {
    try {
      localStorage.setItem('acd-theme', theme);
    } catch {}
    if (theme === 'light') {
      document.documentElement.classList.add('light');
      document.documentElement.classList.remove('dark');
    } else {
      document.documentElement.classList.add('dark');
      document.documentElement.classList.remove('light');
    }
  }, [theme]);

  const toggleTheme = () => {
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      showToast({
        type: 'info',
        title: `${next === 'light' ? 'Light' : 'Dark'} Theme Activated`,
        message: `Dashboard palette switched to ${next} mode.`,
      });
      return next;
    });
  };

  // Core backend states
  const [health, setHealth] = useState(null);
  const [agents, setAgents] = useState([]);
  const [blockedData, setBlockedData] = useState({
    total_blocked: 0,
    blocked_ids: [],
    blocked_sources: [],
  });
  const [logsData, setLogsData] = useState(null);
  const [metricsData, setMetricsData] = useState(null);

  // Traffic samples & analyzer state
  const [selectedCategory, setSelectedCategory] = useState('mixed');
  const [samples, setSamples] = useState([]);
  const [selectedSample, setSelectedSample] = useState(null);
  const [customSourceId, setCustomSourceId] = useState('');
  const [latestAnalysis, setLatestAnalysis] = useState(null);
  const [latestThreatAlert, setLatestThreatAlert] = useState(null);

  // Session counters & chronological session events (strictly current session)
  const [sessionAnalyzedCount, setSessionAnalyzedCount] = useState(0);
  const [sessionMaliciousCount, setSessionMaliciousCount] = useState(0);
  const [sessionEvents, setSessionEvents] = useState([]);
  const processedReplayKeysRef = useRef(new Set());

  // Incident Investigation Drawer state
  const [targetIncidentId, setTargetIncidentId] = useState(null);

  // Automated Traffic Replay state
  const [replayStatus, setReplayStatus] = useState(null);
  const [isStartingReplay, setIsStartingReplay] = useState(false);
  const [isStoppingReplay, setIsStoppingReplay] = useState(false);
  const [replayError, setReplayError] = useState(null);

  // SQLite Incident History state
  const [incidentsData, setIncidentsData] = useState(null);
  const [incidentsSummary, setIncidentsSummary] = useState(null);
  const [incidentPage, setIncidentPage] = useState(0);
  const [isLoadingIncidents, setIsLoadingIncidents] = useState(false);

  // Loading & feedback states
  const [isInitialLoading, setIsInitialLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isLoadingSamples, setIsLoadingSamples] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [togglingAgentId, setTogglingAgentId] = useState(null);
  const [isResettingBlocklist, setIsResettingBlocklist] = useState(false);
  const [isLoadingLogs, setIsLoadingLogs] = useState(false);

  const [backendError, setBackendError] = useState(null);
  const [analysisFeedback, setAnalysisFeedback] = useState(null);
  const [resetFeedback, setResetFeedback] = useState(null);

  // Sync SQLite incidents and summary
  const loadIncidents = useCallback(async (pageIndex = incidentPage) => {
    setIsLoadingIncidents(true);
    try {
      const offset = pageIndex * INCIDENTS_PAGE_SIZE;
      const [incList, incSum] = await Promise.all([
        api.getIncidents(INCIDENTS_PAGE_SIZE, offset),
        api.getIncidentsSummary(),
      ]);
      setIncidentsData(incList);
      setIncidentsSummary(incSum);
    } catch {
      // Non-fatal if incidents endpoint fails independently
    } finally {
      setIsLoadingIncidents(false);
    }
  }, [incidentPage]);

  // Sync operational state (health, agents, blocklist, logs, incidents)
  const syncOperationalState = useCallback(async () => {
    const [healthRes, agentsRes, blockedRes, logsRes, incList, incSum] = await Promise.all([
      api.getHealth(),
      api.getAgents(),
      api.getBlockedSources(),
      api.getLogs(50),
      api.getIncidents(INCIDENTS_PAGE_SIZE, incidentPage * INCIDENTS_PAGE_SIZE),
      api.getIncidentsSummary(),
    ]);
    setHealth(healthRes);
    setAgents(agentsRes.agents || []);
    setBlockedData(blockedRes);
    setLogsData(logsRes);
    setIncidentsData(incList);
    setIncidentsSummary(incSum);
    setBackendError(null);
  }, [incidentPage]);

  // Ingest new replay events into current session counters without duplication
  const ingestReplayResults = useCallback((statusObj) => {
    if (!statusObj || !statusObj.session_id || !Array.isArray(statusObj.recent_results)) {
      return;
    }
    const newEvents = [];
    for (const r of statusObj.recent_results) {
      const key = `${statusObj.session_id}-${r.seq}`;
      if (!processedReplayKeysRef.current.has(key)) {
        processedReplayKeysRef.current.add(key);
        newEvents.push({
          sample_id: r.sample_id,
          source_id: r.source_id,
          consensus_decision: r.consensus_decision,
          malicious_votes: r.malicious_votes,
          online_agents: r.online_agents,
          attack_family: r.attack_family,
          action: r.action,
          timestamp: r.timestamp,
        });
      }
    }

    if (newEvents.length > 0) {
      const newMalCount = newEvents.filter((e) => e.consensus_decision === 'MALICIOUS').length;
      setSessionAnalyzedCount((prev) => prev + newEvents.length);
      if (newMalCount > 0) {
        setSessionMaliciousCount((prev) => prev + newMalCount);
        const lastMal = [...newEvents].reverse().find((e) => e.consensus_decision === 'MALICIOUS');
        if (lastMal) {
          setLatestThreatAlert({
            sample_id: lastMal.sample_id,
            source_id: lastMal.source_id,
            malicious_votes: lastMal.malicious_votes,
            online_agents: lastMal.online_agents,
            action: lastMal.action,
            attack_family: lastMal.attack_family,
            reason: `Replay detection: ${lastMal.malicious_votes} of ${lastMal.online_agents} online agents voted MALICIOUS during session ${statusObj.session_id}.`,
            timestamp: lastMal.timestamp,
          });
        }
      }
      setSessionEvents((prev) => [...prev, ...newEvents]);
    }
  }, []);

  // Load traffic samples for category
  const loadSamples = useCallback(async (category) => {
    setIsLoadingSamples(true);
    try {
      const res = await api.getTrafficSamples(category, 12);
      const list = res.samples || [];
      setSamples(list);
      if (list.length > 0) {
        setSelectedSample(list[0]);
        setCustomSourceId(list[0].default_source_id);
      }
      setBackendError(null);
    } catch (err) {
      setBackendError(err.message || 'Failed to load traffic samples.');
    } finally {
      setIsLoadingSamples(false);
    }
  }, []);

  // Initial load on mount
  useEffect(() => {
    let mounted = true;
    async function initializeDashboard() {
      setIsInitialLoading(true);
      try {
        const [
          healthRes,
          agentsRes,
          blockedRes,
          logsRes,
          metricsRes,
          samplesRes,
          replayRes,
          incListRes,
          incSumRes,
        ] = await Promise.all([
          api.getHealth(),
          api.getAgents(),
          api.getBlockedSources(),
          api.getLogs(50),
          api.getMetrics(),
          api.getTrafficSamples('mixed', 12),
          api.getReplayStatus(),
          api.getIncidents(INCIDENTS_PAGE_SIZE, 0),
          api.getIncidentsSummary(),
        ]);
        if (!mounted) return;
        setHealth(healthRes);
        setAgents(agentsRes.agents || []);
        setBlockedData(blockedRes);
        setLogsData(logsRes);
        setMetricsData(metricsRes);
        setReplayStatus(replayRes);
        setIncidentsData(incListRes);
        setIncidentsSummary(incSumRes);

        // Pre-mark any pre-existing replay results so a fresh browser refresh starts session counters at 0
        if (replayRes?.session_id && Array.isArray(replayRes.recent_results) && replayRes.status !== 'RUNNING') {
          for (const r of replayRes.recent_results) {
            processedReplayKeysRef.current.add(`${replayRes.session_id}-${r.seq}`);
          }
        }

        const sampleList = samplesRes.samples || [];
        setSamples(sampleList);
        if (sampleList.length > 0) {
          setSelectedSample(sampleList[0]);
          setCustomSourceId(sampleList[0].default_source_id);
        }
        setBackendError(null);
      } catch (err) {
        if (!mounted) return;
        setBackendError(
          err.message || 'Unable to connect to FastAPI backend at http://127.0.0.1:8000.'
        );
      } finally {
        if (mounted) setIsInitialLoading(false);
      }
    }
    initializeDashboard();
    return () => {
      mounted = false;
    };
  }, []);

  // Poll replay status periodically ONLY while replay is RUNNING
  useEffect(() => {
    if (replayStatus?.status !== 'RUNNING') {
      return undefined;
    }

    let active = true;
    const timer = setInterval(async () => {
      try {
        const st = await api.getReplayStatus();
        if (!active) return;
        setReplayStatus(st);
        ingestReplayResults(st);

        if (st.status !== 'RUNNING') {
          clearInterval(timer);
          await syncOperationalState();
          showToast({
            type: 'success',
            title: `Replay ${st.status === 'COMPLETED' ? 'Completed' : 'Finished'}`,
            message: `Session ${st.session_id}: Processed ${st.records_processed} records (${st.malicious_detected} threats flagged).`,
          });
        }
      } catch (err) {
        if (!active) return;
        setReplayError(err.message || 'Replay status polling error.');
        clearInterval(timer);
      }
    }, 550);

    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [replayStatus?.status, ingestReplayResults, syncOperationalState]);

  // Refresh all data manually
  const handleRefreshAll = async () => {
    setIsRefreshing(true);
    try {
      await syncOperationalState();
      const rep = await api.getReplayStatus();
      setReplayStatus(rep);
      if (!metricsData) {
        const m = await api.getMetrics();
        setMetricsData(m);
      }
      if (samples.length === 0) {
        await loadSamples(selectedCategory);
      }
    } catch (err) {
      setBackendError(err.message || 'Failed to sync with backend.');
      showToast({
        type: 'error',
        title: 'Sync Failed',
        message: err.message || 'Failed to connect to backend server.',
      });
    } finally {
      setIsRefreshing(false);
    }
  };

  // Navigate to section directly (for Overview CTA buttons)
  const handleNavigateSection = (sectionId) => {
    setActiveSection(sectionId);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  // Category filter change
  const handleSelectCategory = async (category) => {
    setSelectedCategory(category);
    setAnalysisFeedback(null);
    await loadSamples(category);
  };

  // Sample selection change
  const handleSelectSample = (sample) => {
    setSelectedSample(sample);
    setCustomSourceId(sample.default_source_id);
    setAnalysisFeedback(null);
  };

  // Toggle agent availability
  const handleToggleAgent = async (agentId, targetOnline) => {
    setTogglingAgentId(agentId);
    setAnalysisFeedback(null);
    try {
      await api.updateAgentStatus(agentId, targetOnline);
      await syncOperationalState();

      if (!targetOnline) {
        showToast({
          type: 'warning',
          title: 'Agent Offline',
          message: `${agentId.replace('_', ' ').toUpperCase()} toggled offline. Voting pool reduced.`,
        });
      } else {
        showToast({
          type: 'success',
          title: 'Agent Restored',
          message: `${agentId.replace('_', ' ').toUpperCase()} restored online. All 3 agents active.`,
        });
      }
    } catch (err) {
      setAnalysisFeedback({
        type: 'error',
        message: `Failed to update ${agentId}: ${err.message}`,
      });
      showToast({
        type: 'error',
        title: 'Agent Toggle Failed',
        message: `Failed to update ${agentId}: ${err.message}`,
      });
    } finally {
      setTogglingAgentId(null);
    }
  };

  // Analyze selected traffic sample
  const handleAnalyzeTraffic = async () => {
    if (!selectedSample) return;
    setIsAnalyzing(true);
    setAnalysisFeedback(null);
    setResetFeedback(null);

    try {
      const effectiveSource =
        customSourceId && customSourceId.trim()
          ? customSourceId.trim()
          : selectedSample.default_source_id;

      const result = await api.analyzeTraffic(selectedSample.sample_id, effectiveSource);
      setLatestAnalysis(result);

      // Update session counters & session event stream
      setSessionAnalyzedCount((prev) => prev + 1);
      if (result.consensus_decision === 'MALICIOUS') {
        setSessionMaliciousCount((prev) => prev + 1);
        setLatestThreatAlert({
          sample_id: result.sample_id,
          source_id: result.source_id,
          malicious_votes: result.malicious_votes,
          online_agents: result.online_agents,
          action: result.action,
          attack_family: result.attack_family?.predicted_family || null,
          reason: result.consensus?.reason,
          timestamp: result.timestamp,
        });
      }

      setSessionEvents((prev) => [
        ...prev,
        {
          sample_id: result.sample_id,
          source_id: result.source_id,
          consensus_decision: result.consensus_decision,
          malicious_votes: result.malicious_votes,
          online_agents: result.online_agents,
          attack_family: result.attack_family?.predicted_family || null,
          action: result.action,
          timestamp: result.timestamp,
        },
      ]);

      if (result.was_already_blocked) {
        setAnalysisFeedback({
          type: 'info',
          message: `Source '${result.source_id}' is already on the virtual blocklist. Traffic was dropped at the pre-mitigation filter.`,
        });
        showToast({
          type: 'warning',
          title: 'Traffic Filtered',
          message: `Source '${result.source_id}' was dropped by pre-mitigation filter.`,
        });
      } else if (result.consensus_decision === 'MALICIOUS') {
        setAnalysisFeedback({
          type: 'info',
          message: `Analysis complete for ${result.sample_id} (${result.source_id}): Consensus = ${result.consensus_decision} | Action = ${result.action}`,
        });
        showToast({
          type: 'warning',
          title: 'Malicious Threat Detected',
          message: `Source '${result.source_id}' isolated. Consensus reached (${result.malicious_votes}/${result.online_agents} votes • ${result.attack_family?.predicted_family || 'Threat'}).`,
        });
      } else if (result.consensus_decision === 'INSUFFICIENT_AGENTS') {
        setAnalysisFeedback({
          type: 'info',
          message: `Analysis complete for ${result.sample_id} (${result.source_id}): Consensus = ${result.consensus_decision} | Action = ${result.action}`,
        });
        showToast({
          type: 'warning',
          title: 'Voting Fail-Safe',
          message: `Fewer than 2 agents online. Threat response suspended under fail-safe rules.`,
        });
      } else {
        setAnalysisFeedback({
          type: 'info',
          message: `Analysis complete for ${result.sample_id} (${result.source_id}): Consensus = ${result.consensus_decision} | Action = ${result.action}`,
        });
        showToast({
          type: 'success',
          title: 'Traffic Analysis Completed',
          message: `Sample ${result.sample_id} evaluated as Normal traffic. Action: Permitted.`,
        });
      }

      await syncOperationalState();
    } catch (err) {
      setAnalysisFeedback({
        type: 'error',
        message: `Traffic analysis failed: ${err.message}`,
      });
      showToast({
        type: 'error',
        title: 'Analysis Failed',
        message: err.message || 'Traffic analysis request failed.',
      });
    } finally {
      setIsAnalyzing(false);
    }
  };

  // Start Automated Replay
  const handleStartReplay = async (count, intervalSeconds, category) => {
    setIsStartingReplay(true);
    setReplayError(null);
    try {
      const statusRes = await api.startReplay(count, intervalSeconds, category);
      setReplayStatus(statusRes);
      ingestReplayResults(statusRes);
      showToast({
        type: 'info',
        title: 'Attack Replay Started',
        message: `Streaming ${count} records (${category}) with ${intervalSeconds}s interval.`,
      });
    } catch (err) {
      setReplayError(err.message || 'Failed to start automated replay.');
      showToast({
        type: 'error',
        title: 'Replay Failed to Start',
        message: err.message || 'Failed to start automated replay.',
      });
    } finally {
      setIsStartingReplay(false);
    }
  };

  // Stop Automated Replay
  const handleStopReplay = async () => {
    setIsStoppingReplay(true);
    setReplayError(null);
    try {
      const statusRes = await api.stopReplay();
      setReplayStatus(statusRes);
      ingestReplayResults(statusRes);
      await syncOperationalState();
      showToast({
        type: 'info',
        title: 'Attack Replay Stopped',
        message: `Session ${statusRes.session_id} manually stopped at ${statusRes.records_processed} records.`,
      });
    } catch (err) {
      setReplayError(err.message || 'Failed to stop replay.');
      showToast({
        type: 'error',
        title: 'Replay Stop Error',
        message: err.message || 'Failed to stop replay.',
      });
    } finally {
      setIsStoppingReplay(false);
    }
  };

  // Handle SQLite Incident Page Change
  const handleIncidentPageChange = async (newPage) => {
    setIncidentPage(newPage);
    await loadIncidents(newPage);
  };

  // Reset virtual blocklist
  const handleResetBlocklist = async () => {
    setIsResettingBlocklist(true);
    setResetFeedback(null);
    try {
      const res = await api.resetBlocklist();
      setResetFeedback(res.message || 'Active virtual blocklist cleared.');
      await syncOperationalState();
      showToast({
        type: 'success',
        title: 'Virtual Blocklist Cleared',
        message: 'All synthetic sources have been unblocked.',
      });
    } catch (err) {
      setAnalysisFeedback({
        type: 'error',
        message: `Failed to reset blocklist: ${err.message}`,
      });
      showToast({
        type: 'error',
        title: 'Blocklist Reset Failed',
        message: err.message || 'Failed to clear blocklist.',
      });
    } finally {
      setIsResettingBlocklist(false);
    }
  };

  // Refresh logs only
  const handleRefreshLogs = async () => {
    setIsLoadingLogs(true);
    try {
      const logsRes = await api.getLogs(50);
      setLogsData(logsRes);
    } catch (err) {
      setBackendError(err.message);
    } finally {
      setIsLoadingLogs(false);
    }
  };

  const onlineAgentsCount = agents.filter((a) => a.is_online).length;
  const blockedCount = blockedData?.total_blocked ?? 0;
  const currentNavMeta =
    NAV_ITEMS.find((item) => item.id === activeSection) || NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#0D0F12] text-[#F3F4F6] flex flex-col lg:flex-row">
      {/* Left Persistent Sidebar */}
      <Sidebar
        activeSection={activeSection}
        onSelectSection={handleNavigateSection}
        health={health}
        backendError={backendError}
        isRefreshing={isRefreshing}
        onRefreshAll={handleRefreshAll}
        replayRunning={replayStatus?.status === 'RUNNING'}
        isCollapsed={isSidebarCollapsed}
        onToggleCollapse={toggleSidebar}
      />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Persistent Header */}
        <header className="sticky top-0 z-20 bg-[#0D0F12]/90 backdrop-blur-md border-b border-white/[0.05] px-6 md:px-8 py-3 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <h2 className="text-base font-semibold text-[#F3F4F6] tracking-tight">
              {currentNavMeta.label}
            </h2>
            <span className="text-xs text-[#71717A] hidden sm:inline">
              • Prerecorded Simulation
            </span>
          </div>

          <div className="flex items-center gap-3 text-xs">
            {/* Subtle Backend Connection Status Indicator */}
            {!backendError && health ? (
              <span
                className="inline-flex items-center gap-2 px-2.5 py-1 text-xs text-[#A1A1AA]"
                title="FastAPI Backend Online"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-[#34D399]" />
                <span className="hidden sm:inline">API Online</span>
              </span>
            ) : (
              <span
                className="inline-flex items-center gap-2 px-2.5 py-1 text-xs text-[#FB7185]"
                title="FastAPI Backend Offline"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-[#FB7185]" />
                <span>API Offline</span>
              </span>
            )}

            {/* Consolidated Settings Dropdown */}
            <div className="relative">
              <button
                ref={settingsButtonRef}
                type="button"
                onClick={() => setIsSettingsOpen((prev) => !prev)}
                title="Settings &amp; Preferences"
                aria-label="Settings"
                aria-haspopup="menu"
                aria-expanded={isSettingsOpen}
                className={`p-2 rounded-lg border transition-colors cursor-pointer ${
                  isSettingsOpen
                    ? 'bg-[#20242B] text-[#F3F4F6] border-[#30343B]'
                    : 'bg-[#181B20] hover:bg-[#20242B] text-[#A1A1AA] hover:text-[#F3F4F6] border-[#272A30]'
                }`}
              >
                <Settings className="w-4 h-4" />
              </button>

              {isSettingsOpen && (
                <div
                  ref={settingsMenuRef}
                  role="menu"
                  aria-orientation="vertical"
                  className="absolute right-0 mt-2 w-60 rounded-xl bg-[#181B20] border border-[#30343B] p-1.5 shadow-xl z-50 animate-in fade-in zoom-in-95 duration-100 text-xs"
                >
                  <div className="px-3 py-2 border-b border-white/[0.05] text-[11px] font-medium text-[#71717A]">
                    Settings
                  </div>

                  {/* Switch Light / Dark Theme */}
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      toggleTheme();
                    }}
                    className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-left text-[#F3F4F6] hover:bg-[#20242B] transition-colors cursor-pointer"
                  >
                    <div className="flex items-center gap-2.5">
                      {theme === 'dark' ? (
                        <Sun className="w-4 h-4 text-[#FBBF24]" />
                      ) : (
                        <Moon className="w-4 h-4 text-[#A5B4FC]" />
                      )}
                      <span>Appearance</span>
                    </div>
                    <span className="text-[11px] font-medium text-[#A1A1AA] capitalize">
                      {theme}
                    </span>
                  </button>

                  {/* Open / Close Demo Guide */}
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setShowDemoGuide((prev) => !prev);
                      setIsSettingsOpen(false);
                    }}
                    className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-left text-[#F3F4F6] hover:bg-[#20242B] transition-colors cursor-pointer"
                  >
                    <div className="flex items-center gap-2.5">
                      <BookOpen className="w-4 h-4 text-[#A5B4FC]" />
                      <span>Demo Guide</span>
                    </div>
                    <span className="text-[11px] text-[#A1A1AA]">
                      {showDemoGuide ? 'Visible' : 'Hidden'}
                    </span>
                  </button>

                  {/* Refresh Workspace Data */}
                  <button
                    type="button"
                    role="menuitem"
                    disabled={isRefreshing}
                    onClick={() => {
                      handleRefreshAll();
                      setIsSettingsOpen(false);
                    }}
                    className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-left text-[#F3F4F6] hover:bg-[#20242B] transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <div className="flex items-center gap-2.5">
                      <RefreshCw
                        className={`w-4 h-4 text-[#A1A1AA] ${
                          isRefreshing ? 'animate-spin text-[#A5B4FC]' : ''
                        }`}
                      />
                      <span>Refresh Data</span>
                    </div>
                    <span className="text-[11px] text-[#71717A]">
                      {isRefreshing ? 'Syncing...' : 'Sync'}
                    </span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Dedicated Main Content View */}
        <main className="p-6 md:p-8 xl:p-10 max-w-[1600px] w-full mx-auto">
          {/* Guided Demo Mode Panel */}
          {showDemoGuide && (
            <div className="mb-6 soc-card p-5 space-y-4">
              <div className="flex items-start justify-between gap-4 border-b border-white/[0.05] pb-3">
                <div>
                  <div className="flex items-center gap-2">
                    <BookOpen className="w-4 h-4 text-[#A5B4FC]" />
                    <h3 className="text-sm font-semibold text-[#F3F4F6]">
                      Demonstration Walkthrough
                    </h3>
                    <span className="text-xs text-[#71717A] ml-1 font-normal">
                      • 5 Steps
                    </span>
                  </div>
                  <p className="text-xs text-[#A1A1AA] mt-1">
                    Follow these steps to demonstrate the cyber defense pipeline. Click any step to open its view.
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => setShowDemoGuide(false)}
                  title="Close Demo Guide"
                  className="p-1.5 rounded-lg text-[#71717A] hover:text-[#F3F4F6] hover:bg-[#20242B] transition-colors cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
                {DEMO_STEPS.map((item) => {
                  const isCurrentView = activeSection === item.sectionId;
                  return (
                    <div
                      key={item.step}
                      className={`p-3.5 rounded-xl border flex flex-col justify-between gap-3 transition-colors duration-150 ${
                        isCurrentView
                          ? 'bg-[#20242B] border-[#30343B]'
                          : 'bg-[#181B20] border-[#272A30]'
                      }`}
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] font-semibold text-[#A1A1AA]">
                            Step {item.step}
                          </span>
                          {isCurrentView && (
                            <span className="text-[10px] font-medium text-[#34D399]">
                              Current
                            </span>
                          )}
                        </div>
                        <h4 className="text-xs font-semibold text-[#F3F4F6] leading-snug">
                          {item.title}
                        </h4>
                        <p className="text-[11px] text-[#A1A1AA] leading-relaxed">
                          {item.description}
                        </p>
                      </div>

                      <button
                        type="button"
                        onClick={() => handleNavigateSection(item.sectionId)}
                        className="inline-flex items-center justify-between gap-1.5 w-full px-2.5 py-1.5 rounded-lg text-xs font-medium bg-[#20242B] hover:bg-[#292E36] text-[#F3F4F6] border border-[#30343B] transition-colors cursor-pointer"
                      >
                        <span className="truncate">{item.actionLabel}</span>
                        <ArrowRight className="w-3 h-3 text-[#A5B4FC] shrink-0" />
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Backend Connection Error Banner */}
          {backendError && (
            <div className="mb-6 p-5 rounded-xl bg-[#FB7185]/10 border border-[#FB7185]/35 text-[#F1F5F9] flex flex-wrap items-center justify-between gap-4 shadow-lg">
              <div className="flex items-start gap-3.5">
                <AlertTriangle className="w-5 h-5 text-[#FB7185] shrink-0 mt-0.5" />
                <div>
                  <h3 className="text-sm font-semibold text-[#FB7185]">
                    FastAPI Backend Connection Error
                  </h3>
                  <p className="text-xs text-[#F1F5F9]/90 mt-1">{backendError}</p>
                  <p className="text-xs font-mono text-[#94A3B8] mt-1.5">
                    Start server: python -m uvicorn backend.src.api:app --host 127.0.0.1 --port 8000 --workers 1
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleRefreshAll}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-[#FB7185] hover:bg-[#f43f5e] text-slate-950 transition-colors cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Retry Connection</span>
              </button>
            </div>
          )}

          {isInitialLoading ? (
            <div className="py-24 text-center space-y-3">
              <RefreshCw className="w-7 h-7 text-[#4F8CFF] animate-spin mx-auto" />
              <p className="text-sm font-semibold text-[#F1F5F9]">
                Initializing Autonomous Cyber Defense System...
              </p>
              <p className="text-xs text-[#94A3B8] font-mono">
                Connecting to {api.baseUrl}
              </p>
            </div>
          ) : (
            <>
              {/* VIEW 1: OVERVIEW */}
              {activeSection === 'overview' && (
                <OverviewCards
                  sessionAnalyzedCount={sessionAnalyzedCount}
                  sessionMaliciousCount={sessionMaliciousCount}
                  blockedCount={blockedCount}
                  onlineAgentsCount={onlineAgentsCount}
                  configuredAgentsCount={agents.length || 3}
                  sessionEvents={sessionEvents}
                  latestThreatAlert={latestThreatAlert}
                  onDismissAlert={() => setLatestThreatAlert(null)}
                  onNavigate={handleNavigateSection}
                />
              )}

              {/* VIEW 2: TRAFFIC ANALYSIS */}
              {activeSection === 'traffic' && (
                <div className="space-y-6">
                  <div>
                    <h2 className="text-lg font-semibold text-[#F1F5F9] tracking-tight">
                      Traffic Analysis &amp; Consensus Verdict
                    </h2>
                    <p className="text-sm text-[#94A3B8] mt-1">
                      Inspect individual NSL-KDD test traffic records, evaluate 2-of-3 voting consensus, and view predicted attack-family probabilities.
                    </p>
                  </div>

                  <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
                    <div className="xl:col-span-6 flex">
                      <TrafficAnalyzer
                        samples={samples}
                        selectedCategory={selectedCategory}
                        onSelectCategory={handleSelectCategory}
                        selectedSample={selectedSample}
                        onSelectSample={handleSelectSample}
                        customSourceId={customSourceId}
                        onChangeSourceId={setCustomSourceId}
                        isLoadingSamples={isLoadingSamples}
                        isAnalyzing={isAnalyzing}
                        onAnalyze={handleAnalyzeTraffic}
                        analysisFeedback={analysisFeedback}
                        blockedIds={blockedData?.blocked_ids || []}
                      />
                    </div>

                    <div className="xl:col-span-6 flex">
                      <ConsensusPanel
                        latestAnalysis={latestAnalysis}
                        agents={agents}
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* VIEW 3: SECURITY AGENTS & SIMULATED MITIGATION */}
              {activeSection === 'agents' && (
                <div className="space-y-6">
                  <AgentPanel
                    agents={agents}
                    latestAnalysis={latestAnalysis}
                    togglingAgentId={togglingAgentId}
                    onToggleAgent={handleToggleAgent}
                  />

                  <MitigationPanel
                    blockedData={blockedData}
                    latestAnalysis={latestAnalysis}
                    isResetting={isResettingBlocklist}
                    onResetBlocklist={handleResetBlocklist}
                    resetFeedback={resetFeedback}
                  />
                </div>
              )}

              {/* VIEW 4: AUTOMATED TRAFFIC REPLAY */}
              {activeSection === 'replay' && (
                <div className="space-y-6">
                  <ReplayPanel
                    replayStatus={replayStatus}
                    isStartingReplay={isStartingReplay}
                    isStoppingReplay={isStoppingReplay}
                    replayError={replayError}
                    onStartReplay={handleStartReplay}
                    onStopReplay={handleStopReplay}
                  />
                </div>
              )}

              {/* VIEW 5: CHALLENGE MODE (FAULT INJECTION) */}
              {activeSection === 'challenge' && (
                <div className="space-y-6">
                  <ChallengePanel
                    samples={samples}
                    activeSample={selectedSample}
                  />
                </div>
              )}

              {/* VIEW 6: INCIDENT HISTORY */}
              {activeSection === 'incidents' && (
                <div className="space-y-6">
                  <IncidentHistoryPanel
                    incidentsData={incidentsData}
                    incidentsSummary={incidentsSummary}
                    isLoadingIncidents={isLoadingIncidents}
                    incidentPage={incidentPage}
                    pageSize={INCIDENTS_PAGE_SIZE}
                    onPageChange={handleIncidentPageChange}
                    onRefreshIncidents={() => loadIncidents(incidentPage)}
                    targetIncidentId={targetIncidentId}
                    onClearTargetIncidentId={() => setTargetIncidentId(null)}
                  />

                  <details className="group soc-card px-5 py-4">
                    <summary className="flex items-center justify-between cursor-pointer text-xs font-semibold text-[#F1F5F9] hover:text-white select-none">
                      <span>View In-Memory Mitigation &amp; Agent Activity Audit Log</span>
                      <span className="text-[10px] text-[#38BDF8] group-open:rotate-180 transition-transform">
                        ▼
                      </span>
                    </summary>
                    <div className="mt-4">
                      <ActivityLog
                        logsData={logsData}
                        isLoadingLogs={isLoadingLogs}
                        onRefreshLogs={handleRefreshLogs}
                      />
                    </div>
                  </details>
                </div>
              )}

              {/* VIEW 7: INTERACTIVE ANALYTICS */}
              {activeSection === 'analytics' && (
                <div className="space-y-6">
                  <PerformanceCharts
                    metricsData={metricsData}
                    isLoadingMetrics={isInitialLoading}
                    incidentsSummary={incidentsSummary}
                    incidentsList={incidentsData?.incidents || []}
                    sessionEvents={sessionEvents}
                    theme={theme}
                  />
                </div>
              )}

              {/* VIEW 8: OPTIONAL PHYSICAL SECURITY MONITORING */}
              {activeSection === 'physical' && (
                <div className="space-y-6">
                  <PhysicalSecurityPanel />
                </div>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
