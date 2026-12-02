import React from 'react';
import {
  Shield,
  LayoutDashboard,
  Radio,
  Cpu,
  PlayCircle,
  FlaskConical,
  Database,
  BarChart3,
  Camera,
  RefreshCw,
  PanelLeftClose,
  PanelLeftOpen,
} from 'lucide-react';

export const NAV_ITEMS = [
  {
    id: 'overview',
    label: 'Overview',
    subtitle: 'System telemetry & session activity',
    icon: LayoutDashboard,
  },
  {
    id: 'traffic',
    label: 'Traffic Analysis',
    subtitle: 'Benchmark record analysis & consensus verdict',
    icon: Radio,
  },
  {
    id: 'agents',
    label: 'Security Agents',
    subtitle: 'Agent status, voting & threat isolation',
    icon: Cpu,
  },
  {
    id: 'replay',
    label: 'Attack Replay',
    subtitle: 'Automated sequential traffic simulation',
    icon: PlayCircle,
  },
  {
    id: 'challenge',
    label: 'Challenge Mode',
    subtitle: 'Fault-injection & consensus resilience testing',
    icon: FlaskConical,
  },
  {
    id: 'incidents',
    label: 'Incident History',
    subtitle: 'Saved incident records & simulation audits',
    icon: Database,
  },
  {
    id: 'analytics',
    label: 'Analytics',
    subtitle: 'Model evaluation & threat distribution',
    icon: BarChart3,
  },
  {
    id: 'physical',
    label: 'Physical Security',
    subtitle: 'Optional local OpenCV restricted-zone monitoring',
    icon: Camera,
  },
];

export default function Sidebar({
  activeSection,
  onSelectSection,
  health,
  backendError,
  isRefreshing,
  onRefreshAll,
  replayRunning = false,
  isCollapsed = false,
  onToggleCollapse,
}) {
  const onlineAgents = health?.online_agents ?? 0;
  const configuredAgents = health?.configured_agents ?? 3;
  const isHealthy = !backendError && health?.status === 'healthy';

  return (
    <aside
      className={`w-full shrink-0 bg-[#0E1420] border-b lg:border-b-0 lg:border-r border-white/[0.07] flex flex-col justify-between lg:sticky lg:top-0 lg:h-screen z-30 select-none transition-[width] duration-200 ease-in-out ${
        isCollapsed ? 'lg:w-[72px]' : 'lg:w-64'
      }`}
      aria-label="Main Navigation Sidebar"
    >
      <div>
        {/* Brand Header */}
        <div
          className={`px-4 py-4 flex items-center justify-between border-b border-white/[0.05] ${
            isCollapsed ? 'lg:flex-col lg:gap-3 lg:items-center lg:px-2' : ''
          }`}
        >
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="w-8 h-8 rounded-lg bg-[#20242B] border border-[#30343B] flex items-center justify-center shrink-0 shadow-sm"
              title="Cyber Defense — Multi-Agent Security System"
            >
              <Shield className="w-4 h-4 text-[#A5B4FC]" />
            </div>

            {!isCollapsed && (
              <div className="min-w-0">
                <span className="text-sm font-semibold tracking-tight text-[#F3F4F6] block leading-tight truncate">
                  Cyber Defense
                </span>
                <span className="text-[11px] text-[#71717A] block leading-tight truncate mt-0.5">
                  Multi-Agent Security System
                </span>
              </div>
            )}
          </div>

          {/* Desktop Collapse / Expand Button */}
          {onToggleCollapse && (
            <button
              type="button"
              onClick={onToggleCollapse}
              title={isCollapsed ? 'Expand sidebar (Ctrl+B)' : 'Collapse sidebar (Ctrl+B)'}
              aria-label={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className="hidden lg:inline-flex items-center justify-center p-1.5 rounded-lg text-[#71717A] hover:text-[#F3F4F6] hover:bg-[#20242B] transition-colors cursor-pointer"
            >
              {isCollapsed ? (
                <PanelLeftOpen className="w-4 h-4 text-[#A5B4FC]" />
              ) : (
                <PanelLeftClose className="w-4 h-4" />
              )}
            </button>
          )}

          {/* Mobile Sync Button */}
          <button
            type="button"
            onClick={onRefreshAll}
            disabled={isRefreshing}
            className="lg:hidden inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-[#181B20] text-[#F3F4F6] border border-[#30343B]"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-[#A5B4FC]' : ''}`} />
            <span>Sync</span>
          </button>
        </div>

        {/* View Navigation */}
        <nav
          className={`py-3 space-y-1 flex lg:block overflow-x-auto lg:overflow-visible gap-1 ${
            isCollapsed ? 'px-2' : 'px-3'
          }`}
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            const showReplayPulse = item.id === 'replay' && replayRunning;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                title={isCollapsed ? `${item.label} — ${item.subtitle}` : undefined}
                aria-label={item.label}
                aria-current={isActive ? 'page' : undefined}
                className={`group relative w-auto shrink-0 flex items-center rounded-lg text-[13px] font-medium transition-all duration-150 cursor-pointer ${
                  isCollapsed
                    ? 'lg:w-full lg:justify-center p-2.5'
                    : 'lg:w-full justify-between gap-3 px-3.5 py-2.5'
                } ${
                  isActive
                    ? 'bg-[#20242B] text-[#F3F4F6] border border-[#30343B] shadow-sm'
                    : 'text-[#A1A1AA] hover:text-[#F3F4F6] hover:bg-[#20242B]/60 border border-transparent'
                }`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  <Icon
                    className={`w-4 h-4 shrink-0 transition-colors duration-150 ${
                      isActive ? 'text-[#A5B4FC]' : 'text-[#71717A] group-hover:text-[#F3F4F6]'
                    }`}
                  />
                  {!isCollapsed && <span className="whitespace-nowrap truncate">{item.label}</span>}
                </div>

                {showReplayPulse && !isCollapsed && (
                  <span className="inline-flex items-center gap-1.5 text-[10px] font-medium px-1.5 py-0.5 rounded bg-[#FBBF24]/10 text-[#FBBF24] border border-[#FBBF24]/20">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#FBBF24] animate-pulse" />
                    Live
                  </span>
                )}

                {showReplayPulse && isCollapsed && (
                  <span
                    className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-[#FBBF24] animate-pulse"
                    title="Traffic Replay Running"
                  />
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Persistent Bottom Engine Status */}
      <div className="hidden lg:block p-3 border-t border-white/[0.05]">
        {isCollapsed ? (
          <div
            className="flex flex-col items-center justify-center p-2 rounded-lg bg-[#181B20] border border-[#272A30] cursor-default"
            title={`FastAPI Server: ${
              backendError ? 'Offline' : isHealthy ? 'Connected' : 'Degraded'
            }\nAgents Online: ${health ? `${onlineAgents} of ${configuredAgents}` : '—'}`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                backendError
                  ? 'bg-[#FB7185]'
                  : isHealthy
                  ? 'bg-[#34D399]'
                  : 'bg-[#FBBF24]'
              }`}
            />
          </div>
        ) : (
          <div className="px-3 py-2.5 rounded-lg bg-[#181B20] border border-[#272A30] space-y-1.5 text-xs">
            <div className="flex items-center justify-between text-[#71717A]">
              <span>FastAPI Server</span>
              <span className="inline-flex items-center gap-1.5 text-[#F3F4F6] font-medium">
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    backendError
                      ? 'bg-[#FB7185]'
                      : isHealthy
                      ? 'bg-[#34D399]'
                      : 'bg-[#FBBF24]'
                  }`}
                />
                {backendError ? 'Offline' : isHealthy ? 'Connected' : 'Degraded'}
              </span>
            </div>

            <div className="flex items-center justify-between text-[#71717A]">
              <span>Agents Online</span>
              <span className="text-[#F3F4F6] font-medium">
                {health ? `${onlineAgents} of ${configuredAgents} Online` : '—'}
              </span>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
