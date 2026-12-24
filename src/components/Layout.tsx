import React, { useState } from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Eye,
  EyeOff,
  Flame,
  Globe,
  LayoutDashboard,
  Menu,
  Search,
  Server,
  Settings,
  Shield,
  Terminal,
  Waypoints,
  X,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import type { NavigationPage, TimeRangePreset } from '../types/security';
import { BrandLogo } from './BrandLogo';
import { EventDetailDrawer } from './EventDetailDrawer';
import { OfflineIndicator, PWAInstallButton } from './PWAControls';

interface NavItem {
  id: NavigationPage;
  label: string;
  shortLabel: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', shortLabel: 'Overview', icon: LayoutDashboard },
  { id: 'threat-map', label: 'Live Threat Map', shortLabel: 'Map', icon: Globe },
  { id: 'events', label: 'Security Events', shortLabel: 'Events', icon: Activity },
  { id: 'caddy', label: 'Caddy Analytics', shortLabel: 'Caddy', icon: Waypoints },
  { id: 'firewall', label: 'Firewall Analytics', shortLabel: 'Firewall', icon: Flame },
  { id: 'ssh', label: 'SSH Activity', shortLabel: 'SSH', icon: Terminal },
  { id: 'ip-intel', label: 'IP Intelligence', shortLabel: 'IP Intel', icon: Search },
  { id: 'servers', label: 'VPS Servers', shortLabel: 'Servers', icon: Server },
  { id: 'settings', label: 'Settings', shortLabel: 'Settings', icon: Settings },
];

const MOBILE_BOTTOM_TABS: NavigationPage[] = ['overview', 'threat-map', 'events', 'servers', 'settings'];

const TIME_PRESETS: Array<{ id: TimeRangePreset; label: string }> = [
  { id: '1h', label: '1h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
  { id: 'custom', label: 'Custom' },
];

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const {
    currentPage,
    setCurrentPage,
    selectedServerId,
    setSelectedServerId,
    timeRange,
    setTimeRange,
    settings,
    togglePrivacyMode,
    servers,
    connectionState,
    connectionDetail,
    appVersion,
  } = useApp();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [showCustomDates, setShowCustomDates] = useState(false);

  const activeNav = NAV_ITEMS.find((n) => n.id === currentPage) || NAV_ITEMS[0];

  const handleSelectPreset = (preset: TimeRangePreset) => {
    if (preset === 'custom') {
      const today = new Date().toISOString().slice(0, 10);
      const weekAgo = new Date(Date.now() - 6 * 86400000).toISOString().slice(0, 10);
      setTimeRange({
        preset: 'custom',
        customStart: timeRange.customStart || weekAgo,
        customEnd: timeRange.customEnd || today,
      });
      setShowCustomDates(true);
    } else {
      setTimeRange({ preset });
      setShowCustomDates(false);
    }
  };

  const receiving = connectionState === 'connected' || connectionState === 'polling';
  const connectionColor =
    receiving
      ? 'text-emerald-500'
      : connectionState === 'demo'
      ? 'text-cyan-400'
      : connectionState === 'connecting'
      ? 'text-amber-400'
      : 'text-red-400';

  const connectionLabel =
    connectionState === 'connected'
      ? 'Live Backend'
      : connectionState === 'polling'
      ? 'Every 10 seconds'
      : connectionState === 'demo'
      ? 'Demo Mode'
      : connectionState === 'connecting'
      ? 'Connecting'
      : 'Disconnected';
  const mobileConnectionLabel =
    connectionState === 'connected'
      ? 'Live'
      : connectionState === 'polling'
      ? 'Every 10s'
      : connectionState === 'demo'
      ? 'Demo'
      : connectionState === 'connecting'
      ? 'Connecting'
      : 'Offline';

  return (
    <div className="min-h-screen flex soc-canvas-bg text-slate-900 dark:text-slate-100">
      {/* Desktop Collapsible Left Sidebar */}
      <aside
        data-testid="desktop-sidebar"
        className={`hidden md:flex flex-col shrink-0 border-r border-slate-200 dark:border-slate-800/85 bg-white/95 dark:bg-[#080d1b]/95 transition-[width] duration-200 sticky top-0 h-screen z-30 ${
          collapsed ? 'w-[72px]' : 'w-[248px]'
        }`}
      >
        {/* Brand Header */}
        <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800/80">
          <button
            type="button"
            onClick={() => setCurrentPage('overview')}
            className="flex items-center gap-2.5 min-w-0 text-left cursor-pointer"
          >
            <BrandLogo size={32} className="shrink-0" />
            {!collapsed && (
              <div className="min-w-0">
                <div className="font-display font-bold text-sm tracking-tight text-slate-900 dark:text-slate-100 truncate">
                  xLab Threat Monitor
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  See the traffic. Understand the threat.
                </div>
              </div>
            )}
          </button>
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/80 transition-colors shrink-0 cursor-pointer"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto py-3 px-2.5 space-y-0.5" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = currentPage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setCurrentPage(item.id)}
                title={collapsed ? item.label : undefined}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-[13px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-cyan-500/12 text-cyan-700 dark:text-cyan-300'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-cyan-600 dark:text-cyan-400' : ''}`} />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </button>
            );
          })}
        </nav>

        {/* Sidebar Footer: Connection Status & App Version */}
        <div className="p-3 border-t border-slate-200 dark:border-slate-800/80 space-y-2.5">
          {!collapsed ? (
            <>
              <div className="text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className={`font-medium flex items-center gap-1.5 ${connectionColor}`}>
                    <span
                      className={`w-2 h-2 rounded-full ${
                        receiving
                          ? 'bg-emerald-500'
                          : connectionState === 'demo'
                          ? 'bg-cyan-400'
                          : connectionState === 'connecting'
                          ? 'bg-amber-400'
                          : 'bg-red-500'
                      }`}
                    />
                    {connectionLabel}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">{appVersion}</span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate" title={connectionDetail}>
                  {connectionDetail}
                </p>
              </div>
              <PWAInstallButton compact />
            </>
          ) : (
            <div className="flex flex-col items-center gap-1.5" title={`${connectionLabel} · ${appVersion}`}>
              <span
                className={`w-2.5 h-2.5 rounded-full ${
                  receiving
                    ? 'bg-emerald-500'
                    : connectionState === 'demo'
                    ? 'bg-cyan-400'
                    : 'bg-red-500'
                }`}
              />
              <span className="font-mono text-[10px] text-slate-500">{appVersion}</span>
            </div>
          )}
        </div>
      </aside>

      {/* Mobile Slide-Over Navigation Drawer */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-50 md:hidden bg-black/60 backdrop-blur-xs"
          onClick={() => setMobileMenuOpen(false)}
        >
          <aside
            className="w-72 h-full bg-white dark:bg-[#080d1b] border-r border-slate-200 dark:border-slate-800 flex flex-col p-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between pb-4 border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2.5">
                <BrandLogo size={30} />
                <div>
                  <div className="font-display font-bold text-sm">xLab Threat Monitor</div>
                  <div className="text-[11px] text-slate-500">{appVersion}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label="Close navigation menu"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="py-3 border-b border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Filters
              </div>
              <label className="block space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                <span>VPS server</span>
                <select
                  value={selectedServerId}
                  onChange={(e) => setSelectedServerId(e.target.value)}
                  aria-label="Filter by VPS server"
                  className="w-full h-10 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] px-2.5 text-xs font-medium text-slate-800 dark:text-slate-200"
                >
                  <option value="all">All VPS Servers ({servers.length})</option>
                  {servers.map((srv) => (
                    <option key={srv.id} value={srv.id}>
                      {srv.name} ({srv.countryCode})
                    </option>
                  ))}
                </select>
              </label>
              <label className="block space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                <span>Time range</span>
                <select
                  value={timeRange.preset}
                  onChange={(e) => handleSelectPreset(e.target.value as TimeRangePreset)}
                  aria-label="Time range"
                  className="w-full h-10 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] px-2.5 text-xs font-medium text-slate-800 dark:text-slate-200"
                >
                  <option value="1h">Last 1h</option>
                  <option value="24h">Last 24h</option>
                  <option value="7d">Last 7d</option>
                  <option value="30d">Last 30d</option>
                  <option value="custom">Custom</option>
                </select>
              </label>
            </div>

            <nav className="flex-1 overflow-y-auto py-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = currentPage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setCurrentPage(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-cyan-500/12 text-cyan-600 dark:text-cyan-300'
                        : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div className={`text-xs font-medium ${connectionColor}`}>
                {connectionLabel} · {connectionDetail}
              </div>
              <PWAInstallButton compact />
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Command Bar */}
        <header className="sticky top-[env(safe-area-inset-top)] z-20 bg-white/92 dark:bg-[#070c18]/92 backdrop-blur-md border-b border-slate-200 dark:border-slate-800/85">
          <div data-testid="mobile-header" className="md:hidden h-14 px-3 flex items-center gap-2">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="p-2 -ml-1 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <BrandLogo size={22} className="shrink-0" />
            <div className="min-w-0 flex-1">
              <div className="font-display text-[13px] font-semibold tracking-tight text-slate-900 dark:text-slate-100 truncate">
                xLab Threat Monitor
              </div>
            </div>
            <span
              className={`inline-flex items-center gap-1 text-[10px] font-semibold shrink-0 ${connectionColor}`}
              title={connectionDetail}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  receiving
                    ? 'bg-emerald-500'
                    : connectionState === 'demo'
                    ? 'bg-cyan-400'
                    : connectionState === 'connecting'
                    ? 'bg-amber-400'
                    : 'bg-red-500'
                }`}
              />
              {mobileConnectionLabel}
            </span>
            <button
              type="button"
              onClick={togglePrivacyMode}
              className={`h-9 w-9 inline-flex items-center justify-center rounded-lg border transition-colors shrink-0 ${
                settings.privacyMode
                  ? 'border-cyan-500/50 bg-cyan-500/12 text-cyan-700 dark:text-cyan-300'
                  : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-700 dark:text-slate-300'
              }`}
              aria-label="Toggle Privacy Mode"
              aria-pressed={settings.privacyMode}
              title="Toggle Privacy Mode to mask sensitive telemetry"
            >
              {settings.privacyMode ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>

          <div data-testid="desktop-header" className="hidden md:flex px-4 lg:px-6 py-0 h-16 flex-wrap md:flex-nowrap items-center justify-between gap-3">
            {/* Left: Mobile menu + Page Context */}
            <div className="flex items-center gap-2 md:gap-3 min-w-0 flex-1 md:flex-none">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="md:hidden p-2 -ml-1 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
                aria-label="Open navigation"
              >
                <Menu className="w-5 h-5" />
              </button>
              <div className="flex items-center gap-2 md:hidden shrink-0">
                <BrandLogo size={24} />
              </div>
              <div className="min-w-0 flex-1">
                <h1
                  data-testid="page-title"
                  title={activeNav.label}
                  className="font-display text-[15px] leading-tight md:text-base lg:text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100 truncate"
                >
                  {activeNav.label}
                </h1>
                <p className="md:hidden text-[10px] leading-tight text-slate-500 dark:text-slate-400 truncate">
                  {connectionLabel}
                </p>
              </div>
              {settings.demoMode && (
                <span className="hidden lg:inline text-xs font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap shrink-0">
                  · Demonstration Mode
                </span>
              )}
            </div>

            {/* Right: VPS Selector, Time Range, Quick Privacy Toggle */}
            <div className="flex items-center gap-2 w-full md:w-auto md:shrink-0 order-3 md:order-none">
              {/* Global VPS Selector */}
              <select
                value={selectedServerId}
                onChange={(e) => setSelectedServerId(e.target.value)}
                aria-label="Filter by VPS server"
                className="h-10 md:h-9 min-w-0 flex-1 md:flex-none md:max-w-[185px] rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] px-2.5 text-xs font-medium text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 cursor-pointer"
              >
                <option value="all">All VPS Servers ({servers.length})</option>
                {servers.map((srv) => (
                  <option key={srv.id} value={srv.id}>
                    {srv.name} ({srv.countryCode})
                  </option>
                ))}
              </select>

              {/* Global Time Filter (Desktop) */}
              <div
                className="hidden lg:flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-100 dark:bg-[#0d1527] border border-slate-200 dark:border-slate-800"
                role="group"
                aria-label="Time range filter"
              >
                {TIME_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleSelectPreset(preset.id)}
                    className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      timeRange.preset === preset.id
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-cyan-300 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              {/* Compact Time Filter (Mobile / Tablet) */}
              <select
                value={timeRange.preset}
                onChange={(e) => handleSelectPreset(e.target.value as TimeRangePreset)}
                aria-label="Time range"
                className="lg:hidden h-10 md:h-9 w-[104px] md:w-auto shrink-0 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] px-2 text-xs font-medium text-slate-800 dark:text-slate-200"
              >
                <option value="1h">Last 1h</option>
                <option value="24h">Last 24h</option>
                <option value="7d">Last 7d</option>
                <option value="30d">Last 30d</option>
                <option value="custom">Custom</option>
              </select>

              {/* Quick Privacy Mode Toggle for Safe Screenshots */}
              <button
                type="button"
                onClick={togglePrivacyMode}
                className={`h-10 md:h-9 w-10 md:w-auto inline-flex items-center justify-center md:justify-start gap-1.5 px-0 md:px-3 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  settings.privacyMode
                    ? 'border-cyan-500/50 bg-cyan-500/12 text-cyan-700 dark:text-cyan-300'
                    : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
                title="Toggle Privacy Mode to mask IPs, hostnames, and server locations for screenshots"
                aria-pressed={settings.privacyMode}
              >
                {settings.privacyMode ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                <span className="hidden lg:inline">{settings.privacyMode ? 'Privacy On' : 'Privacy'}</span>
              </button>

              <div className="hidden xl:block">
                <PWAInstallButton compact />
              </div>
            </div>
          </div>

          {/* Custom Date Range Inline Row */}
          {(showCustomDates || timeRange.preset === 'custom') && (
            <div className="px-3 md:px-4 lg:px-6 py-2 border-t border-slate-200 dark:border-slate-800/80 bg-slate-50/90 dark:bg-[#0a1020] flex flex-wrap items-center gap-2 md:gap-3 text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-300">Custom Range:</span>
              <label className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                <span>From</span>
                <input
                  type="date"
                  value={timeRange.customStart || ''}
                  onChange={(e) =>
                    setTimeRange({
                      ...timeRange,
                      preset: 'custom',
                      customStart: e.target.value,
                    })
                  }
                  className="min-w-0 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                <span>To</span>
                <input
                  type="date"
                  value={timeRange.customEnd || ''}
                  onChange={(e) =>
                    setTimeRange({
                      ...timeRange,
                      preset: 'custom',
                      customEnd: e.target.value,
                    })
                  }
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </label>
            </div>
          )}

          {/* Subtle Privacy Mode Notice Bar */}
          {settings.privacyMode && (
            <div className="px-3 md:px-4 lg:px-6 py-1.5 border-t border-cyan-500/20 bg-cyan-500/8 flex items-start md:items-center justify-between gap-2 text-[10px] md:text-[11px] text-cyan-800 dark:text-cyan-300">
              <div className="flex items-center gap-2">
                <Shield className="w-3.5 h-3.5 shrink-0" />
                <span>
                  Privacy Mode enabled — Source IPs, VPS IPs, hostnames, domains, and precise server locations are masked.
                </span>
              </div>
              <button
                type="button"
                onClick={togglePrivacyMode}
                className="font-medium underline hover:no-underline whitespace-nowrap ml-3 cursor-pointer"
              >
                Disable
              </button>
            </div>
          )}
        </header>

        {/* Main Workspace Scrollable Viewport */}
        <main className="flex-1 px-3 py-3 md:p-6 pb-[calc(5.5rem+env(safe-area-inset-bottom))] md:pb-8 w-full min-w-0">
          {children}
        </main>
      </div>

      {/* Mobile Bottom Navigation Bar */}
      <nav
        data-testid="mobile-bottom-nav"
        aria-label="Mobile navigation"
        className="md:hidden fixed bottom-0 inset-x-0 z-30 bg-white/95 dark:bg-[#080d1b]/95 backdrop-blur-md border-t border-slate-200 dark:border-slate-800 pb-safe"
      >
        <div className="grid grid-cols-5 h-14 min-h-14">
          {MOBILE_BOTTOM_TABS.map((id) => {
            const item = NAV_ITEMS.find((n) => n.id === id)!;
            const Icon = item.icon;
            const active = currentPage === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setCurrentPage(id)}
                className={`flex flex-col items-center justify-center gap-0.5 text-[11px] font-medium transition-colors cursor-pointer ${
                  active
                    ? 'text-cyan-600 dark:text-cyan-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{item.shortLabel}</span>
              </button>
            );
          })}
        </div>
      </nav>

      <EventDetailDrawer />
      <OfflineIndicator />
    </div>
  );
};
