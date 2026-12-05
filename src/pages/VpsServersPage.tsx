import React, { useState } from 'react';
import {
  Check,
  Copy,
  Cpu,
  HardDrive,
  KeyRound,
  MemoryStick,
  Plus,
  Server,
  ShieldOff,
  Trash2,
  X,
} from 'lucide-react';
import { BackendErrorPanel } from '../components/BackendErrorPanel';
import { useApp } from '../context/AppContext';
import type { NewServerPayload, ServerEnrollment, VpsServer } from '../types/security';
import {
  countryCodeToFlag,
  formatCompactNumber,
  formatRelativeTime,
  formatUptime,
  maskHostname,
  maskIp,
  maskLocation,
} from '../utils/format';

const REGION_PRESETS = [
  { label: 'Frankfurt, Germany', countryCode: 'DE', countryName: 'Germany', city: 'Frankfurt', latitude: 50.1109, longitude: 8.6821 },
  { label: 'Amsterdam, Netherlands', countryCode: 'NL', countryName: 'Netherlands', city: 'Amsterdam', latitude: 52.3676, longitude: 4.9041 },
  { label: 'New York, United States', countryCode: 'US', countryName: 'United States', city: 'New York', latitude: 40.7128, longitude: -74.006 },
  { label: 'Singapore, Singapore', countryCode: 'SG', countryName: 'Singapore', city: 'Singapore', latitude: 1.3521, longitude: 103.8198 },
  { label: 'Helsinki, Finland', countryCode: 'FI', countryName: 'Finland', city: 'Helsinki', latitude: 60.1699, longitude: 24.9384 },
  { label: 'Tokyo, Japan', countryCode: 'JP', countryName: 'Japan', city: 'Tokyo', latitude: 35.6762, longitude: 139.6503 },
  { label: 'London, United Kingdom', countryCode: 'GB', countryName: 'United Kingdom', city: 'London', latitude: 51.5072, longitude: -0.1276 },
];

const UsageBar: React.FC<{ label: string; value: number; icon: React.ComponentType<{ className?: string }> }> = ({
  label,
  value,
  icon: Icon,
}) => {
  const color =
    value >= 80 ? 'bg-red-500' : value >= 65 ? 'bg-amber-500' : 'bg-cyan-500';
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-[11px]">
        <span className="inline-flex items-center gap-1 text-slate-500 dark:text-slate-400">
          <Icon className="w-3 h-3" />
          <span>{label}</span>
        </span>
        <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-200">{value}%</span>
      </div>
      <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${Math.min(100, value)}%` }} />
      </div>
    </div>
  );
};

const COLLECTOR_LABELS: Record<string, string> = {
  caddy_access: 'Caddy access',
  caddy_runtime: 'Caddy runtime',
  firewall: 'Firewall',
  ssh: 'SSH',
  fail2ban: 'Fail2Ban',
};

const CollectorHealthPanel: React.FC<{ server: VpsServer }> = ({ server }) => {
  const health = server.agentHealth;
  const collectors = Object.entries(health?.collectors || {});
  const issues = collectors
    .filter(([, status]) => status.configured && (!status.active || status.detail))
    .map(([name, status]) => `${COLLECTOR_LABELS[name] || name}: ${status.detail || 'inactive'}`);
  return (
    <div className="space-y-2.5 rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50/70 dark:bg-slate-900/35 px-3 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
        <span>
          Agent <span className="font-mono text-slate-700 dark:text-slate-300">{server.agentVersion || 'unknown version'}</span>
        </span>
        <span>Last delivered: {formatRelativeTime(health?.lastDelivery || '')}</span>
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
        <span>Queue <strong className="font-mono">{formatCompactNumber(health?.queueDepth || 0)}</strong></span>
        <span>Dropped <strong className="font-mono text-amber-600 dark:text-amber-400">{formatCompactNumber(health?.droppedEvents || 0)}</strong></span>
        <span>Rejected <strong className="font-mono text-red-500 dark:text-red-400">{formatCompactNumber(health?.rejectedEvents || 0)}</strong></span>
        <span>Delivery failures <strong className="font-mono text-amber-600 dark:text-amber-400">{formatCompactNumber(health?.deliveryFailures || 0)}</strong></span>
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
        {collectors.length === 0 ? (
          <span className="text-slate-500">No agent collector health data yet</span>
        ) : (
          collectors.map(([name, status]) => (
            <span key={name} className="inline-flex items-center gap-1">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  !status.configured
                    ? 'bg-slate-400'
                    : status.active
                    ? 'bg-emerald-500'
                    : 'bg-red-500'
                }`}
              />
              <span className={status.active ? 'text-slate-600 dark:text-slate-300' : 'text-amber-600 dark:text-amber-400'}>
                {COLLECTOR_LABELS[name] || name}
              </span>
            </span>
          ))
        )}
      </div>
      {issues.length > 0 && (
        <div className="text-[11px] text-amber-700 dark:text-amber-300 leading-relaxed">
          {issues.join(' · ')}
        </div>
      )}
    </div>
  );
};

export default function VpsServersPage() {
  const {
    api,
    servers,
    serversLoading,
    serversError,
    refreshServers,
    addServer,
    removeServer,
    setSelectedServerId,
    setCurrentPage,
    settings,
  } = useApp();

  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardStep, setWizardStep] = useState<1 | 2 | 3>(1);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [enrollment, setEnrollment] = useState<ServerEnrollment | null>(null);
  const [credentialBusy, setCredentialBusy] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [formName, setFormName] = useState('');
  const [formHostname, setFormHostname] = useState('');
  const [formIp, setFormIp] = useState('');
  const [regionIndex, setRegionIndex] = useState(6);
  const [firewallBackend, setFirewallBackend] = useState<'ufw' | 'nftables' | 'iptables'>('nftables');
  const [enableCaddy, setEnableCaddy] = useState(true);
  const [enableSshMonitor, setEnableSshMonitor] = useState(true);
  const [mtlsEnabled, setMtlsEnabled] = useState(true);

  if (serversError && servers.length === 0) {
    return <BackendErrorPanel message={serversError} onRetry={() => void refreshServers()} />;
  }

  const p = settings.privacyMode;
  const region = REGION_PRESETS[regionIndex] || REGION_PRESETS[0];

  const dashboardOrigin = settings.apiBaseUrl || 'https://monitor.example.com';
  const agentConfigSnippet = `# /etc/xlab-agent/config.yaml (read-only collector, no remote shell)
server_url: "${dashboardOrigin}"
server_id: "generated-on-enrollment"
token_file: "/etc/xlab-agent/agent.token"
state_dir: "/var/lib/xlab-agent"
heartbeat_interval_seconds: 30
collectors:
  caddy_access_files: ${enableCaddy ? '["/var/log/caddy/access.json"]' : '[]'}
  firewall_files: ${firewallBackend === 'ufw' ? '["/var/log/ufw.log"]' : '[]'}
  firewall_engine: "${firewallBackend}"
  ssh_auth_files: ${enableSshMonitor ? '["/var/log/auth.log"]' : '[]'}
  journald:
    enabled: true
    ${enableSshMonitor ? 'ssh_units: ["ssh.service", "sshd.service"]' : 'ssh_units: []'}
resource_limits:
  max_cpu_percent: 10
  max_memory_mb: 128`;

  const installCommand =
    enrollment?.installCommand ||
    (enrollment
      ? `XLAB_ENROLLMENT_TOKEN='<one-time-token>' sudo -E ./agent/install.sh --server ${dashboardOrigin} --enable-caddy --enable-firewall --enable-ssh`
      : '');

  const copyText = async (text: string, field: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // Clipboard access can be denied; the value remains selectable.
    }
  };

  const handleCopySnippet = async () => {
    await copyText(agentConfigSnippet, 'snippet');
    setCopiedSnippet(true);
    setTimeout(() => setCopiedSnippet(false), 1800);
  };

  const openWizard = () => {
    setWizardStep(1);
    setEnrollment(null);
    setWizardOpen(true);
  };

  const handleRotateCredential = async (server: VpsServer) => {
    setCredentialBusy(server.id);
    try {
      const result = await api.rotateCredential(server.id);
      setEnrollment(result);
      setWizardStep(3);
      setWizardOpen(true);
    } catch (err) {
      window.alert(err instanceof Error ? err.message : 'Unable to rotate agent credential');
    } finally {
      setCredentialBusy(null);
    }
  };

  const handleRevokeCredential = async (server: VpsServer) => {
    if (!window.confirm(`Revoke the active agent credential for ${server.name}? The agent will stop ingesting until re-enrolled.`)) {
      return;
    }
    setCredentialBusy(server.id);
    try {
      await api.revokeCredential(server.id);
      await refreshServers();
    } catch (err) {
      window.alert(err instanceof Error ? err.message : 'Unable to revoke agent credential');
    } finally {
      setCredentialBusy(null);
    }
  };

  const handleCreateServer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formName.trim() || !formHostname.trim()) return;
    setSubmitting(true);
    try {
      const payload: NewServerPayload = {
        name: formName.trim(),
        hostname: formHostname.trim(),
        ipAddress: formIp.trim(),
        countryCode: region.countryCode,
        countryName: region.countryName,
        city: region.city,
        latitude: region.latitude,
        longitude: region.longitude,
        firewallBackend,
        enableCaddy,
        enableSshMonitor,
        mtlsEnabled,
      };
      const created = await addServer(payload);
      if (created.enrollment) {
        setEnrollment(created.enrollment);
        setWizardStep(3);
      } else {
        setWizardOpen(false);
        setWizardStep(1);
      }
    } catch (err) {
      window.alert(err instanceof Error ? err.message : 'Unable to register server');
    } finally {
      setSubmitting(false);
    }
  };

  const statusTone = (status: VpsServer['status']) =>
    status === 'online'
      ? 'text-emerald-600 dark:text-emerald-400'
      : status === 'degraded'
      ? 'text-amber-600 dark:text-amber-400'
      : 'text-red-500 dark:text-red-400';

  return (
    <div className="space-y-3 md:space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 md:gap-3">
        <div className="min-w-0">
          <h2 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100">
            Monitored VPS Infrastructure ({servers.length})
          </h2>
          <p className="text-[11px] sm:text-xs text-slate-500 dark:text-slate-400 line-clamp-2">
            Centralized health, agent heartbeat, Caddy, firewall, and SSH collector telemetry across remote Linux nodes
          </p>
        </div>
        <button
          type="button"
          onClick={openWizard}
          className="inline-flex w-full sm:w-auto justify-center items-center gap-2 px-4 py-2.5 sm:py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white transition-colors whitespace-nowrap cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          <span>Add VPS Server</span>
        </button>
      </div>

      {/* VPS Fleet Cards */}
      {serversLoading ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 md:gap-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="soc-panel rounded-xl h-72 animate-pulse" />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 md:gap-4">
          {servers.map((srv) => (
            <article key={srv.id} className="soc-panel rounded-xl p-3.5 md:p-5 flex flex-col gap-3 md:gap-4 min-w-0">
              {/* Top Title & Status */}
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-cyan-500 shrink-0" />
                    <h3 className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {srv.name}
                    </h3>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono">{maskHostname(srv.hostname, p)}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{maskIp(srv.ipAddress, p)}</span>
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    {countryCodeToFlag(srv.countryCode)} {maskLocation(srv.city, srv.countryName, p)} · {srv.os}
                  </div>
                </div>

                <div className="text-right shrink-0">
                  <div className={`text-xs font-semibold capitalize ${statusTone(srv.status)}`}>
                    {srv.status}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5 capitalize">
                    Agent: {srv.agentStatus}
                  </div>
                  <div className="font-mono tabular-nums text-[11px] text-slate-500">
                    Heartbeat: {formatRelativeTime(srv.lastHeartbeat)}
                  </div>
                </div>
              </div>

              {/* Resource Gauges */}
              <div className="grid grid-cols-3 gap-2 md:gap-3 pt-1">
                <UsageBar label="CPU" value={srv.cpuUsage} icon={Cpu} />
                <UsageBar label="RAM" value={srv.ramUsage} icon={MemoryStick} />
                <UsageBar label="Disk" value={srv.diskUsage} icon={HardDrive} />
              </div>

              {/* Traffic & Uptime Summary */}
              <div className="grid grid-cols-3 gap-2 py-2.5 md:py-3 border-y border-slate-200 dark:border-slate-800/80 text-[11px] md:text-xs">
                <div>
                  <div className="text-slate-500">Uptime</div>
                  <div className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                    {formatUptime(srv.uptimeSeconds)}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Incoming (24h)</div>
                  <div className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                    {formatCompactNumber(srv.incomingTraffic24h)}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Blocked (24h)</div>
                  <div className="font-mono tabular-nums font-medium text-red-500 dark:text-red-400 mt-0.5">
                    {formatCompactNumber(srv.blockedConnections24h)}
                  </div>
                </div>
              </div>

              <div className="hidden md:block">
                <CollectorHealthPanel server={srv} />
              </div>
              <details
                data-testid="server-diagnostics"
                className="md:hidden rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50/70 dark:bg-slate-900/35 px-3 py-2"
              >
                <summary className="cursor-pointer list-none flex items-center justify-between gap-2 text-[11px] font-medium text-slate-600 dark:text-slate-300">
                  <span>Agent diagnostics</span>
                  <span className="font-mono tabular-nums text-slate-500">
                    {srv.agentHealth?.queueDepth ? `Q ${srv.agentHealth.queueDepth}` : srv.agentVersion || 'details'}
                  </span>
                </summary>
                <div className="mt-2">
                  <CollectorHealthPanel server={srv} />
                </div>
              </details>

              {/* Collector Services Status + Actions */}
              <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-600 dark:text-slate-400">
                  <span>
                    Caddy process:{' '}
                    <strong
                      className={
                        srv.services.caddy === 'active'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : srv.services.caddy === 'degraded'
                          ? 'text-amber-500'
                          : 'text-slate-400'
                      }
                    >
                      {srv.services.caddy}
                    </strong>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    Firewall process:{' '}
                    <strong className="text-emerald-600 dark:text-emerald-400 uppercase">
                      {srv.services.firewallBackend}
                    </strong>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    SSH Monitor:{' '}
                    <strong
                      className={
                        srv.services.sshMonitor === 'active'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-slate-400'
                      }
                    >
                      {srv.services.sshMonitor}
                    </strong>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>mTLS: {srv.services.mtlsEnabled ? 'On' : 'Off'}</span>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedServerId(srv.id);
                      setCurrentPage('overview');
                    }}
                    className="min-h-9 inline-flex items-center text-cyan-600 dark:text-cyan-400 font-medium hover:underline cursor-pointer"
                  >
                    Filter Dashboard
                  </button>
                  {servers.length > 1 && (
                    <button
                      type="button"
                      onClick={() => void removeServer(srv.id)}
                      className="p-1.5 rounded-md text-slate-400 hover:text-red-500 hover:bg-red-500/10 transition-colors cursor-pointer"
                      aria-label={`Remove ${srv.name}`}
                      title="Remove server"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Add Server Wizard Modal */}
      {wizardOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-3 md:p-4 backdrop-blur-xs"
          onClick={() => setWizardOpen(false)}
        >
          <div
            className="w-full max-w-xl max-h-[calc(100dvh-1.5rem)] overflow-y-auto rounded-xl bg-white dark:bg-[#0b1120] border border-slate-200 dark:border-slate-800 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Add Remote VPS Server
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Step {wizardStep} of 3 · Configure lightweight read-only log collector agent
                </p>
              </div>
              <button
                type="button"
                onClick={() => setWizardOpen(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label="Close wizard"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreateServer} className="p-5 space-y-4">
              {wizardStep === 1 ? (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                    <label className="block space-y-1 text-xs">
                      <span className="font-medium text-slate-700 dark:text-slate-300">Server Name</span>
                      <input
                        type="text"
                        required
                        value={formName}
                        placeholder="uk-lon-edge-02"
                        onChange={(e) => setFormName(e.target.value)}
                        className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0d1527] font-mono text-slate-900 dark:text-slate-100"
                      />
                    </label>
                    <label className="block space-y-1 text-xs">
                      <span className="font-medium text-slate-700 dark:text-slate-300">Hostname</span>
                      <input
                        type="text"
                        required
                        value={formHostname}
                        placeholder="edge02.lon.example.com"
                        onChange={(e) => setFormHostname(e.target.value)}
                        className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0d1527] font-mono text-slate-900 dark:text-slate-100"
                      />
                    </label>
                    <label className="block space-y-1 text-xs">
                      <span className="font-medium text-slate-700 dark:text-slate-300">Server IP Address</span>
                      <input
                        type="text"
                        value={formIp}
                        placeholder="203.0.113.10 (optional)"
                        onChange={(e) => setFormIp(e.target.value)}
                        className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0d1527] font-mono text-slate-900 dark:text-slate-100"
                      />
                    </label>
                    <label className="block space-y-1 text-xs">
                      <span className="font-medium text-slate-700 dark:text-slate-300">Datacenter Location</span>
                      <select
                        value={regionIndex}
                        onChange={(e) => setRegionIndex(Number(e.target.value))}
                        className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
                      >
                        {REGION_PRESETS.map((r, idx) => (
                          <option key={r.label} value={idx}>
                            {r.label}
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>

                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-3">
                    <label className="block space-y-1 text-xs">
                      <span className="font-medium text-slate-700 dark:text-slate-300">Linux Firewall Backend</span>
                      <select
                        value={firewallBackend}
                        onChange={(e) => setFirewallBackend(e.target.value as 'ufw' | 'nftables' | 'iptables')}
                        className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
                      >
                        <option value="nftables">nftables (Recommended for Debian 12+)</option>
                        <option value="ufw">UFW (Ubuntu / Debian)</option>
                        <option value="iptables">iptables / netfilter</option>
                      </select>
                    </label>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
                      <label className="flex items-center gap-2 p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={enableCaddy}
                          onChange={(e) => setEnableCaddy(e.target.checked)}
                          className="accent-cyan-500"
                        />
                        <span>Caddy JSON Logs</span>
                      </label>
                      <label className="flex items-center gap-2 p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={enableSshMonitor}
                          onChange={(e) => setEnableSshMonitor(e.target.checked)}
                          className="accent-cyan-500"
                        />
                        <span>SSH / Fail2Ban</span>
                      </label>
                      <label className="flex items-center gap-2 p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={mtlsEnabled}
                          onChange={(e) => setMtlsEnabled(e.target.checked)}
                          className="accent-cyan-500"
                        />
                        <span>Enforce mTLS</span>
                      </label>
                    </div>
                  </div>

                  <div className="flex justify-end gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => setWizardOpen(false)}
                      className="px-4 py-2 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => setWizardStep(2)}
                      className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white cursor-pointer"
                    >
                      Next: Agent Configuration
                    </button>
                  </div>
                </>
              ) : wizardStep === 2 ? (
                <>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-700 dark:text-slate-300">
                        Generated Agent Configuration
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleCopySnippet()}
                        className="inline-flex items-center gap-1 text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                      >
                        {copiedSnippet ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        <span>{copiedSnippet ? 'Copied' : 'Copy YAML'}</span>
                      </button>
                    </div>
                    <pre className="rounded-lg bg-slate-950 text-slate-200 p-3.5 text-[11px] font-mono leading-relaxed overflow-x-auto border border-slate-800">
                      {agentConfigSnippet}
                    </pre>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      Deploy the lightweight agent directly on the target Linux host with your private CA-issued mTLS client certificate. Agent private keys are provisioned on-host and never stored in browser storage.
                    </p>
                  </div>

                  <div className="flex justify-between gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => setWizardStep(1)}
                      className="px-4 py-2 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
                    >
                      Back
                    </button>
                    <button
                      type="submit"
                      disabled={submitting}
                      className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
                    >
                      {submitting ? 'Registering...' : 'Register VPS Server'}
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 px-3.5 py-3 text-xs text-emerald-700 dark:text-emerald-300">
                    Server registered. Enroll the read-only agent with the one-time credential below.
                    The token is shown only in this response; store it in the agent token file and do not re-use it.
                  </div>
                  {enrollment && (
                    <div className="space-y-3 text-xs">
                      <div>
                        <div className="text-slate-500 dark:text-slate-400 mb-1">Server ID</div>
                        <div className="flex items-center gap-2">
                          <code className="flex-1 rounded-md bg-slate-950 text-slate-200 px-2.5 py-2 font-mono text-[11px] overflow-x-auto border border-slate-800">
                            {enrollment.serverId}
                          </code>
                          <button
                            type="button"
                            onClick={() => void copyText(enrollment.serverId, 'server-id')}
                            className="inline-flex items-center gap-1 text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                          >
                            {copiedField === 'server-id' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                            <span>{copiedField === 'server-id' ? 'Copied' : 'Copy'}</span>
                          </button>
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 dark:text-slate-400 mb-1">
                          One-time enrollment token
                        </div>
                        <div className="flex items-center gap-2">
                          <code className="flex-1 rounded-md bg-slate-950 text-amber-300 px-2.5 py-2 font-mono text-[11px] overflow-x-auto border border-slate-800">
                            {enrollment.token}
                          </code>
                          <button
                            type="button"
                            onClick={() => void copyText(enrollment.token, 'token')}
                            className="inline-flex items-center gap-1 text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                          >
                            {copiedField === 'token' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                            <span>{copiedField === 'token' ? 'Copied' : 'Copy'}</span>
                          </button>
                        </div>
                        <div className="mt-1 text-[11px] text-slate-500">
                          Expires {new Date(enrollment.expiresAt).toLocaleString()} · single use
                        </div>
                      </div>
                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-slate-500 dark:text-slate-400">Installation command</span>
                          <button
                            type="button"
                            onClick={() => void copyText(installCommand, 'install')}
                            className="inline-flex items-center gap-1 text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                          >
                            {copiedField === 'install' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                            <span>{copiedField === 'install' ? 'Copied' : 'Copy'}</span>
                          </button>
                        </div>
                        <pre className="rounded-lg bg-slate-950 text-slate-200 p-3.5 text-[11px] font-mono leading-relaxed overflow-x-auto border border-slate-800">
                          {installCommand || 'Run the installer from the repository agent/ directory.'}
                        </pre>
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                        The agent connects outbound over HTTPS, validates the server certificate, and never accepts remote commands.
                        The dashboard never executes installation commands remotely.
                      </p>
                    </div>
                  )}
                  <div className="flex justify-end gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => {
                        setWizardOpen(false);
                        setWizardStep(1);
                        setEnrollment(null);
                      }}
                      className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white cursor-pointer"
                    >
                      Done
                    </button>
                  </div>
                </>
              )}
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
