import React, { useEffect, useState } from 'react';
import { Check, EyeOff, KeyRound, LogOut, RefreshCw, Server, Shield, Smartphone } from 'lucide-react';
import { BrandLogo } from '../components/BrandLogo';
import { PWAInstallButton } from '../components/PWAControls';
import { useApp } from '../context/AppContext';
import type { AppSettings, SystemStatus } from '../types/security';
import { formatCompactNumber, formatRelativeTime } from '../utils/format';

function formatBytes(value: number): string {
  if (value >= 1024 * 1024 * 1024) return `${(value / (1024 * 1024 * 1024)).toFixed(1)} GB`;
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
}

export default function SettingsPage() {
  const { api, settings, updateSettings, servers, setCurrentPage, appVersion, connectionState, connectionDetail } = useApp();
  const [apiUrl, setApiUrl] = useState(settings.apiBaseUrl);
  const [wsUrl, setWsUrl] = useState(settings.wsBaseUrl);
  const [savedNotice, setSavedNotice] = useState(false);
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [systemStatusError, setSystemStatusError] = useState<string | null>(null);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordNotice, setPasswordNotice] = useState<string | null>(null);
  const [localAuth, setLocalAuth] = useState(false);

  useEffect(() => {
    try {
      setLocalAuth(sessionStorage.getItem('xlab_auth_mode') === 'local');
    } catch {
      setLocalAuth(false);
    }
  }, []);

  const handleChangePassword = async (event: React.FormEvent) => {
    event.preventDefault();
    setPasswordNotice(null);
    if (newPassword !== confirmPassword) {
      setPasswordNotice('New passwords do not match');
      return;
    }
    try {
      await api.changePassword(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPasswordNotice('Password updated. Other sessions were revoked.');
    } catch (err) {
      setPasswordNotice(err instanceof Error ? err.message : 'Unable to change password');
    }
  };

  const handleLogout = async () => {
    await api.logout();
    window.location.reload();
  };

  useEffect(() => {
    let cancelled = false;
    if (settings.demoMode) {
      setSystemStatus(null);
      setSystemStatusError(null);
      return () => {
        cancelled = true;
      };
    }
    api
      .getSystemStatus()
      .then((status) => {
        if (!cancelled) {
          setSystemStatus(status);
          setSystemStatusError(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setSystemStatus(null);
          setSystemStatusError(err instanceof Error ? err.message : 'Storage status unavailable');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [api, settings.demoMode, settings.apiBaseUrl]);

  const handleSaveEndpoints = async (e: React.FormEvent) => {
    e.preventDefault();
    await updateSettings({ apiBaseUrl: apiUrl.trim(), wsBaseUrl: wsUrl.trim() });
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2000);
  };

  return (
    <div className="max-w-6xl space-y-3 md:space-y-5">
      {/* Brand Summary Header */}
      <div className="soc-panel rounded-xl p-3.5 md:p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <BrandLogo size={42} />
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-100">
              xLab Threat Monitor <span className="font-mono text-xs font-normal text-slate-500">{appVersion}</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              See the traffic. Understand the threat. · Connection: {connectionState} ({connectionDetail})
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setCurrentPage('servers')}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer"
        >
          <Server className="w-3.5 h-3.5 text-cyan-500" />
          <span>Manage VPS Fleet ({servers.length})</span>
        </button>
      </div>

      {localAuth && (
        <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Local Administrator Session
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Opaque server-side session with CSRF protection. Change the password or sign out.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleLogout()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign out</span>
            </button>
          </div>
          <form onSubmit={handleChangePassword} className="grid grid-cols-1 sm:grid-cols-3 gap-3.5 text-xs">
            <label className="block space-y-1">
              <span className="font-medium text-slate-700 dark:text-slate-300">Current password</span>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                autoComplete="current-password"
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="block space-y-1">
              <span className="font-medium text-slate-700 dark:text-slate-300">New password</span>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="block space-y-1">
              <span className="font-medium text-slate-700 dark:text-slate-300">Confirm new password</span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <div className="sm:col-span-3 flex flex-wrap items-center justify-between gap-2">
              <p className={`text-[11px] ${passwordNotice?.includes('updated') ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}`}>
                {passwordNotice || 'Passwords are stored as scrypt hashes; session tokens are hashed server-side.'}
              </p>
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>Update password</span>
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Backend API & Demonstration Mode */}
      <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Self-Hosted FastAPI Backend Integration
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Leave endpoints empty for same-origin deployment behind Caddy + mTLS, or specify a custom backend URL.
            </p>
          </div>
          <label className="inline-flex items-center gap-2.5 text-xs font-medium cursor-pointer">
            <input
              type="checkbox"
              checked={settings.demoMode}
              onChange={(e) => void updateSettings({ demoMode: e.target.checked })}
              className="w-4 h-4 accent-cyan-500"
            />
            <span className="text-slate-800 dark:text-slate-200">Demonstration Mode</span>
          </label>
        </div>

        <form onSubmit={handleSaveEndpoints} className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">Backend API Base URL</span>
              <input
                type="text"
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
                placeholder="Same-origin (/api/*)"
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] font-mono text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">WebSocket Stream URL</span>
              <input
                type="text"
                value={wsUrl}
                onChange={(e) => setWsUrl(e.target.value)}
                placeholder="Same-origin (wss://<host>/ws/events)"
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] font-mono text-slate-900 dark:text-slate-100"
              />
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              When Demonstration Mode is disabled, unreachable endpoints report an explicit error instead of falling back to mock data.
            </p>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white transition-colors cursor-pointer"
            >
              {savedNotice ? <Check className="w-3.5 h-3.5" /> : <RefreshCw className="w-3.5 h-3.5" />}
              <span>{savedNotice ? 'Saved' : 'Save Endpoints'}</span>
            </button>
          </div>
        </form>
      </section>

      {/* Dashboard Telemetry, Map & Retention */}
      <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
          Dashboard, Map & Retention Preferences
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 text-xs">
          <label className="block space-y-1">
            <span className="font-medium text-slate-700 dark:text-slate-300">Refresh Interval</span>
            <select
              value={settings.refreshIntervalSec}
              onChange={(e) =>
                void updateSettings({ refreshIntervalSec: Number(e.target.value) as AppSettings['refreshIntervalSec'] })
              }
              className="w-full h-9 px-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
            >
              <option value={5}>Every 5 seconds</option>
              <option value={15}>Every 15 seconds</option>
              <option value={30}>Every 30 seconds</option>
              <option value={60}>Every 60 seconds</option>
            </select>
          </label>

          <label className="block space-y-1">
            <span className="font-medium text-slate-700 dark:text-slate-300">Map Animation Speed</span>
            <select
              value={settings.mapAnimationSpeed}
              onChange={(e) =>
                void updateSettings({ mapAnimationSpeed: Number(e.target.value) as AppSettings['mapAnimationSpeed'] })
              }
              className="w-full h-9 px-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
            >
              <option value={0.5}>0.5x (Calm)</option>
              <option value={1}>1.0x (Standard)</option>
              <option value={1.5}>1.5x (Fast)</option>
              <option value={2}>2.0x (High Throughput)</option>
            </select>
          </label>

          <label className="block space-y-1">
            <span className="font-medium text-slate-700 dark:text-slate-300">Data Retention Period</span>
            <select
              value={settings.dataRetentionDays}
              onChange={(e) =>
                void updateSettings({ dataRetentionDays: Number(e.target.value) as AppSettings['dataRetentionDays'] })
              }
              className="w-full h-9 px-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
            >
              <option value={7}>7 days</option>
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
              <option value={180}>180 days</option>
            </select>
          </label>

          <label className="block space-y-1">
            <span className="font-medium text-slate-700 dark:text-slate-300">Display Timezone</span>
            <select
              value={settings.timezone}
              onChange={(e) => void updateSettings({ timezone: e.target.value })}
              className="w-full h-9 px-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
            >
              <option value="UTC">UTC (Recommended SOC)</option>
              <option value="Local">Browser Local Time</option>
              <option value="Europe/Berlin">Europe/Berlin</option>
              <option value="America/New_York">America/New_York</option>
              <option value="Asia/Singapore">Asia/Singapore</option>
            </select>
          </label>
        </div>
      </section>

      {/* GeoIP, Reputation Providers & Appearance / Privacy */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 md:gap-4">
        <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
            GeoIP & Reputation Providers
          </h3>
          <div className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="font-medium text-slate-700 dark:text-slate-300">Local GeoIP Database</span>
              <select
                value={settings.geoIpProvider}
                onChange={(e) =>
                  void updateSettings({ geoIpProvider: e.target.value as AppSettings['geoIpProvider'] })
                }
                className="w-full h-9 px-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
              >
                <option value="MaxMind GeoLite2 (Local)">MaxMind GeoLite2 (Local)</option>
                <option value="DB-IP Lite (Local)">DB-IP Lite (Local)</option>
                <option value="IP2Location (Local)">IP2Location (Local)</option>
              </select>
            </label>
            <label className="block space-y-1">
              <span className="font-medium text-slate-700 dark:text-slate-300">IP Reputation Provider</span>
              <select
                value={settings.ipReputationProvider}
                onChange={(e) =>
                  void updateSettings({
                    ipReputationProvider: e.target.value as AppSettings['ipReputationProvider'],
                  })
                }
                className="w-full h-9 px-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-slate-900 dark:text-slate-100"
              >
                <option value="None (Disabled)">None (Disabled)</option>
                <option value="AbuseIPDB (Backend Proxy)">AbuseIPDB (Backend Proxy)</option>
                <option value="VirusTotal (Backend Proxy)">VirusTotal (Backend Proxy)</option>
              </select>
            </label>
            <p className="text-[11px] text-slate-500 leading-relaxed">
              External API credentials are kept strictly server-side in FastAPI environment variables and never exposed to the browser.
            </p>
          </div>
        </section>

        <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
            Appearance & Privacy Mode
          </h3>
          <div className="space-y-3.5 text-xs">
            <div className="space-y-1.5">
              <span className="font-medium text-slate-700 dark:text-slate-300 block">Interface Theme</span>
              <div className="grid grid-cols-3 gap-1.5 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                {(['dark', 'light', 'system'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => void updateSettings({ theme: t })}
                    className={`py-1.5 rounded-md font-medium capitalize transition-colors cursor-pointer ${
                      settings.theme === t
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-cyan-300 shadow-xs'
                        : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>
            </div>

            <label className="flex items-start justify-between gap-3 pt-1 cursor-pointer">
              <div>
                <div className="font-medium text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                  <EyeOff className="w-3.5 h-3.5 text-cyan-500" />
                  <span>Privacy Mode (Screenshot Redaction)</span>
                </div>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  Masks source IPs, VPS IPs, hostnames, domains, and precise server cities across all views.
                </p>
              </div>
              <input
                type="checkbox"
                checked={settings.privacyMode}
                onChange={(e) => void updateSettings({ privacyMode: e.target.checked })}
                className="w-4 h-4 mt-0.5 accent-cyan-500 shrink-0"
              />
            </label>
          </div>
        </section>
      </div>

      {/* Storage, retention and GeoIP status */}
      <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Storage, Retention & GeoIP Status
          </h3>
          <span className="text-[11px] text-slate-500">
            {systemStatus?.geoip.available ? 'GeoIP available' : 'GeoIP unavailable / degraded'}
          </span>
        </div>
        {settings.demoMode ? (
          <p className="text-xs text-slate-500">Storage status is not queried in demonstration mode.</p>
        ) : systemStatusError ? (
          <p className="text-xs text-amber-600 dark:text-amber-400">{systemStatusError}</p>
        ) : systemStatus ? (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
            <div><div className="text-slate-500">Database</div><div className="font-mono mt-0.5">{formatBytes(systemStatus.databaseSizeBytes)}</div></div>
            <div><div className="text-slate-500">Events</div><div className="font-mono mt-0.5">{formatCompactNumber(systemStatus.eventCount)}</div></div>
            <div><div className="text-slate-500">Retention</div><div className="font-mono mt-0.5">{systemStatus.retentionDays}d</div></div>
            <div><div className="text-slate-500">Available</div><div className="font-mono mt-0.5">{systemStatus.availableStorageBytes === null ? 'Unknown' : formatBytes(systemStatus.availableStorageBytes)}</div></div>
            <div><div className="text-slate-500">Last cleanup</div><div className="font-mono mt-0.5">{formatRelativeTime(systemStatus.lastCleanup)}</div></div>
            <div><div className="text-slate-500">GeoIP age</div><div className="font-mono mt-0.5">{systemStatus.geoip.age_seconds === null ? 'Unknown' : `${Math.floor(systemStatus.geoip.age_seconds / 86400)}d`}</div></div>
            {systemStatus.warnings.length > 0 && (
              <div className="col-span-full text-[11px] text-amber-600 dark:text-amber-400">
                {systemStatus.warnings.join(' · ')}
              </div>
            )}
          </div>
        ) : (
          <p className="text-xs text-slate-500">Loading storage status…</p>
        )}
      </section>

      {/* Notification Preferences & PWA Installation */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 md:gap-4">
        <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
            Alert & Notification Preferences
          </h3>
          {(
            [
              ['bruteForceAlerts', 'SSH brute-force burst alerts'],
              ['mtlsRejections', 'mTLS client certificate rejection spikes'],
              ['serverOffline', 'VPS heartbeat timeout / offline alerts'],
              ['portScanBursts', 'High-velocity multi-port scan detection'],
            ] as const
          ).map(([key, label]) => (
            <label key={key} className="flex items-center justify-between gap-3 text-xs cursor-pointer py-0.5">
              <span className="text-slate-700 dark:text-slate-300">{label}</span>
              <input
                type="checkbox"
                checked={settings.notifications[key]}
                onChange={(e) =>
                  void updateSettings({
                    notifications: {
                      ...settings.notifications,
                      [key]: e.target.checked,
                    },
                  })
                }
                className="w-4 h-4 accent-cyan-500"
              />
            </label>
          ))}
        </section>

        <section className="soc-panel rounded-xl p-3.5 md:p-5 space-y-3 flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
              <Smartphone className="w-4 h-4 text-cyan-500" />
              <span>Progressive Web App (PWA)</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-3 leading-relaxed">
              Install xLab Threat Monitor on Android, iOS, macOS, Windows, or Linux for standalone launch with dark splash screen and offline app shell.
            </p>
            <div className="mt-2.5 flex items-start gap-2 text-[11px] text-slate-500 dark:text-slate-400">
              <Shield className="w-3.5 h-3.5 text-emerald-500 shrink-0 mt-0.5" />
              <span>
                Service worker caches static UI assets only. API responses, credentials, and security logs are strictly NetworkOnly.
              </span>
            </div>
          </div>
          <div className="pt-2">
            <PWAInstallButton alwaysShowStatus />
          </div>
        </section>
      </div>
    </div>
  );
}
