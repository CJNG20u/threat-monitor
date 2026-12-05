import React, { useCallback, useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BackendErrorPanel } from '../components/BackendErrorPanel';
import { useApp } from '../context/AppContext';
import type { SshAnalyticsData } from '../types/security';
import {
  countryCodeToFlag,
  formatCompactNumber,
  formatRelativeTime,
  formatTimestamp,
  maskIp,
} from '../utils/format';

export default function SshActivityPage() {
  const { api, selectedServerId, timeRange, settings, setSelectedEvent, investigateIp } = useApp();
  const [data, setData] = useState<SshAnalyticsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getSshAnalytics(selectedServerId, timeRange);
      setData(res);
    } catch (err) {
      setData(null);
      setError(err instanceof Error ? err.message : 'Unable to load SSH activity telemetry');
    } finally {
      setLoading(false);
    }
  }, [api, selectedServerId, timeRange]);

  useEffect(() => {
    void loadData();
  }, [loadData, settings.demoMode, settings.apiBaseUrl]);

  if (error) return <BackendErrorPanel message={error} onRetry={() => void loadData()} />;
  if (loading || !data) return <div className="soc-panel rounded-xl h-96 animate-pulse" />;

  const p = settings.privacyMode;
  const s = data.summary;

  return (
    <div className="space-y-3 md:space-y-5">
      <div>
        <h2 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100">
          SSH Authentication & Fail2Ban Activity
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Clear separation between rejected SSH brute-force probes and verified administrative key logins
        </p>
      </div>

      {/* Distinct KPI Cards: Failed vs Successful clearly separated */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="soc-panel rounded-xl p-3 md:p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Failed Login Attempts</div>
          <div className="mt-1.5 font-mono tabular-nums text-xl sm:text-2xl font-semibold text-red-500 dark:text-red-400">
            {formatCompactNumber(s.failedLogins)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">Rejected by sshd / PAM</div>
        </div>
        <div className="soc-panel rounded-xl p-3 md:p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Successful Logins</div>
          <div className="mt-1.5 font-mono tabular-nums text-xl sm:text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
            {formatCompactNumber(s.successfulLogins)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">Verified ED25519 publickey</div>
        </div>
        <div className="soc-panel rounded-xl p-3 md:p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Unique Source IPs</div>
          <div className="mt-1.5 font-mono tabular-nums text-xl sm:text-2xl font-semibold text-slate-900 dark:text-slate-100">
            {formatCompactNumber(s.uniqueSourceIps)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">Observed on TCP/22</div>
        </div>
        <div className="soc-panel rounded-xl p-3 md:p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Possible Brute-Force IPs</div>
          <div className="mt-1.5 font-mono tabular-nums text-xl sm:text-2xl font-semibold text-amber-600 dark:text-amber-400">
            {formatCompactNumber(s.suspectedBruteForceIps)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">&gt;20 rapid auth failures</div>
        </div>
        <div className="soc-panel rounded-xl p-3 md:p-4 col-span-2 lg:col-span-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Fail2Ban Banned IPs</div>
          <div className="mt-1.5 font-mono tabular-nums text-xl sm:text-2xl font-semibold text-cyan-600 dark:text-cyan-400">
            {formatCompactNumber(s.fail2banBannedIps)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">Active jail rules</div>
        </div>
      </div>

      {/* SSH Activity Timeline + Auth Methods + Top Usernames */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 md:gap-4">
        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-6">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
            SSH Activity Timeline
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
            Failed authentication volume vs verified sessions
          </p>
          <div className="h-52 md:h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.timeline} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                <Bar dataKey="failed" name="Failed Auth" fill="#ef4444" radius={[3, 3, 0, 0]} />
                <Bar dataKey="successful" name="Successful Login" fill="#10b981" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Most Attempted Usernames
          </h3>
          <div className="space-y-2.5">
            {data.topUsernames.map((u) => (
              <div key={u.username} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono font-medium text-slate-800 dark:text-slate-200">{u.username}</span>
                  <span className="font-mono tabular-nums text-slate-500">
                    {formatCompactNumber(u.attempts)} ({u.sharePercent}%)
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                  <div className="h-full bg-amber-500/85 rounded-full" style={{ width: `${Math.min(100, u.sharePercent * 2.1)}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Authentication Methods
          </h3>
          <div className="h-40 md:h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.authMethods} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
                <XAxis type="number" hide />
                <YAxis type="category" dataKey="name" width={128} tick={{ fontSize: 11, fill: '#cbd5e1' }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                <Bar dataKey="value" name="Events" radius={[0, 4, 4, 0]}>
                  {data.authMethods.map((m) => (
                    <Cell key={m.name} fill={m.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
            <div className="font-medium text-slate-500 dark:text-slate-400">Source Countries (Fail / OK)</div>
            {data.sourceCountries.slice(0, 4).map((c) => (
              <div key={c.countryCode} className="flex items-center justify-between">
                <span>
                  {countryCodeToFlag(c.countryCode)} {c.countryName}
                </span>
                <span className="font-mono tabular-nums">
                  <span className="text-red-500 dark:text-red-400">{formatCompactNumber(c.failed)}</span>
                  {' / '}
                  <span className="text-emerald-500">{c.successful}</span>
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Brute-Force Detection & Active Fail2Ban Banned IPs */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 md:gap-4">
        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-7">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Possible Brute-Force Activity
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="pb-2 font-medium">Source IP</th>
                  <th className="pb-2 font-medium">Usernames</th>
                  <th className="pb-2 font-medium">Target VPS</th>
                  <th className="pb-2 font-medium text-right">Attempts</th>
                  <th className="pb-2 font-medium text-right">Mitigation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {data.bruteForceAlerts.map((bf) => (
                  <tr
                    key={bf.ip}
                    onClick={() => investigateIp(bf.ip)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer"
                  >
                    <td className="py-2.5 font-mono tabular-nums text-cyan-700 dark:text-cyan-400 whitespace-nowrap pr-2">
                      {countryCodeToFlag(bf.countryCode)} {maskIp(bf.ip, p)}
                    </td>
                    <td className="py-2.5 font-mono text-slate-600 dark:text-slate-300 pr-2">
                      {bf.targetedUsernames.join(', ')}
                    </td>
                    <td className="py-2.5 font-mono text-slate-500 whitespace-nowrap pr-2">{bf.targetVps}</td>
                    <td className="py-2.5 text-right font-mono tabular-nums text-red-500 dark:text-red-400 font-semibold">
                      {formatCompactNumber(bf.attempts)}
                    </td>
                    <td className="py-2.5 text-right font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
                      {bf.status}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Fail2Ban Active Banned IPs
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="pb-2 font-medium">Banned IP</th>
                  <th className="pb-2 font-medium">Jail / Node</th>
                  <th className="pb-2 font-medium text-right">Failures</th>
                  <th className="pb-2 font-medium text-right">Expires</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {data.bannedIps.map((b) => (
                  <tr
                    key={`${b.ip}-${b.targetVps}`}
                    onClick={() => investigateIp(b.ip)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer"
                  >
                    <td className="py-2.5 font-mono tabular-nums text-red-500 dark:text-red-400 whitespace-nowrap pr-2">
                      {countryCodeToFlag(b.countryCode)} {maskIp(b.ip, p)}
                    </td>
                    <td className="py-2.5 text-slate-600 dark:text-slate-300 whitespace-nowrap pr-2">
                      <span className="font-mono">{b.jail}</span> · {b.targetVps}
                    </td>
                    <td className="py-2.5 text-right font-mono tabular-nums">{b.failures}</td>
                    <td className="py-2.5 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {b.expiresIn}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Recent SSH Event Log */}
      <div className="soc-panel rounded-xl p-3 md:p-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
          Recent SSH Authentication Events
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="pb-2 font-medium">Time</th>
                <th className="pb-2 font-medium">Source IP</th>
                <th className="pb-2 font-medium">Username</th>
                <th className="pb-2 font-medium">Method</th>
                <th className="pb-2 font-medium">Target VPS</th>
                <th className="pb-2 font-medium text-right">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {data.recentEvents.slice(0, 12).map((ev) => {
                const isSuccess = ev.classification === 'Successful authentication';
                return (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer"
                  >
                    <td className="py-2 font-mono tabular-nums text-slate-500 whitespace-nowrap pr-2">
                      {formatTimestamp(ev.timestamp, settings.timezone)} ({formatRelativeTime(ev.timestamp)})
                    </td>
                    <td className="py-2 font-mono tabular-nums text-slate-900 dark:text-slate-100 whitespace-nowrap pr-2">
                      {countryCodeToFlag(ev.geo.countryCode)} {maskIp(ev.sourceIp, p)}
                    </td>
                    <td className="py-2 font-mono text-slate-700 dark:text-slate-200 pr-2">{ev.username || '—'}</td>
                    <td className="py-2 font-mono text-slate-500 pr-2">{ev.authMethod || 'ssh2'}</td>
                    <td className="py-2 font-mono text-slate-600 dark:text-slate-300 pr-2">{ev.vpsName}</td>
                    <td
                      className={`py-2 text-right font-semibold whitespace-nowrap ${
                        isSuccess ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-500 dark:text-red-400'
                      }`}
                    >
                      {isSuccess ? 'Successful Login' : ev.classification}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
