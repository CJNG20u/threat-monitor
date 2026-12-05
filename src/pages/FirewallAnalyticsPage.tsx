import React, { useCallback, useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BackendErrorPanel } from '../components/BackendErrorPanel';
import { useApp } from '../context/AppContext';
import type { FirewallAnalyticsData } from '../types/security';
import {
  countryCodeToFlag,
  formatCompactNumber,
  formatRelativeTime,
  formatTimestamp,
  maskIp,
} from '../utils/format';

export default function FirewallAnalyticsPage() {
  const { api, selectedServerId, timeRange, settings, setSelectedEvent, investigateIp } = useApp();
  const [data, setData] = useState<FirewallAnalyticsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getFirewallAnalytics(selectedServerId, timeRange);
      setData(res);
    } catch (err) {
      setData(null);
      setError(err instanceof Error ? err.message : 'Unable to load firewall analytics');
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
          Linux Firewall Telemetry (UFW · nftables · iptables · netfilter)
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Kernel packet drops, destination port probes, and sequential port scanning detection across VPS interfaces
        </p>
      </div>

      {/* Summary Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-2.5 sm:gap-3">
        {[
          { label: 'Total Blocked Events', val: formatCompactNumber(s.totalBlocked), accent: 'text-red-500 dark:text-red-400' },
          { label: 'TCP Drops', val: formatCompactNumber(s.tcpBlocked), sub: `${Math.round((s.tcpBlocked / (s.totalBlocked || 1)) * 100)}% of total` },
          { label: 'UDP Drops', val: formatCompactNumber(s.udpBlocked), sub: `${Math.round((s.udpBlocked / (s.totalBlocked || 1)) * 100)}% of total` },
          { label: 'Unique Source IPs', val: formatCompactNumber(s.uniqueSources) },
          { label: 'Suspected Port Scans', val: formatCompactNumber(s.suspectedPortScans), accent: 'text-amber-600 dark:text-amber-400' },
          { label: 'Peak Block Rate', val: `${s.peakEventsPerMin}/min`, accent: 'text-cyan-600 dark:text-cyan-400' },
        ].map((card) => (
          <div key={card.label} className="soc-panel rounded-xl p-3 sm:p-3.5 min-h-[96px] sm:min-h-0">
            <div className="text-[11px] sm:text-xs leading-tight text-slate-500 dark:text-slate-400 line-clamp-2 min-h-[2.2em] sm:min-h-0">{card.label}</div>
            <div className={`mt-1.5 font-mono tabular-nums text-lg sm:text-xl font-semibold ${card.accent || 'text-slate-900 dark:text-slate-100'}`}>
              {card.val}
            </div>
            {card.sub && <div className="mt-1 font-mono tabular-nums text-[11px] text-slate-500">{card.sub}</div>}
          </div>
        ))}
      </div>

      {/* Blocked Traffic Over Time + Protocol Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 md:gap-4">
        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-8">
          <div className="mb-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Blocked Firewall Traffic Over Time
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              TCP SYN drops, UDP drops, and port-scan probe waves
            </p>
          </div>
          <div className="h-56 md:h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.blockedOverTime} margin={{ top: 6, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                <Area type="monotone" dataKey="tcp" name="TCP Blocked" stroke="#ef4444" fill="rgba(239,68,68,0.22)" strokeWidth={2} />
                <Area type="monotone" dataKey="udp" name="UDP Blocked" stroke="#f59e0b" fill="rgba(245,158,11,0.18)" strokeWidth={1.8} />
                <Area type="monotone" dataKey="portScan" name="Port Scan Probes" stroke="#38bdf8" fill="transparent" strokeWidth={1.6} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-4 flex flex-col">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
            TCP vs UDP Blocked Traffic
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">Transport layer distribution</p>
          <div className="h-40 md:h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={data.protocolBreakdown} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius={48} outerRadius={74} paddingAngle={3}>
                  {data.protocolBreakdown.map((item) => (
                    <Cell key={item.name} fill={item.color} stroke="none" />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-auto space-y-2 text-xs">
            {data.protocolBreakdown.map((item) => (
              <div key={item.name} className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                  <span className="w-2.5 h-2.5 rounded-xs" style={{ backgroundColor: item.color }} />
                  {item.name}
                </span>
                <span className="font-mono tabular-nums font-medium">{formatCompactNumber(item.value)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Targeted Ports + Top Source Countries + Top Source IPs */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 md:gap-4">
        <div className="soc-panel rounded-xl p-3 md:p-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Most Targeted Destination Ports
          </h3>
          <div className="h-52 md:h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.topPorts} layout="vertical" margin={{ top: 0, right: 12, left: 4, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" horizontal={false} />
                <XAxis type="number" tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <YAxis type="category" dataKey="port" width={52} tick={{ fontSize: 11, fill: '#cbd5e1', fontFamily: 'JetBrains Mono, monospace' }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                <Bar dataKey="blocked" name="Blocked" fill="#ef4444" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Top Blocked Source Countries
          </h3>
          <div className="space-y-3">
            {data.topCountries.map((c) => (
              <div key={c.countryCode} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-800 dark:text-slate-200 font-medium">
                    {countryCodeToFlag(c.countryCode)} {c.countryName}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500">
                    {formatCompactNumber(c.blocked)} ({c.sharePercent}%)
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                  <div className="h-full bg-red-500/80 rounded-full" style={{ width: `${Math.min(100, c.sharePercent * 3.2)}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Most Frequent Blocked Source IPs
          </h3>
          <div className="space-y-2">
            {data.topSourceIps.slice(0, 7).map((item) => (
              <button
                key={item.ip}
                type="button"
                onClick={() => investigateIp(item.ip)}
                className="w-full flex items-center justify-between text-xs py-1.5 px-2 -mx-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
              >
                <div className="text-left min-w-0">
                  <div className="font-mono tabular-nums font-medium text-cyan-700 dark:text-cyan-400">
                    {countryCodeToFlag(item.countryCode)} {maskIp(item.ip, p)}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate">{item.asn} · {item.isp}</div>
                </div>
                <div className="font-mono tabular-nums text-red-500 dark:text-red-400 font-medium shrink-0 ml-2">
                  {formatCompactNumber(item.blocked)}
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Possible Port Scanning Activity */}
      <div className="soc-panel rounded-xl p-3 md:p-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
          Possible Port Scanning Activity
        </h3>
        <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
          Sources touching multiple distinct closed ports in rapid succession (automated internet background scans)
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="pb-2 font-medium">Source IP</th>
                <th className="pb-2 font-medium">Origin / ISP</th>
                <th className="pb-2 font-medium">Target VPS</th>
                <th className="pb-2 font-medium">Engine</th>
                <th className="pb-2 font-medium">Sample Probed Ports</th>
                <th className="pb-2 font-medium text-right">Distinct Ports</th>
                <th className="pb-2 font-medium text-right">Attempts</th>
                <th className="pb-2 font-medium text-right">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {data.portScanners.map((scan) => (
                <tr
                  key={scan.ip}
                  onClick={() => investigateIp(scan.ip)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer"
                >
                  <td className="py-2.5 font-mono tabular-nums text-cyan-700 dark:text-cyan-400 font-medium whitespace-nowrap pr-2">
                    {maskIp(scan.ip, p)}
                  </td>
                  <td className="py-2.5 text-slate-600 dark:text-slate-300 max-w-[180px] truncate pr-2">
                    {countryCodeToFlag(scan.countryCode)} {scan.isp}
                  </td>
                  <td className="py-2.5 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap pr-2">
                    {scan.targetVps}
                  </td>
                  <td className="py-2.5 font-mono text-slate-500 uppercase pr-2">{scan.engine}</td>
                  <td className="py-2.5 font-mono tabular-nums text-amber-600 dark:text-amber-400 pr-2">
                    {scan.portsSample.join(', ')}
                  </td>
                  <td className="py-2.5 text-right font-mono tabular-nums font-semibold">{scan.distinctPorts}</td>
                  <td className="py-2.5 text-right font-mono tabular-nums text-red-500 dark:text-red-400">
                    {formatCompactNumber(scan.attempts)}
                  </td>
                  <td className="py-2.5 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                    {formatRelativeTime(scan.lastSeen)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Firewall Event History */}
      <div className="soc-panel rounded-xl p-3 md:p-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
          Recent Firewall Event History
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="pb-2 font-medium">Timestamp</th>
                <th className="pb-2 font-medium">Source IP</th>
                <th className="pb-2 font-medium">Target VPS</th>
                <th className="pb-2 font-medium">Port / Proto</th>
                <th className="pb-2 font-medium">Rule / Engine</th>
                <th className="pb-2 font-medium text-right">Classification</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {data.recentEvents.slice(0, 12).map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => setSelectedEvent(ev)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer"
                >
                  <td className="py-2 font-mono tabular-nums text-slate-500 whitespace-nowrap pr-2">
                    {formatTimestamp(ev.timestamp, settings.timezone)}
                  </td>
                  <td className="py-2 font-mono tabular-nums text-slate-900 dark:text-slate-100 whitespace-nowrap pr-2">
                    {countryCodeToFlag(ev.geo.countryCode)} {maskIp(ev.sourceIp, p)}
                  </td>
                  <td className="py-2 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap pr-2">
                    {ev.vpsName}
                  </td>
                  <td className="py-2 font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap pr-2">
                    {ev.destinationPort}/{ev.protocol}
                  </td>
                  <td className="py-2 font-mono text-slate-500 whitespace-nowrap pr-2">
                    {ev.ruleId || ev.firewallEngine || 'netfilter'}
                  </td>
                  <td className="py-2 text-right font-medium text-red-500 dark:text-red-400 whitespace-nowrap">
                    {ev.classification}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
