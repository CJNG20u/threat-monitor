import React, { useCallback, useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BackendErrorPanel } from '../components/BackendErrorPanel';
import { useApp } from '../context/AppContext';
import type { CaddyAnalyticsData } from '../types/security';
import {
  actionColorClass,
  actionLabel,
  countryCodeToFlag,
  formatCompactNumber,
  formatTimestamp,
  maskDomain,
  maskIp,
} from '../utils/format';

export default function CaddyAnalyticsPage() {
  const { api, selectedServerId, timeRange, settings, setSelectedEvent } = useApp();
  const [domainFilter, setDomainFilter] = useState<string>('all');
  const [data, setData] = useState<CaddyAnalyticsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getCaddyAnalytics(selectedServerId, timeRange, domainFilter);
      setData(res);
    } catch (err) {
      setData(null);
      setError(err instanceof Error ? err.message : 'Unable to load Caddy reverse proxy analytics');
    } finally {
      setLoading(false);
    }
  }, [api, selectedServerId, timeRange, domainFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData, settings.demoMode, settings.apiBaseUrl]);

  if (error) return <BackendErrorPanel message={error} onRetry={() => void loadData()} />;
  if (loading || !data) {
    return <div className="soc-panel rounded-xl h-96 animate-pulse" />;
  }

  const p = settings.privacyMode;
  const mtlsSuccessState =
    data.mtlsSuccessState ||
    (data.mtlsSuccessMonitoringAvailable === true ? 'active' : undefined);
  const mtlsMissingState =
    data.mtlsMissingState ||
    (data.mtlsMissingMonitoringAvailable === true ? 'active' : undefined);
  const mtlsRejectionState =
    data.mtlsRejectionState ||
    (data.mtlsMonitoringAvailable === true || data.mtlsRejectionMonitoringAvailable === true
      ? 'active'
      : undefined);
  const mtlsSuccessActive =
    data.mtlsSuccessMonitoringAvailable === true || mtlsSuccessState === 'active';
  const mtlsMissingActive =
    data.mtlsMissingMonitoringAvailable === true || mtlsMissingState === 'active';
  const mtlsRejectionActive =
    data.mtlsMonitoringAvailable === true ||
    data.mtlsRejectionMonitoringAvailable === true ||
    mtlsRejectionState === 'active';
  const mtlsAnyAvailable = mtlsSuccessActive || mtlsMissingActive || mtlsRejectionActive;
  const s = data.summary;

  return (
    <div className="space-y-3 md:space-y-5">
      {/* Header & Individual Domain Filter */}
      <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-2.5 md:gap-3">
        <div className="min-w-0">
          <h2 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100">
            Caddy Reverse Proxy & mTLS Telemetry
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Structured Caddy JSON access log analytics, mTLS handshake enforcement, and latency percentiles
          </p>
        </div>
        <div className="flex items-center gap-2 w-full sm:w-auto min-w-0">
          <label htmlFor="caddy-domain-select" className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
            Domain:
          </label>
          <select
            id="caddy-domain-select"
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
            className="h-10 sm:h-9 min-w-0 w-full sm:w-auto sm:max-w-[320px] rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d1527] px-3 text-xs font-mono text-slate-800 dark:text-slate-200 cursor-pointer"
          >
            <option value="all">All Protected Domains ({data.domains.length})</option>
            {data.domains.map((dom) => (
              <option key={dom} value={dom}>
                {maskDomain(dom, p)}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Summary KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-2.5 sm:gap-3">
        {[
          { label: 'Total HTTP Requests', val: formatCompactNumber(s.totalRequests), sub: `${s.requestsPerSecond} req/s` },
          { label: 'Allowed / Denied', val: formatCompactNumber(s.allowedRequests), sub: `${formatCompactNumber(s.deniedRequests)} denied`, accent: 'text-emerald-600 dark:text-emerald-400' },
          { label: 'Unique Visitors', val: formatCompactNumber(s.uniqueVisitors), sub: `${formatCompactNumber(s.countryRestrictions)} geo-restricted` },
          {
            label: 'Successful mTLS',
            val: mtlsSuccessActive ? formatCompactNumber(s.successfulMtlsAuthentications) : 'No telemetry',
            sub:
              mtlsSuccessState === 'disabled'
                ? 'Success monitoring disabled'
                : mtlsSuccessState === 'unavailable'
                ? 'Caddy access collector unavailable'
                : mtlsSuccessActive
                ? 'Verified client authentication'
                : 'Success monitoring disabled',
            accent: 'text-emerald-600 dark:text-emerald-400',
          },
          {
            label: 'Missing Client Certificate',
            val: mtlsMissingActive ? formatCompactNumber(s.missingClientCertificates) : 'No telemetry',
            sub:
              mtlsMissingActive
                ? 'Blocked requests'
                : mtlsMissingState === 'unavailable'
                ? 'Caddy access collector unavailable'
                : 'Missing-certificate monitoring disabled',
            accent: 'text-red-500 dark:text-red-400',
          },
          { label: 'Response Time', val: `${s.avgResponseTimeMs} ms`, sub: `p95: ${s.p95ResponseTimeMs} ms`, accent: 'text-cyan-600 dark:text-cyan-400' },
        ].map((card) => (
          <div key={card.label} className="soc-panel rounded-xl p-3 sm:p-3.5 min-h-[96px] sm:min-h-0">
            <div className="text-[11px] sm:text-xs leading-tight text-slate-500 dark:text-slate-400 line-clamp-2 min-h-[2.2em] sm:min-h-0">{card.label}</div>
            <div className={`mt-1.5 font-mono tabular-nums text-lg sm:text-xl font-semibold ${card.accent || 'text-slate-900 dark:text-slate-100'}`}>
              {card.val}
            </div>
            <div className="mt-1 font-mono tabular-nums text-[11px] text-slate-500">{card.sub}</div>
          </div>
        ))}
      </div>

      {/* mTLS event categories and explicit availability state */}
      <div className="soc-panel rounded-xl p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1.5 sm:gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            mTLS Event Categories
          </h3>
          <span className="text-[11px] text-slate-500">
            {mtlsAnyAvailable ? 'Active monitoring' : 'No telemetry'}
            {mtlsSuccessState === 'disabled' ? ' · success monitoring disabled' : ''}
            {mtlsSuccessState === 'unavailable' ? ' · success collector unavailable' : ''}
            {mtlsMissingState === 'disabled' ? ' · missing-certificate monitoring disabled' : ''}
            {mtlsMissingState === 'unavailable' ? ' · missing-certificate collector unavailable' : ''}
            {mtlsRejectionState === 'disabled' ? ' · rejection monitoring disabled' : ''}
            {mtlsRejectionState === 'unavailable' ? ' · rejection collector unavailable' : ''}
          </span>
        </div>
        {!mtlsAnyAvailable ? (
          <p className="text-xs text-amber-600 dark:text-amber-400">
            No explicit Caddy mTLS instrumentation has reported health. {data.mtlsAvailabilityDetail || 'Enable the documented Caddy boolean marker/runtime logging and mTLS capability flags to distinguish zero failures from unavailable monitoring.'}
          </p>
        ) : (data.mtlsCategories || []).length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            mTLS monitoring is active. No mTLS success, rejection, or certificate failure was observed in this range.
          </p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {(data.mtlsCategories || []).map((category) => (
              <div
                key={category.name}
                className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 dark:border-slate-800/80 px-3 py-2 text-xs"
              >
                <span className="inline-flex items-center gap-2 min-w-0">
                  <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: category.color }} />
                  <span className="truncate text-slate-700 dark:text-slate-300">{category.name}</span>
                </span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {formatCompactNumber(category.value)}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Charts: Status Codes, HTTP Methods, Response Latency Percentiles */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 md:gap-4">
        <div className="soc-panel rounded-xl p-3 md:p-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            HTTP Status Codes
          </h3>
          <div className="h-48 md:h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.statusCodes} layout="vertical" margin={{ top: 0, right: 12, left: 10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" horizontal={false} />
                <XAxis type="number" tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <YAxis type="category" dataKey="name" width={92} tick={{ fontSize: 11, fill: '#cbd5e1' }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                <Bar dataKey="value" name="Requests" radius={[0, 4, 4, 0]}>
                  {data.statusCodes.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            HTTP Methods
          </h3>
          <div className="h-48 md:h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.httpMethods} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#cbd5e1', fontFamily: 'JetBrains Mono, monospace' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                <Bar dataKey="value" name="Requests" radius={[4, 4, 0, 0]}>
                  {data.httpMethods.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Response Time Analytics (ms)
          </h3>
          <div className="h-48 md:h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.responseTimeSeries} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                <Line type="monotone" dataKey="p50" name="p50 (ms)" stroke="#10b981" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="p95" name="p95 (ms)" stroke="#22d3ee" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="p99" name="p99 (ms)" stroke="#f59e0b" strokeWidth={1.6} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Top Domains, Top Paths, and Source Countries */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 md:gap-4">
        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Most Requested Domains
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="pb-2 font-medium">Domain</th>
                  <th className="pb-2 font-medium">Policy</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                  <th className="pb-2 font-medium text-right">Denied</th>
                  <th className="pb-2 font-medium text-right">Avg</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {data.topDomains.map((d) => (
                  <tr key={d.domain}>
                    <td className="py-2 font-mono text-slate-900 dark:text-slate-100">{maskDomain(d.domain, p)}</td>
                    <td className="py-2 text-slate-500">{d.mtlsEnforced ? 'mTLS Required' : 'TLS + Geo'}</td>
                    <td className="py-2 text-right font-mono tabular-nums">{formatCompactNumber(d.requests)}</td>
                    <td className="py-2 text-right font-mono tabular-nums text-red-500 dark:text-red-400">
                      {formatCompactNumber(d.denied)}
                    </td>
                    <td className="py-2 text-right font-mono tabular-nums text-slate-500">{d.avgMs}ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Most Requested URL Paths
          </h3>
          <div className="space-y-2">
            {data.topPaths.map((path) => (
              <div key={`${path.domain}${path.path}`} className="flex items-center justify-between gap-2 text-xs py-1 border-b border-slate-100 dark:border-slate-800/60 last:border-0">
                <div className="min-w-0">
                  <div className={`font-mono truncate ${path.flagged ? 'text-amber-600 dark:text-amber-400' : 'text-slate-800 dark:text-slate-200'}`}>
                    {path.path}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate">
                    {maskDomain(path.domain, p)} · {path.avgMs}ms avg
                  </div>
                </div>
                <div className="text-right font-mono tabular-nums shrink-0">
                  <div>{formatCompactNumber(path.requests)}</div>
                  <div className="text-[11px] text-slate-500">{formatCompactNumber(path.status4xx5xx)} 4xx/5xx</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="soc-panel rounded-xl p-3 md:p-4 xl:col-span-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Source Countries
          </h3>
          <div className="space-y-2.5">
            {data.sourceCountries.map((c) => (
              <div key={c.countryCode} className="flex items-center justify-between text-xs">
                <span className="text-slate-800 dark:text-slate-200">
                  {countryCodeToFlag(c.countryCode)} {c.countryName}
                </span>
                <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                  {formatCompactNumber(c.requests)} ·{' '}
                  <span className="text-red-500 dark:text-red-400">{formatCompactNumber(c.denied)}</span>
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Suspicious Request Patterns */}
      <div className="soc-panel rounded-xl p-3 md:p-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
          Suspicious Request Patterns
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="pb-2 font-medium">Pattern Signature</th>
                <th className="pb-2 font-medium">Category</th>
                <th className="pb-2 font-medium">Sample URI</th>
                <th className="pb-2 font-medium text-right">Hits</th>
                <th className="pb-2 font-medium text-right">Unique IPs</th>
                <th className="pb-2 font-medium text-right">Enforcement</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {data.suspiciousPatterns.map((pat) => (
                <tr key={pat.id}>
                  <td className="py-2.5 font-medium text-slate-900 dark:text-slate-100 pr-3">{pat.pattern}</td>
                  <td className="py-2.5 text-amber-600 dark:text-amber-400 pr-3 whitespace-nowrap">{pat.category}</td>
                  <td className="py-2.5 font-mono text-slate-500 pr-3 max-w-[200px] truncate">{pat.samplePath}</td>
                  <td className="py-2.5 text-right font-mono tabular-nums">{formatCompactNumber(pat.hits)}</td>
                  <td className="py-2.5 text-right font-mono tabular-nums">{formatCompactNumber(pat.uniqueIps)}</td>
                  <td className="py-2.5 text-right font-medium text-red-500 dark:text-red-400 whitespace-nowrap">
                    {pat.actionTaken}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent Caddy & mTLS Request History */}
      <div className="soc-panel rounded-xl p-3 md:p-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
          Recent Caddy & mTLS Request History
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="pb-2 font-medium">Time</th>
                <th className="pb-2 font-medium">Source IP</th>
                <th className="pb-2 font-medium">Domain</th>
                <th className="pb-2 font-medium">Request</th>
                <th className="pb-2 font-medium text-right">Status</th>
                <th className="pb-2 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {data.recentRequests.slice(0, 12).map((ev) => (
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
                    {ev.domain ? maskDomain(ev.domain, p) : '—'}
                  </td>
                  <td className="py-2 font-mono text-slate-600 dark:text-slate-300 max-w-[260px] truncate pr-2">
                    {ev.httpMethod ? `${ev.httpMethod} ${ev.httpPath}` : ev.classification}
                  </td>
                  <td className="py-2 text-right font-mono tabular-nums text-slate-700 dark:text-slate-200">
                    {ev.httpStatus ?? 'TLS'}
                  </td>
                  <td className={`py-2 text-right font-semibold whitespace-nowrap ${actionColorClass(ev.action)}`}>
                    {actionLabel(ev.action)}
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
