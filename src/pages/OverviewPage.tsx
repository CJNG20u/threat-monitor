import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  Globe,
  KeyRound,
  Lock,
  Network,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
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
import { GlobalThreatMap } from '../components/GlobalThreatMap';
import { useApp } from '../context/AppContext';
import type { OverviewData, StatMetric } from '../types/security';
import {
  actionColorClass,
  actionLabel,
  countryCodeToFlag,
  formatCompactNumber,
  formatTimestamp,
  maskDomain,
  maskIp,
  maskLocation,
} from '../utils/format';

const STAT_META: Record<
  keyof OverviewData['stats'],
  { icon: React.ComponentType<{ className?: string }>; stroke: string; fill: string }
> = {
  totalRequests: { icon: Activity, stroke: '#38bdf8', fill: 'rgba(56, 189, 248, 0.18)' },
  blockedConnections: { icon: ShieldAlert, stroke: '#ef4444', fill: 'rgba(239, 68, 68, 0.18)' },
  allowedConnections: { icon: ShieldCheck, stroke: '#10b981', fill: 'rgba(16, 185, 129, 0.18)' },
  uniqueSourceIps: { icon: Network, stroke: '#818cf8', fill: 'rgba(129, 140, 248, 0.18)' },
  countriesDetected: { icon: Globe, stroke: '#22d3ee', fill: 'rgba(34, 211, 238, 0.18)' },
  failedAuthAttempts: { icon: KeyRound, stroke: '#f59e0b', fill: 'rgba(245, 158, 11, 0.18)' },
  missingClientCertificates: { icon: Lock, stroke: '#e11d48', fill: 'rgba(225, 29, 72, 0.18)' },
  successfulMtlsAuthentications: { icon: ShieldCheck, stroke: '#10b981', fill: 'rgba(16, 185, 129, 0.18)' },
  rejectedMtlsConnections: { icon: Lock, stroke: '#f43f5e', fill: 'rgba(244, 63, 94, 0.18)' },
  onlineVpsServers: { icon: Server, stroke: '#10b981', fill: 'rgba(16, 185, 129, 0.18)' },
};

const StatCard: React.FC<{
  metric: StatMetric;
  meta: { icon: React.ComponentType<{ className?: string }>; stroke: string; fill: string };
  unavailable?: boolean;
  unavailableReason?: string;
}> = ({ metric, meta, unavailable = false, unavailableReason }) => {
  const Icon = meta.icon;
  const sparkData = metric.trend.map((val, idx) => ({ idx, val }));
  const isUp = metric.changePercent >= 0;

  return (
    <div className="soc-panel rounded-xl p-3 sm:p-4 min-h-[112px] sm:min-h-0 flex flex-col justify-between gap-1.5 sm:gap-2.5 hover:border-slate-300 dark:hover:border-slate-700/90 transition-colors">
      <div className="flex items-start justify-between gap-1.5">
        <span className="text-[10px] sm:text-xs leading-tight font-medium text-slate-500 dark:text-slate-400 line-clamp-2 min-h-[2.2em] sm:min-h-0">
          {metric.label}
        </span>
        <Icon className="w-3.5 h-3.5 sm:w-4 sm:h-4 mt-0.5 text-slate-400 dark:text-slate-500 shrink-0" />
      </div>

      <div className="flex items-end justify-between gap-1.5 sm:gap-3">
        <div className="min-w-0">
          <div className="font-mono tabular-nums text-xl sm:text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 leading-none">
            {unavailable ? (
              <span className="text-[11px] sm:text-sm font-normal text-amber-600 dark:text-amber-400">No telemetry</span>
            ) : (
              <>
                {formatCompactNumber(metric.value)}
                {metric.unit && (
                  <span className="text-[11px] sm:text-sm font-normal text-slate-500 dark:text-slate-400 ml-1">
                    {metric.unit}
                  </span>
                )}
              </>
            )}
          </div>
          <div
            className={`mt-1.5 sm:mt-2 inline-flex items-center gap-0.5 text-[10px] sm:text-xs font-mono tabular-nums font-medium ${
              unavailable
                ? 'text-amber-600 dark:text-amber-400'
                : metric.id === 'onlineVpsServers'
                ? 'text-emerald-600 dark:text-emerald-400'
                : metric.sentiment === 'danger' && isUp
                ? 'text-red-500 dark:text-red-400'
                : metric.sentiment === 'warning' && isUp
                ? 'text-amber-600 dark:text-amber-400'
                : isUp
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-cyan-600 dark:text-cyan-400'
            }`}
          >
            {unavailable ? (
              <span>{unavailableReason || 'No telemetry'}</span>
            ) : metric.id === 'missingClientCertificates' ? (
              <span>Blocked requests</span>
            ) : (
              <>
                {metric.id !== 'onlineVpsServers' &&
                  (isUp ? <ArrowUpRight className="w-3.5 h-3.5" /> : <ArrowDownRight className="w-3.5 h-3.5" />)}
                <span>
                  {metric.id === 'onlineVpsServers'
                    ? `${metric.changePercent}% healthy`
                    : `${isUp ? '+' : ''}${metric.changePercent}%`}
                </span>
              </>
            )}
          </div>
        </div>

        <div className="w-12 h-6 sm:w-20 sm:h-11 shrink-0">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={sparkData} margin={{ top: 2, right: 0, left: 0, bottom: 2 }}>
              <Area
                type="monotone"
                dataKey="val"
                stroke={meta.stroke}
                strokeWidth={1.6}
                fill={meta.fill}
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
};

const MOBILE_KPI_KEYS: Array<{
  key: keyof OverviewData['stats'];
  label: string;
  tone: string;
}> = [
  {
    key: 'totalRequests',
    label: 'HTTP Requests',
    tone: 'text-cyan-700 dark:text-cyan-400',
  },
  {
    key: 'blockedConnections',
    label: 'Blocked Events',
    tone: 'text-red-600 dark:text-red-400',
  },
  {
    key: 'uniqueSourceIps',
    label: 'Unique Source IPs',
    tone: 'text-violet-600 dark:text-violet-400',
  },
  {
    key: 'failedAuthAttempts',
    label: 'Failed Auth',
    tone: 'text-amber-700 dark:text-amber-400',
  },
  {
    key: 'successfulMtlsAuthentications',
    label: 'mTLS Success',
    tone: 'text-emerald-700 dark:text-emerald-400',
  },
  {
    key: 'missingClientCertificates',
    label: 'Missing Certificate',
    tone: 'text-rose-600 dark:text-rose-400',
  },
];

const MobileStatCard: React.FC<{
  metric: StatMetric;
  label: string;
  meta: { icon: React.ComponentType<{ className?: string }>; stroke: string; fill: string };
  tone: string;
  unavailable?: boolean;
  unavailableReason?: string;
}> = ({ metric, label, meta, tone, unavailable = false, unavailableReason }) => {
  const Icon = meta.icon;
  return (
    <div
      data-testid="mobile-kpi-card"
      data-metric={metric.id}
      className="soc-panel rounded-lg px-2.5 py-2 h-20 flex flex-col justify-between min-w-0"
      title={unavailable ? unavailableReason || 'No telemetry' : metric.label}
    >
      <div className="flex items-start justify-between gap-1">
        <span className="text-[9.5px] leading-[1.15] font-medium text-slate-500 dark:text-slate-400 line-clamp-2">
          {label}
        </span>
        <Icon
          className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${
            unavailable ? 'text-amber-600 dark:text-amber-400' : tone
          }`}
        />
      </div>
      <div
        data-testid="mobile-kpi-value"
        className={`font-mono tabular-nums text-[17px] leading-none font-semibold truncate ${
          unavailable ? 'text-amber-600 dark:text-amber-400' : tone
        }`}
      >
        {unavailable ? 'N/A' : formatCompactNumber(metric.value)}
      </div>
    </div>
  );
};

export default function OverviewPage() {
  const {
    api,
    selectedServerId,
    timeRange,
    settings,
    liveEvents,
    setCurrentPage,
    setSelectedEvent,
    investigateIp,
  } = useApp();

  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getOverview(selectedServerId, timeRange);
      setData(res);
    } catch (err) {
      setData(null);
      setError(err instanceof Error ? err.message : 'Failed to load overview telemetry');
    } finally {
      setLoading(false);
    }
  }, [api, selectedServerId, timeRange]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, settings.demoMode, settings.apiBaseUrl]);

  if (error) {
    return <BackendErrorPanel message={error} onRetry={() => void loadOverview()} />;
  }

  if (loading || !data) {
    return (
      <div className="space-y-3 md:space-y-5">
        <div className="md:hidden grid grid-cols-3 gap-2">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="soc-panel rounded-lg h-20 animate-pulse" />
          ))}
        </div>
        <div className="hidden md:grid grid-cols-2 xl:grid-cols-4 gap-3.5">
          {Array.from({ length: 9 }).map((_, i) => (
            <div key={i} className="soc-panel rounded-xl h-28 animate-pulse" />
          ))}
        </div>
        <div className="soc-panel rounded-xl h-[clamp(260px,calc(100dvh-22rem),460px)] md:h-[500px] animate-pulse" />
      </div>
    );
  }

  const p = settings.privacyMode;
  const recentFeed = liveEvents
    .filter((e) => selectedServerId === 'all' || e.vpsId === selectedServerId)
    .slice(0, 8);

  const maxCountryCount = Math.max(1, data.topCountries[0]?.totalEvents || 1);
  const mtlsAvailability = data.telemetryAvailability?.mtls;
  const mtlsSuccessState =
    mtlsAvailability?.success_state ||
    (mtlsAvailability?.success_available === true ? 'active' : undefined);
  const mtlsMissingState =
    mtlsAvailability?.missing_state ||
    (mtlsAvailability?.missing_available === true ? 'active' : undefined);
  const mtlsSuccessAvailable =
    mtlsAvailability?.success_available === true || mtlsSuccessState === 'active';
  const mtlsMissingAvailable =
    mtlsAvailability?.missing_available === true || mtlsMissingState === 'active';
  const successUnavailable = Boolean(mtlsAvailability) && !mtlsSuccessAvailable;
  const missingUnavailable = Boolean(mtlsAvailability) && !mtlsMissingAvailable;
  const successUnavailableReason =
    mtlsSuccessState === 'disabled'
      ? 'Success monitoring disabled'
      : mtlsSuccessState === 'unavailable'
      ? 'Caddy access collector unavailable'
      : undefined;
  const missingUnavailableReason =
    mtlsMissingState === 'disabled'
      ? 'Missing-certificate monitoring disabled'
      : mtlsMissingState === 'unavailable'
      ? 'Caddy access collector unavailable'
      : undefined;
  const statKeys = (
    Object.keys(data.stats) as Array<keyof OverviewData['stats']>
  ).filter((key) => key !== 'rejectedMtlsConnections');
  return (
    <div className="space-y-3 md:space-y-5">
      {/* Phone command-center KPI grid */}
      <section
        data-testid="mobile-kpi-grid"
        aria-label="Mobile security statistics"
        className="md:hidden grid grid-cols-3 gap-2"
      >
        {MOBILE_KPI_KEYS.map(({ key, label, tone }) => {
          const unavailable =
            (key === 'successfulMtlsAuthentications' && successUnavailable) ||
            (key === 'missingClientCertificates' && missingUnavailable);
          const reason =
            key === 'successfulMtlsAuthentications'
              ? successUnavailableReason
              : key === 'missingClientCertificates'
              ? missingUnavailableReason
              : undefined;
          return (
            <MobileStatCard
              key={key}
              metric={data.stats[key]}
              label={label}
              meta={STAT_META[key]}
              tone={tone}
              unavailable={unavailable}
              unavailableReason={reason}
            />
          );
        })}
      </section>

      {/* Compact secondary metrics strip */}
      <section
        data-testid="mobile-summary-strip"
        aria-label="Additional security statistics"
        className="md:hidden soc-panel rounded-lg px-3 py-2 flex items-center text-[11px]"
      >
        <div className="flex-1 min-w-0">
          <span className="text-slate-500 dark:text-slate-400">Allowed Events</span>
          <span className="ml-1.5 font-mono tabular-nums font-semibold text-emerald-700 dark:text-emerald-400">
            {formatCompactNumber(data.stats.allowedConnections.value)}
          </span>
        </div>
        <div className="w-px self-stretch bg-slate-200 dark:bg-slate-800 mx-3" />
        <div className="flex-1 min-w-0">
          <span className="text-slate-500 dark:text-slate-400">Countries Detected</span>
          <span className="ml-1.5 font-mono tabular-nums font-semibold text-cyan-700 dark:text-cyan-400">
            {formatCompactNumber(data.stats.countriesDetected.value)}
          </span>
        </div>
      </section>

      {/* Tablet and desktop KPI grid */}
      <section
        data-testid="kpi-grid"
        aria-label="Key security statistics"
        className="hidden md:grid grid-cols-2 xl:grid-cols-4 gap-3.5"
      >
        {statKeys.map((key) => (
          <StatCard
            key={key}
            metric={data.stats[key]}
            meta={STAT_META[key]}
            unavailable={
              (key === 'successfulMtlsAuthentications' && successUnavailable) ||
              (key === 'missingClientCertificates' && missingUnavailable)
            }
            unavailableReason={
              key === 'successfulMtlsAuthentications'
                ? successUnavailableReason
                : key === 'missingClientCertificates'
                ? missingUnavailableReason
                : undefined
            }
          />
        ))}
      </section>

      {/* Observed telemetry is distinct from unavailable / zero telemetry */}
      {data.telemetry && (
        <div className="hidden md:flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="font-medium text-slate-600 dark:text-slate-300">Observed telemetry:</span>
          {(['Caddy', 'Linux firewall', 'SSH', 'Fail2Ban'] as const).map((source) => {
            const count = data.telemetry?.[source] || 0;
            return (
              <span key={source} className={count === 0 ? 'text-amber-600 dark:text-amber-400' : ''}>
                {source} {count === 0 ? 'not observed' : `${formatCompactNumber(count)} events`}
              </span>
            );
          })}
          <span className={mtlsSuccessAvailable ? '' : 'text-amber-600 dark:text-amber-400'}>
            mTLS success{' '}
            {mtlsSuccessAvailable
              ? `${formatCompactNumber(data.stats.successfulMtlsAuthentications.value)} events`
              : mtlsSuccessState === 'unavailable'
              ? 'collector unavailable'
              : 'monitoring disabled'}
          </span>
          <span className={mtlsMissingAvailable ? '' : 'text-amber-600 dark:text-amber-400'}>
            mTLS missing cert{' '}
            {mtlsMissingAvailable
              ? `${formatCompactNumber(data.stats.missingClientCertificates.value)} blocked`
              : mtlsMissingState === 'unavailable'
              ? 'collector unavailable'
              : 'monitoring disabled'}
          </span>
        </div>
      )}

      {/* Centerpiece: Real-Time Interactive Global Threat Map */}
      <section aria-label="Global threat map">
        <GlobalThreatMap
          countryStats={data.topCountries}
          heightClass="h-[clamp(210px,calc(100dvh-26rem),520px)] md:h-[520px] lg:h-[600px] xl:h-[640px]"
        />
      </section>

      {/* Primary Time-Series Analytics Row: Requests Over Time & Blocked vs Allowed */}
      <section className="grid grid-cols-1 xl:grid-cols-3 gap-3 md:gap-4">
        <div className="soc-panel rounded-xl p-4 xl:col-span-2">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-3">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Traffic Volume & Blocked vs Allowed Events
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Aggregated Caddy, firewall, mTLS, and SSH connection trends
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] sm:text-xs text-slate-500 dark:text-slate-400 shrink-0">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2 rounded-xs bg-emerald-500" />
                Allowed
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2 rounded-xs bg-red-500" />
                Blocked
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2 rounded-xs bg-amber-500" />
                Suspicious
              </span>
            </div>
          </div>
          <div className="h-56 md:h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.trafficSeries} margin={{ top: 6, right: 8, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="gradAllowed" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0b1120',
                    border: '1px solid rgba(148,163,184,0.2)',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Area type="monotone" dataKey="allowed" name="Allowed" stroke="#10b981" strokeWidth={2} fill="url(#gradAllowed)" />
                <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#ef4444" strokeWidth={2} fill="url(#gradBlocked)" />
                <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#f59e0b" strokeWidth={1.6} fill="transparent" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Security Event Categories */}
        <div className="soc-panel rounded-xl p-4 flex flex-col">
          <div className="mb-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Security Event Categories
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Distribution of blocked and suspicious telemetry
            </p>
          </div>
          <div className="h-40 md:h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.eventCategories}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={74}
                  paddingAngle={2}
                >
                  {data.eventCategories.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} stroke="none" />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0b1120',
                    border: '1px solid rgba(148,163,184,0.2)',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 space-y-1.5 text-xs">
            {data.eventCategories.map((cat) => (
              <div key={cat.name} className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2 text-slate-600 dark:text-slate-300 truncate">
                  <span className="w-2 h-2 rounded-xs shrink-0" style={{ backgroundColor: cat.color }} />
                  <span className="truncate">{cat.name}</span>
                </span>
                <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                  {formatCompactNumber(cat.value)}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Secondary Analytics Grid: Top Countries, Top Ports, Auth Failures */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-3 md:gap-4">
        {/* Top Source Countries with Flags & Horizontal Bars */}
        <div className="soc-panel rounded-xl p-4">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Top Source Countries
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Volume & block ratio by GeoIP origin
              </p>
            </div>
          </div>
          <div className="space-y-2.5">
            {data.topCountries.slice(0, 8).map((country) => {
              const pct = Math.max(4, Math.round((country.totalEvents / maxCountryCount) * 100));
              const blockedWidth = Math.round((country.blocked / (country.totalEvents || 1)) * 100);
              return (
                <div key={country.countryCode} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-slate-800 dark:text-slate-200 font-medium truncate">
                      <span aria-hidden="true">{countryCodeToFlag(country.countryCode)}</span>
                      <span className="truncate">{country.countryName}</span>
                    </span>
                    <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300 shrink-0">
                      {formatCompactNumber(country.totalEvents)}{' '}
                      <span className="text-slate-400">({country.sharePercent}%)</span>
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800/90 overflow-hidden">
                    <div
                      className="h-full rounded-full flex overflow-hidden"
                      style={{ width: `${pct}%` }}
                    >
                      <div className="bg-red-500/85 h-full" style={{ width: `${blockedWidth}%` }} />
                      <div className="bg-cyan-500/75 h-full flex-1" />
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Most Targeted Ports */}
        <div className="soc-panel rounded-xl p-4">
          <div className="mb-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Most Targeted Ports
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Destination TCP/UDP ports across protected hosts
            </p>
          </div>
          <div className="h-56 md:h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={data.topPorts.slice(0, 7)}
                layout="vertical"
                margin={{ top: 2, right: 12, left: 6, bottom: 2 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" horizontal={false} />
                <XAxis type="number" tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <YAxis
                  type="category"
                  dataKey="port"
                  width={48}
                  tick={{ fontSize: 11, fill: '#cbd5e1', fontFamily: 'JetBrains Mono, monospace' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0b1120',
                    border: '1px solid rgba(148,163,184,0.2)',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Bar dataKey="blocked" name="Blocked" stackId="a" fill="#ef4444" radius={[0, 0, 0, 0]} />
                <Bar dataKey="allowed" name="Allowed" stackId="a" fill="#22d3ee" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Authentication Failure Trends */}
        <div className="soc-panel rounded-xl p-4">
          <div className="mb-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Authentication Failure Trends
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              SSH failures, missing client certificates, and HTTP 401/403
            </p>
          </div>
          <div className="h-56 md:h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.authFailureTrend} margin={{ top: 4, right: 6, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} axisLine={false} tickLine={false} tickFormatter={formatCompactNumber} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0b1120',
                    border: '1px solid rgba(148,163,184,0.2)',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Bar dataKey="sshFailed" name="SSH Auth Fail" stackId="auth" fill="#f97316" />
                <Bar dataKey="mtlsRejected" name="mTLS Rejected" stackId="auth" fill="#ef4444" />
                <Bar dataKey="httpAuthFailed" name="HTTP Auth Fail" stackId="auth" fill="#818cf8" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </section>

      {/* Third Analytics Row: HTTP Status, Most Targeted VPS, Most Targeted Domains, Top ISPs/ASNs */}
      <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 md:gap-4">
        {/* HTTP Response Codes */}
        <div className="soc-panel rounded-xl p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
            HTTP Response Codes
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">Caddy reverse proxy status distribution</p>
          <div className="space-y-2.5">
            {data.httpStatusDistribution.map((item) => (
              <div key={item.name} className="flex items-center justify-between text-xs gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-slate-800 dark:text-slate-200 font-medium">
                    <span className="w-2 h-2 rounded-xs shrink-0" style={{ backgroundColor: item.color }} />
                    <span className="truncate">{item.name}</span>
                  </div>
                  {item.detail && <div className="text-[11px] text-slate-500 pl-4 truncate">{item.detail}</div>}
                </div>
                <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 shrink-0">
                  {formatCompactNumber(item.value)}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Most Targeted VPS Servers */}
        <div className="soc-panel rounded-xl p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
            Most Targeted VPS Servers
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">Incoming vs blocked traffic per node</p>
          <div className="space-y-3">
            {data.topVpsTargets.map((srv) => {
              const blockPct = Math.round((srv.blocked / (srv.total || 1)) * 100);
              return (
                <div key={srv.name} className="space-y-1">
                  <div className="flex items-center justify-between text-xs gap-2">
                    <span className="font-mono font-medium text-slate-800 dark:text-slate-200 truncate">
                      {srv.name}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                      {formatCompactNumber(srv.total)} ·{' '}
                      <span className="text-red-500 dark:text-red-400">{blockPct}% blocked</span>
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden flex">
                    <div className="bg-red-500/80 h-full" style={{ width: `${blockPct}%` }} />
                    <div className="bg-emerald-500/75 h-full flex-1" />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Most Targeted Domains */}
        <div className="soc-panel rounded-xl p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
            Most Targeted Domains
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">Virtual hosts behind Caddy edge</p>
          <div className="space-y-2.5">
            {data.topDomains.map((dom) => (
              <div key={dom.name} className="flex items-center justify-between text-xs gap-2 py-0.5">
                <div className="min-w-0">
                  <div className="font-mono font-medium text-slate-800 dark:text-slate-200 truncate">
                    {maskDomain(dom.name, p)}
                  </div>
                  <div className="text-[11px] text-slate-500">{dom.sublabel}</div>
                </div>
                <div className="text-right font-mono tabular-nums shrink-0">
                  <div className="text-slate-900 dark:text-slate-100">{formatCompactNumber(dom.total)}</div>
                  <div className="text-[11px] text-red-500 dark:text-red-400">
                    {formatCompactNumber(dom.blocked)} denied
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Top ISPs & ASNs */}
        <div className="soc-panel rounded-xl p-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
            Top ISPs & ASNs
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">Autonomous systems by event volume</p>
          <div className="space-y-2.5">
            {data.topIsps.slice(0, 6).map((isp) => (
              <div key={isp.asn} className="flex items-center justify-between text-xs gap-2">
                <div className="min-w-0">
                  <div className="font-medium text-slate-800 dark:text-slate-200 truncate">
                    {countryCodeToFlag(isp.countryCode)} {isp.isp}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500">{isp.asn}</div>
                </div>
                <div className="text-right font-mono tabular-nums shrink-0">
                  <div className="text-slate-900 dark:text-slate-100">{formatCompactNumber(isp.events)}</div>
                  <div className="text-[11px] text-slate-500">{isp.blockedPercent}% blocked</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Bottom Row: Most Active Source IPs + Live Security Event Feed Preview */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Most Active Source IPs */}
        <div className="soc-panel rounded-xl p-4 xl:col-span-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Most Active Source IPs
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">Click an IP to open IP Intelligence</p>
            </div>
            <button
              type="button"
              onClick={() => setCurrentPage('ip-intel')}
              className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
            >
              IP Lookup
            </button>
          </div>
          <div className="md:hidden divide-y divide-slate-100 dark:divide-slate-800/70">
            {data.topSourceIps.slice(0, 7).map((item) => (
              <button
                key={item.ip}
                type="button"
                onClick={() => investigateIp(item.ip)}
                className="w-full min-h-[54px] flex items-center justify-between gap-2 py-2 text-left text-xs"
              >
                <div className="min-w-0">
                  <div className="font-mono tabular-nums font-medium text-cyan-700 dark:text-cyan-400 truncate">
                    {maskIp(item.ip, p)}
                  </div>
                  <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                    {countryCodeToFlag(item.countryCode)} {item.asn} · {item.isp}
                  </div>
                </div>
                <div className="text-right shrink-0 font-mono tabular-nums">
                  <div className="text-slate-900 dark:text-slate-100">{formatCompactNumber(item.events)}</div>
                  <div className="text-[10px] text-red-500 dark:text-red-400">
                    {formatCompactNumber(item.blocked)} blocked
                  </div>
                </div>
              </button>
            ))}
          </div>
          <div className="hidden md:block overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="pb-2 font-medium">Source IP</th>
                  <th className="pb-2 font-medium">Origin / ASN</th>
                  <th className="pb-2 font-medium text-right">Events</th>
                  <th className="pb-2 font-medium text-right">Blocked</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {data.topSourceIps.slice(0, 7).map((item) => (
                  <tr
                    key={item.ip}
                    onClick={() => investigateIp(item.ip)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer transition-colors"
                  >
                    <td className="py-2 font-mono tabular-nums font-medium text-cyan-700 dark:text-cyan-400 whitespace-nowrap">
                      {maskIp(item.ip, p)}
                    </td>
                    <td className="py-2 text-slate-600 dark:text-slate-300 max-w-[170px] truncate">
                      {countryCodeToFlag(item.countryCode)} {item.asn} · {item.isp}
                    </td>
                    <td className="py-2 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {formatCompactNumber(item.events)}
                    </td>
                    <td className="py-2 text-right font-mono tabular-nums text-red-500 dark:text-red-400">
                      {formatCompactNumber(item.blocked)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Live Security Event Feed Preview */}
        <div className="soc-panel rounded-xl p-4 xl:col-span-7">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Live Security Event Feed
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Continuously streaming across Caddy, firewall, SSH, Fail2Ban, and mTLS
              </p>
            </div>
            <button
              type="button"
              onClick={() => setCurrentPage('events')}
              className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline whitespace-nowrap cursor-pointer"
            >
              Open Full Feed
            </button>
          </div>
          <div className="md:hidden divide-y divide-slate-100 dark:divide-slate-800/70">
            {recentFeed.slice(0, 5).map((ev) => (
              <button
                key={ev.id}
                type="button"
                onClick={() => setSelectedEvent(ev)}
                className="w-full min-h-[62px] text-left py-2"
              >
                <div className="flex items-center justify-between gap-2 text-[10px]">
                  <span className={`font-semibold uppercase tracking-wide ${actionColorClass(ev.action)}`}>
                    {actionLabel(ev.action)} · {ev.source}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500 shrink-0">
                    {formatTimestamp(ev.timestamp, settings.timezone)}
                  </span>
                </div>
                <div className="mt-1 text-xs text-slate-800 dark:text-slate-200 line-clamp-1">
                  {ev.classification}
                </div>
                <div className="mt-0.5 flex items-center justify-between gap-2 text-[10px] text-slate-500">
                  <span className="font-mono tabular-nums truncate">
                    {countryCodeToFlag(ev.geo.countryCode)} {maskIp(ev.sourceIp, p)}
                  </span>
                  <span className="truncate max-w-[45%] text-right">{ev.vpsName}</span>
                </div>
              </button>
            ))}
          </div>
          <div className="hidden md:block overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="pb-2 font-medium">Time</th>
                  <th className="pb-2 font-medium">Source IP</th>
                  <th className="pb-2 font-medium">Origin</th>
                  <th className="pb-2 font-medium">Target</th>
                  <th className="pb-2 font-medium">Classification</th>
                  <th className="pb-2 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {recentFeed.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer transition-colors"
                  >
                    <td className="py-2 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap pr-2">
                      {formatTimestamp(ev.timestamp, settings.timezone)}
                    </td>
                    <td className="py-2 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap pr-2">
                      {maskIp(ev.sourceIp, p)}
                    </td>
                    <td className="py-2 text-slate-600 dark:text-slate-300 whitespace-nowrap pr-2">
                      {countryCodeToFlag(ev.geo.countryCode)} {maskLocation(ev.geo.city, ev.geo.countryCode, p)}
                    </td>
                    <td className="py-2 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap pr-2">
                      {ev.vpsName}:{ev.destinationPort}
                    </td>
                    <td className="py-2 text-slate-700 dark:text-slate-200 max-w-[190px] truncate pr-2">
                      {ev.source} · {ev.classification}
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
      </section>
    </div>
  );
}
