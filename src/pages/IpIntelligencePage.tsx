import React, { useCallback, useEffect, useState } from 'react';
import { ExternalLink, Info, Search } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BackendErrorPanel } from '../components/BackendErrorPanel';
import { IpLocationMap } from '../components/IpLocationMap';
import { useApp } from '../context/AppContext';
import type { IpIntelligenceData } from '../types/security';
import {
  actionColorClass,
  actionLabel,
  countryCodeToFlag,
  formatCompactNumber,
  formatTimestamp,
  maskCoordinates,
  maskIp,
  maskLocation,
} from '../utils/format';

export default function IpIntelligencePage() {
  const { api, inspectedIp, setInspectedIp, settings, setSelectedEvent, liveEvents } = useApp();
  const [inputIp, setInputIp] = useState(inspectedIp);
  const [data, setData] = useState<IpIntelligenceData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const observedIps = React.useMemo(() => {
    const seen = new Set<string>();
    const result: { ip: string; countryCode: string }[] = [];
    for (const event of liveEvents) {
      if (!event.sourceIp || seen.has(event.sourceIp)) continue;
      seen.add(event.sourceIp);
      result.push({ ip: event.sourceIp, countryCode: event.geo?.countryCode || '' });
      if (result.length >= 6) break;
    }
    return result;
  }, [liveEvents]);

  useEffect(() => {
    setInputIp(inspectedIp);
  }, [inspectedIp]);

  const loadIp = useCallback(
    async (address: string) => {
      if (!address.trim()) {
        setData(null);
        setLoading(false);
        setError(null);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await api.getIpIntelligence(address);
        setData(res);
      } catch (err) {
        setData(null);
        setError(err instanceof Error ? err.message : 'Unable to query IP intelligence');
      } finally {
        setLoading(false);
      }
    },
    [api]
  );

  useEffect(() => {
    void loadIp(inspectedIp);
  }, [loadIp, inspectedIp, settings.demoMode, settings.apiBaseUrl, settings.ipReputationProvider]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = inputIp.trim();
    if (!cleaned) return;
    setInspectedIp(cleaned);
  };

  if (error) return <BackendErrorPanel message={error} onRetry={() => void loadIp(inspectedIp)} />;

  const p = settings.privacyMode;
  const hasTarget = Boolean(inspectedIp.trim());

  return (
    <div className="space-y-3 md:space-y-5">
      {/* Search & Quick Select Header */}
      <div className="soc-panel rounded-xl p-3 md:p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-2.5 md:gap-3">
          <div>
            <h2 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100">
              IP Address Investigation
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Inspect observed traffic history, targeted VPS nodes, ports, ASN metadata, and approximate GeoIP location
            </p>
          </div>
          <form onSubmit={handleSubmit} className="flex items-center gap-2 w-full sm:w-auto">
            <div className="relative flex-1 sm:w-64">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={inputIp}
                onChange={(e) => setInputIp(e.target.value)}
                placeholder="Enter IPv4 or IPv6 address..."
                className="w-full h-9 pl-8 pr-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-xs font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500/40"
              />
            </div>
            <button
              type="submit"
              className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white transition-colors whitespace-nowrap cursor-pointer"
            >
              Inspect IP
            </button>
          </form>
        </div>

        {/* Observed IPs Quick Selector */}
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-slate-500 mr-1">Observed IPs:</span>
          {observedIps.length === 0 ? (
            <span className="text-slate-500">No IPs observed in the current telemetry window</span>
          ) : (
            observedIps.map((observed) => (
              <button
                key={observed.ip}
                type="button"
                onClick={() => setInspectedIp(observed.ip)}
                className={`px-2.5 py-1 rounded-md font-mono transition-colors cursor-pointer ${
                  inspectedIp === observed.ip
                    ? 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300'
                    : 'bg-slate-100 dark:bg-slate-900 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {countryCodeToFlag(observed.countryCode)} {maskIp(observed.ip, p)}
              </button>
            ))
          )}
        </div>
      </div>

      {!hasTarget ? (
        <div className="soc-panel rounded-xl p-8 text-center text-sm text-slate-500 dark:text-slate-400">
          Select an observed source IP above or enter an address to inspect real telemetry.
        </div>
      ) : loading || !data ? (
        <div className="soc-panel rounded-xl h-96 animate-pulse" />
      ) : (
        <>
          {/* Core Profile + Interactive Map */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 md:gap-4">
            <div className="soc-panel rounded-xl p-3.5 md:p-5 xl:col-span-7 space-y-3 md:space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <div className="font-mono text-xl font-bold text-slate-900 dark:text-slate-100">
                    {maskIp(data.ip, p)}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    {countryCodeToFlag(data.geo.countryCode)}{' '}
                    {maskLocation(data.geo.city, data.geo.countryName, p)} · {data.asn} · {data.isp}
                  </div>
                </div>
                {!p && (
                  <div className="flex flex-wrap items-center gap-2">
                    <a
                      href={`https://www.abuseipdb.com/check/${encodeURIComponent(data.ip)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      <span>AbuseIPDB</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                    <a
                      href={`https://www.virustotal.com/gui/ip-address/${encodeURIComponent(data.ip)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      <span>VirusTotal</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                    <a
                      href={`https://ipinfo.io/${encodeURIComponent(data.ip)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      <span>IPinfo</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                )}
              </div>

              <dl className="grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-3 text-xs">
                <div>
                  <dt className="text-slate-500">Organization</dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100 mt-0.5">{data.organization}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">ISP / ASN</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">
                    {data.asn} ({data.isp})
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500">Approx. Coordinates</dt>
                  <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200 mt-0.5">
                    {maskCoordinates(data.geo.latitude, data.geo.longitude, p)}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500">First Seen</dt>
                  <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200 mt-0.5">
                    {formatTimestamp(data.firstSeen, settings.timezone, true)}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500">Last Seen</dt>
                  <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200 mt-0.5">
                    {formatTimestamp(data.lastSeen, settings.timezone, true)}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500">Total Observed Events</dt>
                  <dd className="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                    {formatCompactNumber(data.totalEvents)}{' '}
                    <span className="font-normal text-red-500 dark:text-red-400">
                      ({formatCompactNumber(data.blockedEvents)} blocked)
                    </span>
                  </dd>
                </div>
                <div className="col-span-2 sm:col-span-1">
                  <dt className="text-slate-500">Targeted VPS Servers</dt>
                  <dd className="font-mono text-cyan-700 dark:text-cyan-400 mt-0.5">
                    {data.targetedServers.join(', ')}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-500">Targeted Ports</dt>
                  <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200 mt-0.5">
                    {data.targetedPorts.join(', ')}
                  </dd>
                </div>
              </dl>

              {/* Honest Reputation Provider Status (Never Fabricates Scores) */}
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 p-3.5 flex items-start gap-3">
                <Info className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
                <div className="text-xs space-y-1">
                  <div className="font-semibold text-slate-800 dark:text-slate-200">
                    External Reputation Score:{' '}
                    {data.reputation.score !== null ? (
                      <span className="font-mono">{data.reputation.score}/100 ({data.reputation.providerName})</span>
                    ) : (
                      <span className="text-slate-500 font-normal">Unavailable ({data.reputation.providerName})</span>
                    )}
                  </div>
                  <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{data.reputation.note}</p>
                </div>
              </div>
            </div>

            {/* Interactive Location Map */}
            <div className="soc-panel rounded-xl p-4 xl:col-span-5 flex flex-col justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Approximate Geographic Origin
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  IP geolocation reflects ISP routing region and is approximate
                </p>
              </div>
              <IpLocationMap
                latitude={data.geo.latitude}
                longitude={data.geo.longitude}
                label={`${data.geo.city}, ${data.geo.countryName}`}
                privacyMode={p}
                available={data.geo.hasLocation !== false && data.geo.countryCode !== 'XX'}
              />
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                <span>Provider: {settings.geoIpProvider}</span>
                <span className="font-mono">
                  {data.classifications.slice(0, 2).map((c) => c.name).join(' · ')}
                </span>
              </div>
            </div>
          </div>

          {/* Historical Activity Chart */}
          <div className="soc-panel rounded-xl p-4">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
              Historical Observed Activity
            </h3>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.activityHistory} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                  <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0b1120', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', fontSize: '12px', color: '#f1f5f9' }} />
                  <Bar dataKey="blocked" name="Blocked" stackId="a" fill="#ef4444" />
                  <Bar dataKey="suspicious" name="Suspicious" stackId="a" fill="#f59e0b" />
                  <Bar dataKey="allowed" name="Allowed" stackId="a" fill="#10b981" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Associated Security Events */}
          <div className="soc-panel rounded-xl p-4">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
              Associated Security Events
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <th className="pb-2 font-medium">Timestamp</th>
                    <th className="pb-2 font-medium">Target VPS</th>
                    <th className="pb-2 font-medium">Port / Proto</th>
                    <th className="pb-2 font-medium">Source</th>
                    <th className="pb-2 font-medium">Classification</th>
                    <th className="pb-2 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {data.associatedEvents.map((ev) => (
                    <tr
                      key={ev.id}
                      onClick={() => setSelectedEvent(ev)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer"
                    >
                      <td className="py-2 font-mono tabular-nums text-slate-500 whitespace-nowrap pr-2">
                        {formatTimestamp(ev.timestamp, settings.timezone, true)}
                      </td>
                      <td className="py-2 font-mono text-slate-700 dark:text-slate-300 pr-2">{ev.vpsName}</td>
                      <td className="py-2 font-mono tabular-nums pr-2">
                        {ev.destinationPort}/{ev.protocol}
                      </td>
                      <td className="py-2 text-slate-500 pr-2">{ev.source}</td>
                      <td className="py-2 text-slate-800 dark:text-slate-200 pr-2">{ev.classification}</td>
                      <td className={`py-2 text-right font-semibold whitespace-nowrap ${actionColorClass(ev.action)}`}>
                        {actionLabel(ev.action)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
