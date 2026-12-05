import React, { useCallback, useEffect, useState } from 'react';
import { Pause, Play } from 'lucide-react';
import { BackendErrorPanel } from '../components/BackendErrorPanel';
import { GlobalThreatMap } from '../components/GlobalThreatMap';
import { useApp } from '../context/AppContext';
import type { CountryAnalyticsItem } from '../types/security';
import {
  actionColorClass,
  actionLabel,
  countryCodeToFlag,
  formatCompactNumber,
  formatTimestamp,
  maskIp,
} from '../utils/format';

export default function LiveThreatMapPage() {
  const {
    api,
    selectedServerId,
    timeRange,
    settings,
    liveEvents,
    streamPaused,
    setStreamPaused,
    setSelectedEvent,
    investigateIp,
  } = useApp();

  const [countries, setCountries] = useState<CountryAnalyticsItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  const loadCountries = useCallback(async () => {
    setError(null);
    try {
      const list = await api.getCountryAnalytics(selectedServerId, timeRange);
      setCountries(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch geographic analytics');
    }
  }, [api, selectedServerId, timeRange]);

  useEffect(() => {
    void loadCountries();
  }, [loadCountries, settings.demoMode, settings.apiBaseUrl]);

  if (error) {
    return <BackendErrorPanel message={error} onRetry={() => void loadCountries()} />;
  }

  const p = settings.privacyMode;
  const filteredEvents = liveEvents
    .filter((ev) => selectedServerId === 'all' || ev.vpsId === selectedServerId)
    .slice(0, 26);

  return (
    <div className="space-y-3 md:space-y-4">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 md:gap-4 items-stretch">
        {/* Expanded Command Center Map */}
        <div className="xl:col-span-9">
          <GlobalThreatMap
            countryStats={countries}
            heightClass="h-[320px] sm:h-[420px] md:h-[560px] lg:h-[680px] xl:h-[740px]"
            expandedMode
          />
        </div>

        {/* Live Telemetry Side Stream */}
        <div className="xl:col-span-3 soc-panel rounded-xl flex flex-col max-h-[420px] xl:max-h-[800px] overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Live Vector Stream
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Click any event to inspect
              </p>
            </div>
            <button
              type="button"
              onClick={() => setStreamPaused(!streamPaused)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {streamPaused ? <Play className="w-3 h-3 text-emerald-500" /> : <Pause className="w-3 h-3 text-amber-500" />}
              <span>{streamPaused ? 'Resume' : 'Pause'}</span>
            </button>
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/75">
            {filteredEvents.map((ev) => (
              <button
                key={ev.id}
                type="button"
                onClick={() => setSelectedEvent(ev)}
                className="w-full text-left px-3.5 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/45 transition-colors cursor-pointer"
              >
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className={`font-semibold ${actionColorClass(ev.action)}`}>
                    {actionLabel(ev.action)} · {ev.source}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500">
                    {formatTimestamp(ev.timestamp, settings.timezone)}
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 truncate">
                    {countryCodeToFlag(ev.geo.countryCode)} {maskIp(ev.sourceIp, p)}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500 shrink-0">
                    :{ev.destinationPort}
                  </span>
                </div>
                <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {ev.classification} → {ev.vpsName}
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Top Active Geographies Strip */}
      <div className="soc-panel rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Country Activity Breakdown (Approximate GeoIP)
          </h2>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            {countries.length} countries observed
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {countries.slice(0, 8).map((c) => (
            <button
              key={c.countryCode}
              type="button"
              onClick={() => investigateIp(c.topIp)}
              className="text-left rounded-lg border border-slate-200 dark:border-slate-800/90 hover:border-cyan-500/40 p-3 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {countryCodeToFlag(c.countryCode)} {c.countryName}
                </span>
                <span className="font-mono tabular-nums text-xs text-slate-500">{c.sharePercent}%</span>
              </div>
              <div className="mt-1.5 flex items-center justify-between text-[11px] font-mono tabular-nums">
                <span className="text-red-500 dark:text-red-400">{formatCompactNumber(c.blocked)} blk</span>
                <span className="text-amber-500">{formatCompactNumber(c.suspicious)} susp</span>
                <span className="text-emerald-500">{formatCompactNumber(c.allowed)} ok</span>
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
