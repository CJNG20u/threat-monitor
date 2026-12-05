import React, { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import {
  ArrowUpDown,
  Download,
  FileJson,
  Pause,
  Play,
  Search,
} from 'lucide-react';
import { BackendErrorPanel } from '../components/BackendErrorPanel';
import { useApp } from '../context/AppContext';
import type { EventAction, EventClassification, EventSource } from '../types/security';
import {
  actionColorClass,
  actionLabel,
  countryCodeToFlag,
  exportEventsToCsv,
  exportEventsToJson,
  formatTimestamp,
  maskIp,
  maskLocation,
} from '../utils/format';

const SOURCES: EventSource[] = ['Caddy', 'Linux firewall', 'SSH', 'Fail2Ban', 'mTLS'];
const CLASSIFICATIONS: EventClassification[] = [
  'Firewall blocked connection',
  'SSH authentication failure',
  'mTLS rejection',
  'mTLS authentication success',
  'mTLS certificate missing',
  'mTLS missing client certificate',
  'mTLS certificate invalid',
  'mTLS certificate expired',
  'mTLS certificate revoked',
  'mTLS hostname mismatch',
  'Country restriction',
  'Suspicious HTTP request',
  'Possible port scan',
  'Rate limit exceeded',
  'Allowed connection',
  'Successful authentication',
  'Fail2Ban ban',
  'Fail2Ban unban',
  'TLS handshake failure',
  'HTTP authentication failure',
  'HTTP request denied',
  'Reverse proxy failure',
  'Unknown activity',
];

type SortField = 'timestamp' | 'sourceIp' | 'destinationPort' | 'vpsName' | 'action';

export default function SecurityEventsPage() {
  const {
    liveEvents,
    selectedServerId,
    settings,
    streamPaused,
    setStreamPaused,
    setSelectedEvent,
    serversError,
    refreshServers,
  } = useApp();

  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [classFilter, setClassFilter] = useState<string>('all');
  const [actionFilter, setActionFilter] = useState<EventAction | 'all'>('all');
  const [sortField, setSortField] = useState<SortField>('timestamp');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);
  const [viewMode, setViewMode] = useState<'virtual' | 'paged'>('virtual');

  const scrollParentRef = useRef<HTMLDivElement | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return liveEvents
      .filter((ev) => {
        if (selectedServerId !== 'all' && ev.vpsId !== selectedServerId) return false;
        if (sourceFilter !== 'all' && ev.source !== sourceFilter) return false;
        if (classFilter !== 'all' && ev.classification !== classFilter) return false;
        if (actionFilter !== 'all' && ev.action !== actionFilter) return false;
        if (q) {
          const hay = `${ev.sourceIp} ${ev.geo.countryName} ${ev.geo.city} ${ev.vpsName} ${ev.destinationPort} ${ev.source} ${ev.classification} ${ev.asn} ${ev.isp} ${ev.domain || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => {
        let cmp = 0;
        switch (sortField) {
          case 'timestamp':
            cmp = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
            break;
          case 'sourceIp':
            cmp = a.sourceIp.localeCompare(b.sourceIp);
            break;
          case 'destinationPort':
            cmp = a.destinationPort - b.destinationPort;
            break;
          case 'vpsName':
            cmp = a.vpsName.localeCompare(b.vpsName);
            break;
          case 'action':
            cmp = a.action.localeCompare(b.action);
            break;
        }
        return sortAsc ? cmp : -cmp;
      });
  }, [liveEvents, selectedServerId, sourceFilter, classFilter, actionFilter, query, sortField, sortAsc]);

  const pageSize = 25;
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const displayRows = viewMode === 'paged' ? filtered.slice((safePage - 1) * pageSize, safePage * pageSize) : filtered;

  const rowVirtualizer = useVirtualizer({
    count: displayRows.length,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => 42,
    overscan: 12,
  });

  if (serversError && liveEvents.length === 0) {
    return <BackendErrorPanel message={serversError} onRetry={() => void refreshServers()} />;
  }

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortAsc((v) => !v);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  const p = settings.privacyMode;

  return (
    <div className="space-y-3 md:space-y-4">
      {/* Controls & Filters Panel */}
      <div className="soc-panel rounded-xl p-3 md:p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-2.5 md:gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Live Security Event Feed
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              Showing {filtered.length.toLocaleString()} matching events · Click any row for full inspection drawer
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
            <button
              type="button"
              onClick={() => setStreamPaused(!streamPaused)}
              className="inline-flex items-center gap-1.5 min-h-9 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {streamPaused ? <Play className="w-3.5 h-3.5 text-emerald-500" /> : <Pause className="w-3.5 h-3.5 text-amber-500" />}
              <span className="hidden sm:inline">{streamPaused ? 'Resume Stream' : 'Pause Stream'}</span>
            </button>

            <div className="hidden sm:flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs">
              <button
                type="button"
                onClick={() => setViewMode('virtual')}
                className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                  viewMode === 'virtual'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-cyan-300'
                    : 'text-slate-500'
                }`}
              >
                Virtualized
              </button>
              <button
                type="button"
                onClick={() => setViewMode('paged')}
                className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                  viewMode === 'paged'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-cyan-300'
                    : 'text-slate-500'
                }`}
              >
                Paginated
              </button>
            </div>

            <button
              type="button"
              onClick={() => exportEventsToCsv(filtered, p)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>CSV</span>
            </button>
            <button
              type="button"
              onClick={() => exportEventsToJson(filtered, p)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <FileJson className="w-3.5 h-3.5" />
              <span>JSON</span>
            </button>
          </div>
        </div>

        {/* Search & Multi-Facet Filter Bar */}
        <div className="grid grid-cols-2 sm:grid-cols-2 lg:grid-cols-12 gap-2 md:gap-2.5 pt-1">
          <div className="relative col-span-2 lg:col-span-4">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search IP, country, city, port, ASN, VPS, domain..."
              className="w-full h-9 pl-8 pr-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/40"
            />
          </div>

          <select
            value={sourceFilter}
            onChange={(e) => {
              setSourceFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by event source"
            className="h-10 md:h-9 min-w-0 lg:col-span-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] px-2.5 text-xs text-slate-800 dark:text-slate-200"
          >
            <option value="all">All Sources</option>
            {SOURCES.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>

          <select
            value={classFilter}
            onChange={(e) => {
              setClassFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by classification"
            className="h-10 md:h-9 min-w-0 lg:col-span-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] px-2.5 text-xs text-slate-800 dark:text-slate-200"
          >
            <option value="all">All Classifications</option>
            {CLASSIFICATIONS.map((cls) => (
              <option key={cls} value={cls}>
                {cls}
              </option>
            ))}
          </select>

          <div className="col-span-2 lg:col-span-3 flex items-center gap-1 p-0.5 rounded-lg bg-slate-100 dark:bg-[#0d1527] border border-slate-200 dark:border-slate-800 text-xs">
            {(['all', 'blocked', 'suspicious', 'allowed'] as const).map((act) => (
              <button
                key={act}
                type="button"
                onClick={() => {
                  setActionFilter(act);
                  setPage(1);
                }}
                className={`flex-1 py-1 rounded-md font-medium capitalize transition-colors cursor-pointer ${
                  actionFilter === act
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-cyan-300 shadow-xs'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {act}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Mobile event cards preserve the desktop table below md */}
      <div data-testid="mobile-event-cards" className="md:hidden soc-panel rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No security events match your current filters.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/65">
            {filtered
              .slice((safePage - 1) * pageSize, safePage * pageSize)
              .map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => setSelectedEvent(ev)}
                  className="w-full min-h-[96px] text-left px-3 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/45 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2 text-[10px]">
                    <span className={`font-semibold uppercase tracking-wide ${actionColorClass(ev.action)}`}>
                      {actionLabel(ev.action)} · {ev.source}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500 shrink-0">
                      {formatTimestamp(ev.timestamp, settings.timezone)}
                    </span>
                  </div>
                  <div className="mt-1 text-xs font-medium text-slate-900 dark:text-slate-100 line-clamp-2">
                    {ev.classification}
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300 truncate">
                      {countryCodeToFlag(ev.geo.countryCode)} {maskIp(ev.sourceIp, p)}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500 shrink-0">
                      {ev.destinationPort}/{ev.protocol}
                    </span>
                  </div>
                  <div className="mt-0.5 flex items-center justify-between gap-2 text-[10px] text-slate-500 dark:text-slate-400">
                    <span className="truncate">
                      {maskLocation(ev.geo.city, ev.geo.countryName, p)}
                    </span>
                    <span className="truncate max-w-[45%] text-right">{ev.vpsName}</span>
                  </div>
                </button>
              ))}
          </div>
        )}
        {filtered.length > 0 && (
          <div className="px-3 py-2.5 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-[11px] text-slate-500">
            <span className="tabular-nums">
              {safePage}/{totalPages} · {filtered.length} events
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setPage((pNum) => Math.max(1, pNum - 1))}
                className="min-h-9 px-3 rounded-md border border-slate-200 dark:border-slate-800 disabled:opacity-40"
              >
                Prev
              </button>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setPage((pNum) => Math.min(totalPages, pNum + 1))}
                className="min-h-9 px-3 rounded-md border border-slate-200 dark:border-slate-800 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Virtualized / Paginated High-Density Event Table (desktop/tablet) */}
      <div data-testid="desktop-event-table" className="hidden md:block soc-panel rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <div className="min-w-[960px]">
            {/* Sticky Table Header */}
            <div className="grid grid-cols-12 gap-2 px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/90 dark:bg-[#090f1f] text-[11px] font-semibold text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={() => toggleSort('timestamp')}
                className="col-span-1 flex items-center gap-1 text-left hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
              >
                <span>Time</span>
                <ArrowUpDown className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() => toggleSort('sourceIp')}
                className="col-span-2 flex items-center gap-1 text-left hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
              >
                <span>Source IP</span>
                <ArrowUpDown className="w-3 h-3" />
              </button>
              <div className="col-span-2">Origin (Approx.)</div>
              <button
                type="button"
                onClick={() => toggleSort('vpsName')}
                className="col-span-2 flex items-center gap-1 text-left hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
              >
                <span>Destination VPS</span>
                <ArrowUpDown className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() => toggleSort('destinationPort')}
                className="col-span-1 flex items-center gap-1 text-left hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
              >
                <span>Port</span>
                <ArrowUpDown className="w-3 h-3" />
              </button>
              <div className="col-span-1">Source</div>
              <div className="col-span-2">Classification</div>
              <button
                type="button"
                onClick={() => toggleSort('action')}
                className="col-span-1 flex items-center justify-end gap-1 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
              >
                <span>Action</span>
                <ArrowUpDown className="w-3 h-3" />
              </button>
            </div>

            {displayRows.length === 0 ? (
              <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
                No security events match your current filters.
              </div>
            ) : viewMode === 'virtual' ? (
              <div ref={scrollParentRef} className="h-[540px] overflow-y-auto relative">
                <div
                  style={{
                    height: `${rowVirtualizer.getTotalSize()}px`,
                    width: '100%',
                    position: 'relative',
                  }}
                >
                  {rowVirtualizer.getVirtualItems().map((vRow) => {
                    const ev = displayRows[vRow.index];
                    return (
                      <div
                        key={ev.id}
                        onClick={() => setSelectedEvent(ev)}
                        style={{
                          position: 'absolute',
                          top: 0,
                          left: 0,
                          width: '100%',
                          height: `${vRow.size}px`,
                          transform: `translateY(${vRow.start}px)`,
                        }}
                        className="grid grid-cols-12 gap-2 items-center px-4 text-xs border-b border-slate-100 dark:border-slate-800/65 hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer transition-colors"
                      >
                        <div className="col-span-1 font-mono tabular-nums text-slate-500 truncate">
                          {formatTimestamp(ev.timestamp, settings.timezone)}
                        </div>
                        <div className="col-span-2 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 truncate">
                          {maskIp(ev.sourceIp, p)}
                        </div>
                        <div className="col-span-2 text-slate-600 dark:text-slate-300 truncate">
                          {countryCodeToFlag(ev.geo.countryCode)}{' '}
                          {maskLocation(ev.geo.city, ev.geo.countryName, p)}
                        </div>
                        <div className="col-span-2 font-mono text-slate-700 dark:text-slate-300 truncate">
                          {ev.vpsName}
                        </div>
                        <div className="col-span-1 font-mono tabular-nums text-slate-600 dark:text-slate-300 truncate">
                          {ev.destinationPort}/{ev.protocol}
                        </div>
                        <div className="col-span-1 text-slate-500 dark:text-slate-400 truncate">
                          {ev.source}
                        </div>
                        <div className="col-span-2 text-slate-800 dark:text-slate-200 truncate">
                          {ev.classification}
                        </div>
                        <div className={`col-span-1 text-right font-semibold ${actionColorClass(ev.action)}`}>
                          {actionLabel(ev.action)}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800/65">
                {displayRows.map((ev) => (
                  <div
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="grid grid-cols-12 gap-2 items-center px-4 h-[42px] text-xs hover:bg-slate-50 dark:hover:bg-slate-800/45 cursor-pointer transition-colors"
                  >
                    <div className="col-span-1 font-mono tabular-nums text-slate-500 truncate">
                      {formatTimestamp(ev.timestamp, settings.timezone)}
                    </div>
                    <div className="col-span-2 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 truncate">
                      {maskIp(ev.sourceIp, p)}
                    </div>
                    <div className="col-span-2 text-slate-600 dark:text-slate-300 truncate">
                      {countryCodeToFlag(ev.geo.countryCode)}{' '}
                      {maskLocation(ev.geo.city, ev.geo.countryName, p)}
                    </div>
                    <div className="col-span-2 font-mono text-slate-700 dark:text-slate-300 truncate">
                      {ev.vpsName}
                    </div>
                    <div className="col-span-1 font-mono tabular-nums text-slate-600 dark:text-slate-300 truncate">
                      {ev.destinationPort}/{ev.protocol}
                    </div>
                    <div className="col-span-1 text-slate-500 dark:text-slate-400 truncate">
                      {ev.source}
                    </div>
                    <div className="col-span-2 text-slate-800 dark:text-slate-200 truncate">
                      {ev.classification}
                    </div>
                    <div className={`col-span-1 text-right font-semibold ${actionColorClass(ev.action)}`}>
                      {actionLabel(ev.action)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Pagination Footer when in Paged Mode */}
        {viewMode === 'paged' && filtered.length > 0 && (
          <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 hidden md:flex items-center justify-between text-xs text-slate-500">
            <span className="tabular-nums">
              Page {safePage} of {totalPages} ({filtered.length} events)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setPage((pNum) => Math.max(1, pNum - 1))}
                className="px-3 py-1 rounded-md border border-slate-200 dark:border-slate-800 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setPage((pNum) => Math.min(totalPages, pNum + 1))}
                className="px-3 py-1 rounded-md border border-slate-200 dark:border-slate-800 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
