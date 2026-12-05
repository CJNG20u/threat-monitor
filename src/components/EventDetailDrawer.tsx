import React from 'react';
import { ExternalLink, Globe, Search, Server, ShieldAlert, X } from 'lucide-react';
import { useApp } from '../context/AppContext';
import {
  actionColorClass,
  actionLabel,
  countryCodeToFlag,
  formatTimestamp,
  maskCoordinates,
  maskDomain,
  maskIp,
  maskLocation,
  sanitizeLogText,
} from '../utils/format';

export const EventDetailDrawer: React.FC = () => {
  const { selectedEvent, setSelectedEvent, settings, investigateIp } = useApp();

  if (!selectedEvent) return null;

  const p = settings.privacyMode;
  const ev = selectedEvent;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-[1px]"
      onClick={() => setSelectedEvent(null)}
    >
      <aside
        className="w-full max-w-lg h-full bg-white dark:bg-[#0a1020] border-l border-slate-200 dark:border-slate-800 flex flex-col shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
        aria-label="Security event details"
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800/90">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{ev.source}</span>
              <span aria-hidden="true">·</span>
              <span className={`font-semibold ${actionColorClass(ev.action)}`}>
                {actionLabel(ev.action)}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {formatTimestamp(ev.timestamp, settings.timezone, true)}
              </span>
            </div>
            <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
              {ev.classification}
            </h2>
          </div>
          <button
            type="button"
            onClick={() => setSelectedEvent(null)}
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            aria-label="Close event drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {/* Note distinguishing blocked traffic from confirmed incidents */}
          <div className="rounded-lg bg-slate-100/80 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 px-3.5 py-2.5 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {ev.action === 'blocked'
              ? 'Automated edge enforcement dropped or rejected this connection before reaching protected services. Blocked probes do not indicate host compromise.'
              : ev.action === 'suspicious'
              ? 'Anomalous pattern observed by telemetry rules. Review alongside historical IP intelligence before escalating.'
              : 'Legitimate traffic or verified authentication recorded for audit visibility.'}
          </div>

          {/* Source & Geolocation */}
          <section className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-cyan-500" />
                <span>Source Network & Approximate Location</span>
              </h3>
              <button
                type="button"
                onClick={() => {
                  const targetIp = ev.sourceIp;
                  setSelectedEvent(null);
                  investigateIp(targetIp);
                }}
                className="inline-flex items-center gap-1 text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
              >
                <Search className="w-3 h-3" />
                <span>Investigate IP</span>
              </button>
            </div>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-sm border-t border-slate-200 dark:border-slate-800/80 pt-3">
              <div>
                <dt className="text-xs text-slate-500 dark:text-slate-400">Source IP</dt>
                <dd className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                  {maskIp(ev.sourceIp, p)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500 dark:text-slate-400">Country & Approx. City</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                  {countryCodeToFlag(ev.geo.countryCode)}{' '}
                  {maskLocation(ev.geo.city, ev.geo.countryName, p)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500 dark:text-slate-400">ASN</dt>
                <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200 mt-0.5">{ev.asn}</dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500 dark:text-slate-400">ISP / Organization</dt>
                <dd className="text-slate-800 dark:text-slate-200 mt-0.5 truncate" title={ev.isp}>
                  {ev.isp}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-xs text-slate-500 dark:text-slate-400">Approximate Coordinates (GeoIP)</dt>
                <dd className="font-mono tabular-nums text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                  {maskCoordinates(ev.geo.latitude, ev.geo.longitude, p)}
                </dd>
              </div>
            </dl>
          </section>

          {/* Target Infrastructure */}
          <section className="space-y-2.5">
            <h3 className="text-xs font-semibold text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Server className="w-3.5 h-3.5 text-cyan-500" />
              <span>Destination VPS & Service</span>
            </h3>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-sm border-t border-slate-200 dark:border-slate-800/80 pt-3">
              <div>
                <dt className="text-xs text-slate-500 dark:text-slate-400">Target VPS</dt>
                <dd className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">{ev.vpsName}</dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500 dark:text-slate-400">Port / Protocol</dt>
                <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  {ev.destinationPort} / {ev.protocol}
                </dd>
              </div>
              {ev.sourcePort !== undefined && ev.sourcePort !== null && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Source Port</dt>
                  <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                    {ev.sourcePort}
                  </dd>
                </div>
              )}
              {ev.destinationIp && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Destination IP</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{maskIp(ev.destinationIp, p)}</dd>
                </div>
              )}
              {ev.domain && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Requested Domain</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5 truncate">
                    {maskDomain(ev.domain, p)}
                  </dd>
                </div>
              )}
              {ev.httpMethod && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">HTTP Request</dt>
                  <dd className="font-mono text-xs text-slate-800 dark:text-slate-200 mt-0.5 truncate">
                    {ev.httpMethod} {ev.httpPath} ({ev.httpStatus})
                  </dd>
                </div>
              )}
              {ev.username && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Attempted Username</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{ev.username}</dd>
                </div>
              )}
              {ev.authMethod && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Auth Method</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{ev.authMethod}</dd>
                </div>
              )}
              {ev.networkInterface && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Network Interface</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{ev.networkInterface}</dd>
                </div>
              )}
              {ev.policyReason && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Policy / Evidence Stage</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{ev.policyReason}</dd>
                </div>
              )}
              {ev.ruleId && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Matched Rule</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{ev.ruleId}</dd>
                </div>
              )}
              {ev.responseTimeMs !== undefined && (
                <div>
                  <dt className="text-xs text-slate-500 dark:text-slate-400">Response Latency</dt>
                  <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200 mt-0.5">
                    {ev.responseTimeMs} ms
                  </dd>
                </div>
              )}
            </dl>
          </section>

          {/* Sanitized Raw Log Line */}
          <section className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-amber-500" />
              <span>Sanitized Collector Log Entry (Read-Only)</span>
            </h3>
            <pre className="rounded-lg bg-slate-950 text-slate-200 p-3.5 text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap break-all border border-slate-800">
              {sanitizeLogText(
                p
                  ? ev.rawLogSummary.replace(ev.sourceIp, maskIp(ev.sourceIp, true))
                  : ev.rawLogSummary
              )}
            </pre>
          </section>

          {/* External OSINT links */}
          {!p && (
            <section className="pt-1 border-t border-slate-200 dark:border-slate-800/80">
              <div className="text-xs text-slate-500 dark:text-slate-400 mb-2">External Reference Lookups</div>
              <div className="flex flex-wrap gap-2">
                <a
                  href={`https://www.abuseipdb.com/check/${encodeURIComponent(ev.sourceIp)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300 transition-colors"
                >
                  <span>AbuseIPDB</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
                <a
                  href={`https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ev.sourceIp)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300 transition-colors"
                >
                  <span>VirusTotal</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
                <a
                  href={`https://ipinfo.io/${encodeURIComponent(ev.sourceIp)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300 transition-colors"
                >
                  <span>IPinfo</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>
            </section>
          )}
        </div>
      </aside>
    </div>
  );
};
