import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { BrandLogo } from '../components/BrandLogo';
import { useApp } from '../context/AppContext';
import type {
  OverviewData,
  SecurityEvent,
  StatMetric,
  TimeRangePreset,
  TrafficSeriesPoint,
  VpsServer,
} from '../types/security';
import {
  actionLabel,
  countryCodeToFlag,
  formatCompactNumber,
  formatRelativeTime,
  formatTimestamp,
  formatUptime,
  maskDomain,
  maskIp,
  sanitizeLogText,
} from '../utils/format';
import { openFullDashboard } from './detect';
import { useDpad } from './dpad';
import { TvMap } from './TvMap';
import { useTvData } from './useTvData';
import './tv.css';

type View = 'overview' | 'sources' | 'signins' | 'web' | 'servers';
type Detail = { title: string; tone: string; rows: Array<[string, string]> };

const VIEWS: Array<{ id: View; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'sources', label: 'Sources' },
  { id: 'signins', label: 'Sign-ins' },
  { id: 'web', label: 'Web' },
  { id: 'servers', label: 'Servers' },
];
const RANGES: Array<{ id: TimeRangePreset; label: string }> = [
  { id: '1h', label: 'Last hour' },
  { id: '24h', label: 'Last 24 hours' },
  { id: '7d', label: 'Last 7 days' },
  { id: '30d', label: 'Last 30 days' },
];
const FEED_ROWS = 9;
const count = formatCompactNumber;

const Panel: React.FC<{ title: string; note?: string; className?: string; children: React.ReactNode }> = ({
  title,
  note,
  className = '',
  children,
}) => (
  <section className={`tv-panel ${className}`}>
    <h2>
      {title}
      {note && <span className="tv-soft">{note}</span>}
    </h2>
    {children}
  </section>
);

const Empty: React.FC<{ children: React.ReactNode }> = ({ children }) => <p className="tv-empty">{children}</p>;

/** Keeps every list row the same height, however many entries there are. */
const Rows: React.FC<{ slots: number; children: React.ReactNode }> = ({ slots, children }) => (
  <div className="tv-rows" style={{ gridTemplateRows: `repeat(${slots}, minmax(0, 1fr))` }}>
    {children}
  </div>
);

const Bar: React.FC<{ share: number; tone?: string }> = ({ share, tone = '' }) => (
  <div className="tv-bar">
    <i className={tone} style={{ width: `${Math.max(0, Math.min(100, share))}%` }} />
  </div>
);

const Numbers: React.FC<{ items: Array<{ label: string; value: string; tone?: string }> }> = ({ items }) => (
  <div className="tv-kpis">
    {items.map((item) => (
      <div key={item.label}>
        <strong className={`tv-num ${item.tone ?? ''}`}>{item.value}</strong>
        <small className="tv-soft">{item.label}</small>
      </div>
    ))}
  </div>
);

const Clock = memo(function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 10_000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <span className="tv-num tv-clock">{now.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}</span>
  );
});

const TrafficChart = memo(function TrafficChart({ points }: { points: TrafficSeriesPoint[] }) {
  if (points.length < 2) return <Empty>No traffic recorded in this period.</Empty>;
  const top = Math.max(1, ...points.map((p) => Math.max(p.allowed, p.blocked)));
  const line = (value: (p: TrafficSeriesPoint) => number) =>
    points
      .map((p, i) => `${i ? 'L' : 'M'}${((i / (points.length - 1)) * 1000).toFixed(1)} ${(98 - (value(p) / top) * 94).toFixed(1)}`)
      .join('');
  const allowed = line((p) => p.allowed);
  const blocked = line((p) => p.blocked);
  return (
    <svg className="tv-chart" viewBox="0 0 1000 100" preserveAspectRatio="none" role="img" aria-label="Allowed and blocked events over time">
      <path d={`${allowed}L1000 100L0 100Z`} fill="#10b981" fillOpacity="0.16" />
      <path d={`${blocked}L1000 100L0 100Z`} fill="#ef4444" fillOpacity="0.2" />
      <path d={allowed} fill="none" stroke="#2ee6b0" strokeWidth="2.5" vectorEffect="non-scaling-stroke" />
      <path d={blocked} fill="none" stroke="#ff6b84" strokeWidth="2.5" vectorEffect="non-scaling-stroke" />
    </svg>
  );
});

function overviewNumbers(data: OverviewData) {
  const mtls = data.telemetryAvailability?.mtls;
  const has = (flag?: boolean, state?: string) => !mtls || flag === true || state === 'active';
  const show = (metric: StatMetric, available = true) => (available ? count(metric.value) : 'Not set up');
  const s = data.stats;
  return [
    { label: 'Blocked', value: show(s.blockedConnections), tone: 'tv-blocked' },
    { label: 'Failed sign-ins', value: show(s.failedAuthAttempts), tone: 'tv-suspicious' },
    { label: 'No certificate', value: show(s.missingClientCertificates, has(mtls?.missing_available, mtls?.missing_state)) },
    { label: 'Certificate accepted', value: show(s.successfulMtlsAuthentications, has(mtls?.success_available, mtls?.success_state)), tone: 'tv-allowed' },
    { label: 'Web requests', value: show(s.totalRequests) },
    { label: 'Source addresses', value: show(s.uniqueSourceIps) },
  ];
}

const FeedRow = memo(function FeedRow({
  event,
  privacy,
  onOpen,
}: {
  event: SecurityEvent;
  privacy: boolean;
  onOpen: (event: SecurityEvent) => void;
}) {
  return (
    <button type="button" className="tv-row" onClick={() => onOpen(event)}>
      <span className="tv-flag" aria-hidden="true">{countryCodeToFlag(event.geo.countryCode)}</span>
      <div className="tv-cut">
        <div className="tv-cut">{event.classification}</div>
        <small className="tv-soft tv-num">{maskIp(event.sourceIp, privacy)}</small>
        <small className="tv-soft"> to {event.vpsName}</small>
      </div>
      <small className={`tv-${event.action}`}>{actionLabel(event.action)}</small>
    </button>
  );
});

/** Newest events. The list holds still while you are moving through it. */
const Feed: React.FC<{ events: SecurityEvent[]; privacy: boolean; onOpen: (event: SecurityEvent) => void }> = ({
  events,
  privacy,
  onOpen,
}) => {
  const [held, setHeld] = useState<SecurityEvent[] | null>(null);
  const latest = events.slice(0, FEED_ROWS);
  const shown = held ?? latest;
  return (
    <section
      className="tv-panel tv-feed"
      onFocus={() => setHeld((current) => current ?? latest)}
      onBlur={(e) => {
        // Opening the details keeps the list as it was, so focus can return to the same row.
        if (e.relatedTarget && !(e.relatedTarget as Element).closest('.tv-feed, [data-tv-dialog]')) setHeld(null);
      }}
    >
      <h2>
        Live events <span className="tv-soft">{held ? 'Paused while you browse' : 'Newest first'}</span>
      </h2>
      {shown.length === 0 ? (
        <Empty>No events yet. New ones appear here as they happen.</Empty>
      ) : (
        <Rows slots={FEED_ROWS}>
          {shown.map((event) => (
            <FeedRow key={event.id} event={event} privacy={privacy} onOpen={onOpen} />
          ))}
        </Rows>
      )}
    </section>
  );
};

const Meter: React.FC<{ label: string; value: number }> = ({ label, value }) => (
  <div className="tv-meter">
    <span className="tv-soft">{label}</span>
    <Bar share={value} tone={value >= 90 ? 'hot' : value >= 75 ? 'warm' : ''} />
    <span className="tv-num">{Math.round(value)}%</span>
  </div>
);

const STATUS: Record<VpsServer['status'], { label: string; tone: string }> = {
  online: { label: 'Online', tone: 'tv-allowed' },
  degraded: { label: 'Degraded', tone: 'tv-suspicious' },
  offline: { label: 'Offline', tone: 'tv-blocked' },
};

const Servers = memo(function Servers({ servers }: { servers: VpsServer[] }) {
  if (servers.length === 0) return <Empty>No servers yet. Add one from the full dashboard.</Empty>;
  // Anything needing attention comes first; nine cards fit on one screen.
  const rank = { offline: 0, degraded: 1, online: 2 };
  const sorted = [...servers].sort((a, b) => rank[a.status] - rank[b.status]);
  return (
    <div className={`tv-servers ${servers.length <= 6 ? 'few' : ''}`}>
      {sorted.slice(0, 9).map((server) => (
        <section key={server.id} className="tv-panel">
          <h2>
            <span className="tv-cut" style={{ font: 'inherit' }}>{server.name}</span>
            <span className={STATUS[server.status].tone}>{STATUS[server.status].label}</span>
          </h2>
          {server.status === 'offline' ? (
            <p className="tv-soft">Last seen {formatRelativeTime(server.lastHeartbeat).toLowerCase()}</p>
          ) : (
            <>
              <Meter label="CPU" value={server.cpuUsage} />
              <Meter label="Memory" value={server.ramUsage} />
              <Meter label="Disk" value={server.diskUsage} />
            </>
          )}
          <div className="tv-soft">
            <span className="tv-num tv-blocked">{count(server.blockedConnections24h)}</span> blocked in 24 hours
            {server.status !== 'offline' && <> · up {formatUptime(server.uptimeSeconds)}</>}
          </div>
        </section>
      ))}
    </div>
  );
});

const DetailDialog: React.FC<{ detail: Detail; onClose: () => void }> = ({ detail, onClose }) => {
  const close = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    close.current?.focus();
    return () => before?.focus();
  }, []);
  return (
    <div className="tv-dialog" data-tv-dialog role="dialog" aria-modal="true" aria-label={detail.title}>
      <section>
        <h2 className={detail.tone}>{detail.title}</h2>
        <dl>
          {detail.rows.map(([name, value]) => (
            <React.Fragment key={name}>
              <dt className="tv-soft">{name}</dt>
              <dd>{value}</dd>
            </React.Fragment>
          ))}
        </dl>
        <button ref={close} type="button" onClick={onClose}>Close</button>
      </section>
    </div>
  );
};

/**
 * The remote's Back button: closes the details, then returns to Overview, then
 * leaves the app. TV browsers turn Back into "previous page", so one history
 * entry stands in for "something is open".
 */
function useBack(open: boolean, stepBack: () => void) {
  const pushed = useRef(false);
  const ignore = useRef(false);
  const state = useRef({ open, stepBack });
  state.current = { open, stepBack };
  const [round, setRound] = useState(0);

  useEffect(() => {
    if (open && !pushed.current) {
      window.history.pushState({ tv: true }, '');
      pushed.current = true;
    } else if (!open && pushed.current) {
      pushed.current = false;
      ignore.current = true;
      window.history.back();
    }
  }, [open, round]);

  useEffect(() => {
    const onPop = () => {
      if (ignore.current) {
        ignore.current = false;
        return;
      }
      pushed.current = false;
      if (state.current.open) state.current.stepBack();
      setRound((n) => n + 1);
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  return useCallback(() => {
    if (pushed.current) window.history.back();
  }, []);
}

export default function TvDashboard() {
  const { api, settings, servers: knownServers, liveEvents, connectionState, selectedServerId, setSelectedServerId, timeRange, setTimeRange } = useApp();
  const [view, setView] = useState<View>('overview');
  const [detail, setDetail] = useState<Detail | null>(null);
  const privacy = settings.privacyMode;
  const scope = `${selectedServerId}|${timeRange.preset}|${settings.demoMode}`;

  const overview = useTvData(`overview|${scope}`, () => api.getOverview(selectedServerId, timeRange));
  const fleet = useTvData(`fleet|${settings.demoMode}`, () => api.getServers());
  const servers = fleet.data ?? knownServers;
  const online = servers.filter((s) => s.status === 'online').length;

  const back = useBack(view !== 'overview' || detail !== null, () => {
    if (detail) setDetail(null);
    else {
      setView('overview');
      document.querySelector<HTMLElement>('.tv-top nav button')?.focus();
    }
  });
  useDpad(back);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.add('tv-mode');
    document.querySelector<HTMLElement>('.tv-top nav button')?.focus();
    // A picture that never moves can mark an OLED panel: shift it slightly now and then.
    let step = 0;
    const timer = window.setInterval(() => {
      step = (step + 1) % 4;
      const [x, y] = [[0, 0], [3, 2], [0, 4], [-3, 2]][step];
      const el = document.querySelector<HTMLElement>('.tv');
      if (el) el.style.translate = `${x}px ${y}px`;
    }, 180_000);
    return () => {
      root.classList.remove('tv-mode');
      window.clearInterval(timer);
    };
  }, []);

  const events = useMemo(
    () => (selectedServerId === 'all' ? liveEvents : liveEvents.filter((e) => e.vpsId === selectedServerId)).slice(0, 40),
    [liveEvents, selectedServerId]
  );
  const mapServers = useMemo(
    () => (selectedServerId === 'all' ? servers : servers.filter((s) => s.id === selectedServerId)),
    [servers, selectedServerId]
  );

  const openEvent = useCallback(
    (e: SecurityEvent) =>
      setDetail({
        title: e.classification,
        tone: `tv-${e.action}`,
        rows: [
          ['Result', actionLabel(e.action)],
          ['From', `${maskIp(e.sourceIp, privacy)}, ${privacy ? '' : `${e.geo.city ? `${e.geo.city}, ` : ''}`}${e.geo.countryName}`],
          ['Network', e.isp || 'Unknown'],
          ['Target', `${e.vpsName}, port ${e.destinationPort} (${e.protocol})`],
          ...(e.domain ? [['Site', maskDomain(e.domain, privacy)] as [string, string]] : []),
          ...(e.httpPath ? [['Request', sanitizeLogText(`${e.httpMethod ?? ''} ${e.httpPath}`).trim().slice(0, 120)] as [string, string]] : []),
          ...(e.username ? [['Username', privacy ? '••••' : sanitizeLogText(e.username).slice(0, 60)] as [string, string]] : []),
          ['Seen by', e.source],
          ['Time', `${formatTimestamp(e.timestamp, settings.timezone, true)} (${settings.timezone})`],
        ],
      }),
    [privacy, settings.timezone]
  );

  const serverIds = ['all', ...servers.map((s) => s.id)];
  const nextServer = () => setSelectedServerId(serverIds[(serverIds.indexOf(selectedServerId) + 1) % serverIds.length]);
  const rangeIndex = RANGES.findIndex((r) => r.id === timeRange.preset);
  const nextRange = () => setTimeRange({ preset: RANGES[(rangeIndex + 1) % RANGES.length].id });

  const data = overview.data;
  const stale = overview.failed || fleet.failed;
  const status =
    connectionState === 'connected' ? { label: 'Live', tone: 'tv-allowed' }
    : connectionState === 'polling' ? { label: 'Updating every 10 seconds', tone: 'tv-allowed' }
    : connectionState === 'demo' ? { label: 'Demo data', tone: 'tv-info' }
    : { label: 'Reconnecting', tone: 'tv-suspicious' };

  return (
    <main className="tv">
      <header className="tv-top">
        <div className="tv-brand">
          <BrandLogo size={36} />
          Threat Monitor
        </div>
        <nav aria-label="Dashboard views">
          {VIEWS.map((v) => (
            <button key={v.id} type="button" aria-current={view === v.id ? 'page' : undefined} onClick={() => setView(v.id)}>
              {v.label}
            </button>
          ))}
        </nav>
        <button type="button" className="tv-pick" onClick={nextServer} disabled={servers.length < 2}>
          {selectedServerId === 'all' ? 'All servers' : servers.find((s) => s.id === selectedServerId)?.name ?? 'All servers'}
        </button>
        <button type="button" className="tv-pick" onClick={nextRange}>
          {RANGES[rangeIndex]?.label ?? 'Custom dates'}
        </button>
        <Clock />
      </header>

      {!data ? (
        <Empty>{overview.failed ? 'Can’t reach the server. Trying again every minute.' : 'Loading…'}</Empty>
      ) : view === 'overview' ? (
        <div className="tv-overview">
          <Numbers items={overviewNumbers(data)} />
          <div className="tv-split">
            <div className="tv-stack">
              <div className="tv-mapbox">
                <TvMap countries={data.topCountries} servers={mapServers} events={events} />
                <div className="tv-key">
                  <span><i className="tv-blocked" />Blocked</span>
                  <span><i className="tv-suspicious" />Suspicious</span>
                  <span><i className="tv-allowed" />Allowed</span>
                </div>
              </div>
              <Panel title="Traffic" note={RANGES[rangeIndex]?.label}>
                <TrafficChart points={data.trafficSeries} />
              </Panel>
            </div>
            <Feed events={events} privacy={privacy} onOpen={openEvent} />
          </div>
        </div>
      ) : view === 'sources' ? (
        <Sources data={data} privacy={privacy} onOpen={setDetail} />
      ) : view === 'signins' ? (
        <SignIns scope={scope} privacy={privacy} onOpen={setDetail} />
      ) : view === 'web' ? (
        <Web scope={scope} privacy={privacy} />
      ) : (
        <Servers servers={mapServers} />
      )}

      <footer className="tv-foot">
        <span className={status.tone}>{status.label}</span>
        <span className={online < servers.length ? 'tv-suspicious' : ''}>
          {online} of {servers.length} servers online
        </span>
        {stale && overview.at > 0 && (
          <span className="tv-suspicious">
            Couldn’t refresh. Showing {formatRelativeTime(new Date(overview.at).toISOString()).toLowerCase()}.
          </span>
        )}
        <button type="button" onClick={openFullDashboard}>Full dashboard</button>
      </footer>

      {detail && <DetailDialog detail={detail} onClose={() => setDetail(null)} />}
    </main>
  );
}

const Sources = memo(function Sources({
  data,
  privacy,
  onOpen,
}: {
  data: OverviewData;
  privacy: boolean;
  onOpen: (detail: Detail) => void;
}) {
  const top = Math.max(1, ...data.topCountries.map((c) => c.totalEvents));
  const topPort = Math.max(1, ...data.topPorts.map((p) => p.events));
  return (
    <div className="tv-cols">
      <Panel title="Addresses" note="Press OK for details" className="tv-people">
        {data.topSourceIps.length === 0 ? <Empty>No addresses seen in this period.</Empty> : (
          <Rows slots={10}>
            {data.topSourceIps.slice(0, 10).map((ip) => (
              <button
                key={ip.ip}
                type="button"
                className="tv-row"
                onClick={() =>
                  onOpen({
                    title: maskIp(ip.ip, privacy),
                    tone: 'tv-num',
                    rows: [
                      ['Mostly', ip.primaryClassification],
                      ['Country', privacy || !ip.city ? ip.countryName : `${ip.city}, ${ip.countryName}`],
                      ['Network', `${ip.isp} (${ip.asn})`],
                      ['Events', count(ip.events)],
                      ['Blocked', count(ip.blocked)],
                      ['Suspicious', count(ip.suspicious)],
                      ['Last seen', formatRelativeTime(ip.lastSeen)],
                    ],
                  })
                }
              >
                <span className="tv-flag" aria-hidden="true">{countryCodeToFlag(ip.countryCode)}</span>
                <div className="tv-cut">
                  <div className="tv-num tv-cut">{maskIp(ip.ip, privacy)}</div>
                  <small className="tv-soft">{ip.primaryClassification}</small>
                </div>
                <span className="tv-num">{count(ip.events)}</span>
              </button>
            ))}
          </Rows>
        )}
      </Panel>
      <Panel title="Countries" className="tv-people">
        <Rows slots={10}>
          {data.topCountries.slice(0, 10).map((c) => (
            <div key={c.countryCode} className="tv-row">
              <span className="tv-flag" aria-hidden="true">{countryCodeToFlag(c.countryCode)}</span>
              <div className="tv-cut">
                <div className="tv-cut">{c.countryName}</div>
                <Bar share={(c.totalEvents / top) * 100} />
              </div>
              <span className="tv-num">{count(c.totalEvents)}</span>
            </div>
          ))}
        </Rows>
      </Panel>
      <Panel title="Ports" className="tv-pairs">
        <Rows slots={10}>
          {data.topPorts.slice(0, 10).map((p) => (
            <div key={`${p.port}-${p.protocol}`} className="tv-row">
              <div className="tv-cut">
                <div className="tv-cut">
                  <span className="tv-num">{p.port}</span> <span className="tv-soft">{p.service}</span>
                </div>
                <Bar share={(p.events / topPort) * 100} />
              </div>
              <span className="tv-num">{count(p.events)}</span>
            </div>
          ))}
        </Rows>
      </Panel>
    </div>
  );
});

const Waiting: React.FC<{ failed: boolean }> = ({ failed }) => (
  <Empty>{failed ? 'Couldn’t load this. Trying again every minute.' : 'Loading…'}</Empty>
);

const SignIns: React.FC<{ scope: string; privacy: boolean; onOpen: (detail: Detail) => void }> = ({ scope, privacy, onOpen }) => {
  const { api, selectedServerId, timeRange } = useApp();
  const { data, failed } = useTvData(`ssh|${scope}`, () => api.getSshAnalytics(selectedServerId, timeRange));
  if (!data) return <Waiting failed={failed} />;
  const s = data.summary;
  return (
    <div className="tv-view">
      <Numbers
        items={[
          { label: 'Failed SSH sign-ins', value: count(s.failedLogins), tone: 'tv-blocked' },
          { label: 'Successful', value: count(s.successfulLogins), tone: 'tv-allowed' },
          { label: 'Source addresses', value: count(s.uniqueSourceIps) },
          { label: 'Guessing passwords', value: count(s.suspectedBruteForceIps), tone: 'tv-suspicious' },
          { label: 'Banned by Fail2Ban', value: count(s.fail2banBannedIps) },
        ]}
      />
      <div className="tv-cols two">
        <Panel title="Password guessing" note="Press OK for details" className="tv-people">
          {data.bruteForceAlerts.length === 0 ? <Empty>Nobody is guessing passwords right now.</Empty> : (
            <Rows slots={8}>
              {data.bruteForceAlerts.slice(0, 8).map((a) => (
                <button
                  key={`${a.ip}-${a.targetVps}`}
                  type="button"
                  className="tv-row"
                  onClick={() =>
                    onOpen({
                      title: maskIp(a.ip, privacy),
                      tone: 'tv-num',
                      rows: [
                        ['Status', a.status],
                        ['Country', a.countryName],
                        ['Network', a.isp],
                        ['Attempts', count(a.attempts)],
                        ['Target', a.targetVps],
                        ['Usernames tried', privacy ? '••••' : sanitizeLogText(a.targetedUsernames.slice(0, 6).join(', '))],
                        ['Last seen', formatRelativeTime(a.lastSeen)],
                      ],
                    })
                  }
                >
                  <span className="tv-flag" aria-hidden="true">{countryCodeToFlag(a.countryCode)}</span>
                  <div className="tv-cut">
                    <div className="tv-num">{maskIp(a.ip, privacy)}</div>
                    <small className="tv-soft">{a.targetVps} · {a.status}</small>
                  </div>
                  <span className="tv-num">{count(a.attempts)}</span>
                </button>
              ))}
            </Rows>
          )}
        </Panel>
        <Panel title="Usernames tried" className="tv-pairs">
          {data.topUsernames.length === 0 ? <Empty>None in this period.</Empty> : (
            <Rows slots={8}>
              {data.topUsernames.slice(0, 8).map((u) => (
                <div key={u.username} className="tv-row">
                  <div className="tv-cut">
                    <div className="tv-num tv-cut">{privacy ? '••••' : sanitizeLogText(u.username)}</div>
                    <Bar share={u.sharePercent} />
                  </div>
                  <span className="tv-num">{count(u.attempts)}</span>
                </div>
              ))}
            </Rows>
          )}
        </Panel>
      </div>
    </div>
  );
};

const Web: React.FC<{ scope: string; privacy: boolean }> = ({ scope, privacy }) => {
  const { api, selectedServerId, timeRange } = useApp();
  const { data, failed } = useTvData(`web|${scope}`, () => api.getCaddyAnalytics(selectedServerId, timeRange));
  if (!data) return <Waiting failed={failed} />;
  const s = data.summary;
  const top = Math.max(1, ...data.topDomains.map((d) => d.requests));
  return (
    <div className="tv-view">
      <Numbers
        items={[
          { label: 'Web requests', value: count(s.totalRequests) },
          { label: 'Denied', value: count(s.deniedRequests), tone: 'tv-blocked' },
          { label: 'Visitors', value: count(s.uniqueVisitors) },
          { label: 'Typical response', value: `${Math.round(s.avgResponseTimeMs)} ms` },
          { label: 'Slowest 5%', value: `${Math.round(s.p95ResponseTimeMs)} ms` },
        ]}
      />
      <div className="tv-cols two">
        <Panel title="Sites" note="Requests, and how many were denied" className="tv-pairs tv-wide">
          {data.topDomains.length === 0 ? <Empty>No requests in this period.</Empty> : (
            <Rows slots={8}>
              {data.topDomains.slice(0, 8).map((d) => (
                <div key={d.domain} className="tv-row">
                  <div className="tv-cut">
                    <div className="tv-cut">{maskDomain(d.domain, privacy)}</div>
                    <Bar share={(d.requests / top) * 100} />
                  </div>
                  <span className="tv-num">
                    {count(d.requests)} <span className="tv-blocked">{count(d.denied)}</span>
                  </span>
                </div>
              ))}
            </Rows>
          )}
        </Panel>
        <Panel title="Suspicious requests" className="tv-pairs">
          {data.suspiciousPatterns.length === 0 ? <Empty>Nothing suspicious in this period.</Empty> : (
            <Rows slots={8}>
              {data.suspiciousPatterns.slice(0, 8).map((x) => (
                <div key={x.id} className="tv-row">
                  <div className="tv-cut">
                    <div className="tv-cut">{sanitizeLogText(x.pattern)}</div>
                    <small className="tv-soft">{x.uniqueIps} addresses</small>
                  </div>
                  <span className="tv-num">{count(x.hits)}</span>
                </div>
              ))}
            </Rows>
          )}
        </Panel>
      </div>
    </div>
  );
};
