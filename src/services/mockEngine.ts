import type {
  CaddyAnalyticsData,
  CountryAnalyticsItem,
  EventAction,
  EventClassification,
  EventSource,
  FirewallAnalyticsData,
  IpIntelligenceData,
  NewServerPayload,
  OverviewData,
  PortAnalyticsItem,
  ProtocolType,
  SecurityEvent,
  SshAnalyticsData,
  TimeRangeFilter,
  VpsServer,
} from '../types/security';

export interface SourceProfile {
  ip: string;
  countryCode: string;
  isoNumeric: string;
  countryName: string;
  city: string;
  latitude: number;
  longitude: number;
  asn: string;
  isp: string;
  organization: string;
  typicalAction: EventAction;
  weight: number;
}

export const INITIAL_VPS_SERVERS: VpsServer[] = [
  {
    id: 'vps-fra-01',
    name: 'de-fra-edge-01',
    hostname: 'edge01.fra.xlab.internal',
    ipAddress: '198.51.100.14',
    countryCode: 'DE',
    countryName: 'Germany',
    city: 'Frankfurt',
    latitude: 50.1109,
    longitude: 8.6821,
    status: 'online',
    agentStatus: 'connected',
    agentVersion: '0.9.4-linux-amd64',
    lastHeartbeat: new Date(Date.now() - 4000).toISOString(),
    cpuUsage: 24,
    ramUsage: 48,
    diskUsage: 39,
    uptimeSeconds: 84 * 86400 + 14 * 3600,
    incomingTraffic24h: 184220,
    blockedConnections24h: 28410,
    services: {
      caddy: 'active',
      firewall: 'active',
      firewallBackend: 'nftables',
      sshMonitor: 'active',
      mtlsEnabled: true,
    },
    os: 'Debian 12.8 Bookworm',
    kernel: '6.1.0-28-amd64',
  },
  {
    id: 'vps-ams-02',
    name: 'nl-ams-proxy-02',
    hostname: 'proxy02.ams.xlab.internal',
    ipAddress: '198.51.100.42',
    countryCode: 'NL',
    countryName: 'Netherlands',
    city: 'Amsterdam',
    latitude: 52.3676,
    longitude: 4.9041,
    status: 'online',
    agentStatus: 'connected',
    agentVersion: '0.9.4-linux-amd64',
    lastHeartbeat: new Date(Date.now() - 6000).toISOString(),
    cpuUsage: 31,
    ramUsage: 56,
    diskUsage: 44,
    uptimeSeconds: 61 * 86400 + 7 * 3600,
    incomingTraffic24h: 142890,
    blockedConnections24h: 19320,
    services: {
      caddy: 'active',
      firewall: 'active',
      firewallBackend: 'ufw',
      sshMonitor: 'active',
      mtlsEnabled: true,
    },
    os: 'Ubuntu 24.04.1 LTS',
    kernel: '6.8.0-49-generic',
  },
  {
    id: 'vps-nyc-01',
    name: 'us-nyc-app-01',
    hostname: 'app01.nyc.xlab.internal',
    ipAddress: '203.0.113.88',
    countryCode: 'US',
    countryName: 'United States',
    city: 'New York',
    latitude: 40.7128,
    longitude: -74.006,
    status: 'online',
    agentStatus: 'connected',
    agentVersion: '0.9.4-linux-amd64',
    lastHeartbeat: new Date(Date.now() - 3000).toISOString(),
    cpuUsage: 42,
    ramUsage: 64,
    diskUsage: 58,
    uptimeSeconds: 42 * 86400 + 19 * 3600,
    incomingTraffic24h: 211640,
    blockedConnections24h: 35880,
    services: {
      caddy: 'active',
      firewall: 'active',
      firewallBackend: 'ufw',
      sshMonitor: 'active',
      mtlsEnabled: true,
    },
    os: 'Ubuntu 24.04.1 LTS',
    kernel: '6.8.0-49-generic',
  },
  {
    id: 'vps-sin-01',
    name: 'sg-sin-edge-01',
    hostname: 'edge01.sin.xlab.internal',
    ipAddress: '203.0.113.129',
    countryCode: 'SG',
    countryName: 'Singapore',
    city: 'Singapore',
    latitude: 1.3521,
    longitude: 103.8198,
    status: 'online',
    agentStatus: 'connected',
    agentVersion: '0.9.3-linux-arm64',
    lastHeartbeat: new Date(Date.now() - 9000).toISOString(),
    cpuUsage: 19,
    ramUsage: 41,
    diskUsage: 33,
    uptimeSeconds: 112 * 86400 + 3 * 3600,
    incomingTraffic24h: 98410,
    blockedConnections24h: 16290,
    services: {
      caddy: 'active',
      firewall: 'active',
      firewallBackend: 'nftables',
      sshMonitor: 'active',
      mtlsEnabled: true,
    },
    os: 'Debian 12.8 Bookworm',
    kernel: '6.1.0-28-arm64',
  },
  {
    id: 'vps-hel-01',
    name: 'fi-hel-core-01',
    hostname: 'core01.hel.xlab.internal',
    ipAddress: '198.51.100.205',
    countryCode: 'FI',
    countryName: 'Finland',
    city: 'Helsinki',
    latitude: 60.1699,
    longitude: 24.9384,
    status: 'degraded',
    agentStatus: 'reconnecting',
    agentVersion: '0.9.2-linux-amd64',
    lastHeartbeat: new Date(Date.now() - 142000).toISOString(),
    cpuUsage: 67,
    ramUsage: 74,
    diskUsage: 71,
    uptimeSeconds: 19 * 86400 + 11 * 3600,
    incomingTraffic24h: 64120,
    blockedConnections24h: 11405,
    services: {
      caddy: 'degraded',
      firewall: 'active',
      firewallBackend: 'iptables',
      sshMonitor: 'active',
      mtlsEnabled: false,
    },
    os: 'Debian 12.7 Bookworm',
    kernel: '6.1.0-26-amd64',
  },
];

// Accurate ISO-3166 numeric codes matching world-atlas/countries-110m.json
export const SOURCE_PROFILES: SourceProfile[] = [
  { ip: '185.220.101.47', countryCode: 'RU', isoNumeric: '643', countryName: 'Russia', city: 'Moscow', latitude: 55.7558, longitude: 37.6173, asn: 'AS49505', isp: 'Selectel Network', organization: 'Selectel Ltd.', typicalAction: 'blocked', weight: 16 },
  { ip: '45.148.10.92', countryCode: 'RU', isoNumeric: '643', countryName: 'Russia', city: 'Saint Petersburg', latitude: 59.9311, longitude: 30.3609, asn: 'AS209366', isp: 'Aeza International', organization: 'Aeza Group', typicalAction: 'blocked', weight: 12 },
  { ip: '118.25.63.184', countryCode: 'CN', isoNumeric: '156', countryName: 'China', city: 'Shanghai', latitude: 31.2304, longitude: 121.4737, asn: 'AS45090', isp: 'Tencent Cloud Computing', organization: 'Shenzhen Tencent', typicalAction: 'blocked', weight: 15 },
  { ip: '47.92.118.210', countryCode: 'CN', isoNumeric: '156', countryName: 'China', city: 'Beijing', latitude: 39.9042, longitude: 116.4074, asn: 'AS37963', isp: 'Alibaba Cloud', organization: 'Hangzhou Alibaba Advertising', typicalAction: 'suspicious', weight: 11 },
  { ip: '167.94.138.61', countryCode: 'US', isoNumeric: '840', countryName: 'United States', city: 'Ashburn', latitude: 39.0438, longitude: -77.4874, asn: 'AS398324', isp: 'Censys Research', organization: 'Censys, Inc.', typicalAction: 'suspicious', weight: 10 },
  { ip: '192.241.214.79', countryCode: 'US', isoNumeric: '840', countryName: 'United States', city: 'San Francisco', latitude: 37.7749, longitude: -122.4194, asn: 'AS14061', isp: 'DigitalOcean', organization: 'DigitalOcean LLC', typicalAction: 'blocked', weight: 11 },
  { ip: '52.14.88.201', countryCode: 'US', isoNumeric: '840', countryName: 'United States', city: 'Columbus', latitude: 39.9612, longitude: -82.9988, asn: 'AS16509', isp: 'Amazon AWS', organization: 'Amazon.com Inc.', typicalAction: 'allowed', weight: 14 },
  { ip: '177.54.148.33', countryCode: 'BR', isoNumeric: '076', countryName: 'Brazil', city: 'São Paulo', latitude: -23.5505, longitude: -46.6333, asn: 'AS28573', isp: 'Claro NXT', organization: 'Claro S.A.', typicalAction: 'blocked', weight: 9 },
  { ip: '103.149.12.74', countryCode: 'IN', isoNumeric: '356', countryName: 'India', city: 'Mumbai', latitude: 19.076, longitude: 72.8777, asn: 'AS55836', isp: 'Reliance Jio', organization: 'Reliance Jio Infocomm', typicalAction: 'suspicious', weight: 8 },
  { ip: '14.161.42.19', countryCode: 'VN', isoNumeric: '704', countryName: 'Vietnam', city: 'Ho Chi Minh City', latitude: 10.8231, longitude: 106.6297, asn: 'AS45899', isp: 'VNPT Corp', organization: 'Vietnam Posts & Telecom', typicalAction: 'blocked', weight: 8 },
  { ip: '185.156.73.54', countryCode: 'NL', isoNumeric: '528', countryName: 'Netherlands', city: 'Rotterdam', latitude: 51.9244, longitude: 4.4777, asn: 'AS49981', isp: 'WorldStream B.V.', organization: 'WorldStream Hosting', typicalAction: 'suspicious', weight: 9 },
  { ip: '91.107.211.15', countryCode: 'DE', isoNumeric: '276', countryName: 'Germany', city: 'Nuremberg', latitude: 49.4521, longitude: 11.0767, asn: 'AS24940', isp: 'Hetzner Online', organization: 'Hetzner Online GmbH', typicalAction: 'allowed', weight: 13 },
  { ip: '84.115.238.94', countryCode: 'DE', isoNumeric: '276', countryName: 'Germany', city: 'Berlin', latitude: 52.52, longitude: 13.405, asn: 'AS3320', isp: 'Deutsche Telekom', organization: 'Deutsche Telekom AG', typicalAction: 'allowed', weight: 10 },
  { ip: '51.159.44.103', countryCode: 'FR', isoNumeric: '250', countryName: 'France', city: 'Paris', latitude: 48.8566, longitude: 2.3522, asn: 'AS12876', isp: 'Scaleway S.A.S.', organization: 'ONLINE S.A.S.', typicalAction: 'allowed', weight: 9 },
  { ip: '185.216.140.28', countryCode: 'GB', isoNumeric: '826', countryName: 'United Kingdom', city: 'London', latitude: 51.5072, longitude: -0.1276, asn: 'AS9009', isp: 'M247 Europe', organization: 'M247 Ltd.', typicalAction: 'allowed', weight: 9 },
  { ip: '121.135.164.82', countryCode: 'KR', isoNumeric: '410', countryName: 'South Korea', city: 'Seoul', latitude: 37.5665, longitude: 126.978, asn: 'AS4766', isp: 'Korea Telecom', organization: 'KT Corporation', typicalAction: 'suspicious', weight: 7 },
  { ip: '114.124.188.63', countryCode: 'ID', isoNumeric: '360', countryName: 'Indonesia', city: 'Jakarta', latitude: -6.2088, longitude: 106.8456, asn: 'AS7713', isp: 'Telkom Indonesia', organization: 'PT Telekomunikasi', typicalAction: 'blocked', weight: 7 },
  { ip: '85.105.72.141', countryCode: 'TR', isoNumeric: '792', countryName: 'Turkey', city: 'Istanbul', latitude: 41.0082, longitude: 28.9784, asn: 'AS9121', isp: 'Turk Telekom', organization: 'Turk Telekomunikasyon', typicalAction: 'blocked', weight: 6 },
  { ip: '154.72.164.22', countryCode: 'ZA', isoNumeric: '710', countryName: 'South Africa', city: 'Johannesburg', latitude: -26.2041, longitude: 28.0473, asn: 'AS37100', isp: 'SEACOM Ltd', organization: 'SEACOM Network', typicalAction: 'suspicious', weight: 5 },
  { ip: '103.86.96.100', countryCode: 'JP', isoNumeric: '392', countryName: 'Japan', city: 'Tokyo', latitude: 35.6762, longitude: 139.6503, asn: 'AS2516', isp: 'KDDI Corporation', organization: 'KDDI Corp.', typicalAction: 'allowed', weight: 8 },
  { ip: '194.26.135.119', countryCode: 'UA', isoNumeric: '804', countryName: 'Ukraine', city: 'Kyiv', latitude: 50.4501, longitude: 30.5234, asn: 'AS208091', isp: 'HostRoyale Tech', organization: 'HostRoyale', typicalAction: 'blocked', weight: 6 },
  { ip: '179.60.147.18', countryCode: 'AR', isoNumeric: '032', countryName: 'Argentina', city: 'Buenos Aires', latitude: -34.6037, longitude: -58.3816, asn: 'AS7303', isp: 'Telecom Argentina', organization: 'Telecom Argentina S.A.', typicalAction: 'suspicious', weight: 5 },
  { ip: '198.199.98.54', countryCode: 'CA', isoNumeric: '124', countryName: 'Canada', city: 'Toronto', latitude: 43.6532, longitude: -79.3832, asn: 'AS14061', isp: 'DigitalOcean Canada', organization: 'DigitalOcean LLC', typicalAction: 'allowed', weight: 7 },
  { ip: '101.187.44.12', countryCode: 'AU', isoNumeric: '036', countryName: 'Australia', city: 'Sydney', latitude: -33.8688, longitude: 151.2093, asn: 'AS1221', isp: 'Telstra Internet', organization: 'Telstra Pty Ltd', typicalAction: 'allowed', weight: 6 },
  { ip: '92.118.39.65', countryCode: 'RO', isoNumeric: '642', countryName: 'Romania', city: 'Bucharest', latitude: 44.4268, longitude: 26.1025, asn: 'AS9009', isp: 'M247 Romania', organization: 'M247 SRL', typicalAction: 'blocked', weight: 8 },
  { ip: '185.191.171.12', countryCode: 'PL', isoNumeric: '616', countryName: 'Poland', city: 'Warsaw', latitude: 52.2297, longitude: 21.0122, asn: 'AS24940', isp: 'OVH / Polish Peer', organization: 'DataCenter PL', typicalAction: 'allowed', weight: 6 },
];

export const PROTECTED_DOMAINS = [
  'monitor.xlab.internal',
  'api.xlab.internal',
  'vault.xlab.internal',
  'git.xlab.internal',
  'auth.xlab.internal',
  'grafana.xlab.internal',
];

const SUSPICIOUS_PATHS = [
  '/.env',
  '/wp-login.php',
  '/actuator/env',
  '/cgi-bin/.%2e/.%2e/etc/passwd',
  '/api/v1/admin/debug',
  '/xmlrpc.php',
  '/.git/config',
  '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
];

const NORMAL_PATHS = [
  '/api/v1/health',
  '/api/v1/telemetry/ingest',
  '/api/v1/auth/session',
  '/dashboard',
  '/metrics',
  '/v2/repositories',
  '/oauth2/token',
];

const SSH_USERNAMES = ['root', 'admin', 'ubuntu', 'deploy', 'postgres', 'test', 'oracle', 'git', 'debian', 'ops'];

const PORTS_META: Record<number, { service: string; protocol: 'TCP' | 'UDP' }> = {
  443: { service: 'HTTPS / Caddy', protocol: 'TCP' },
  22: { service: 'SSH', protocol: 'TCP' },
  80: { service: 'HTTP Redirect', protocol: 'TCP' },
  51820: { service: 'WireGuard', protocol: 'UDP' },
  5432: { service: 'PostgreSQL', protocol: 'TCP' },
  3306: { service: 'MySQL', protocol: 'TCP' },
  6379: { service: 'Redis', protocol: 'TCP' },
  8443: { service: 'Alt HTTPS / mTLS', protocol: 'TCP' },
  23: { service: 'Telnet Probe', protocol: 'TCP' },
  3389: { service: 'RDP Probe', protocol: 'TCP' },
  53: { service: 'DNS', protocol: 'UDP' },
};

// Deterministic pseudo-random helper for consistent period scaling
function seededRandom(seed: number): () => number {
  let s = seed % 2147483647;
  if (s <= 0) s += 2147483646;
  return () => {
    s = (s * 16807) % 2147483647;
    return (s - 1) / 2147483646;
  };
}

function getTimeScaleMultiplier(range: TimeRangeFilter): number {
  switch (range.preset) {
    case '1h':
      return 0.08;
    case '24h':
      return 1;
    case '7d':
      return 6.4;
    case '30d':
      return 26.8;
    case 'custom': {
      if (range.customStart && range.customEnd) {
        const days = Math.max(
          1,
          Math.min(
            90,
            Math.round(
              (new Date(range.customEnd).getTime() - new Date(range.customStart).getTime()) /
                86400000
            ) + 1
          )
        );
        return days * 0.92;
      }
      return 3.5;
    }
  }
}

let eventCounter = 10000;

export function generateLiveSecurityEvent(servers: VpsServer[], forcedServerId?: string): SecurityEvent {
  eventCounter += 1;
  const activeServers = servers.filter((s) => s.status !== 'offline');
  const pool =
    forcedServerId && forcedServerId !== 'all'
      ? servers.filter((s) => s.id === forcedServerId)
      : activeServers.length > 0
      ? activeServers
      : servers;

  const targetVps = pool[Math.floor(Math.random() * pool.length)] || servers[0];

  const totalWeight = SOURCE_PROFILES.reduce((acc, p) => acc + p.weight, 0);
  let pick = Math.random() * totalWeight;
  let profile = SOURCE_PROFILES[0];
  for (const p of SOURCE_PROFILES) {
    pick -= p.weight;
    if (pick <= 0) {
      profile = p;
      break;
    }
  }

  // Slight variance so each profile emits realistic mixed traffic
  const roll = Math.random();
  let action: EventAction = profile.typicalAction;
  if (roll > 0.78) {
    action = action === 'blocked' ? 'suspicious' : action === 'allowed' ? 'info' : 'blocked';
  }

  let source: EventSource = 'Caddy';
  let classification: EventClassification = 'Allowed connection';
  let destinationPort = 443;
  let protocol: ProtocolType = 'HTTPS';
  let domain: string | undefined;
  let httpMethod: string | undefined;
  let httpPath: string | undefined;
  let httpStatus: number | undefined;
  let responseTimeMs: number | undefined;
  let username: string | undefined;
  let authMethod: SecurityEvent['authMethod'];
  let firewallEngine: SecurityEvent['firewallEngine'];
  let ruleId: string | undefined;
  let rawLogSummary = '';

  const subRoll = Math.random();

  if (action === 'blocked') {
    if (subRoll < 0.34) {
      source = 'Linux firewall';
      classification = Math.random() < 0.25 ? 'Possible port scan' : 'Firewall blocked connection';
      const fwPorts = [22, 23, 3306, 5432, 6379, 3389, 80, 51820, 8443];
      destinationPort = fwPorts[Math.floor(Math.random() * fwPorts.length)];
      protocol = destinationPort === 51820 || destinationPort === 53 ? 'UDP' : 'TCP';
      firewallEngine = targetVps.services.firewallBackend;
      ruleId = `${firewallEngine.toUpperCase()}-DROP-${destinationPort}`;
      rawLogSummary = `[kernel] ${firewallEngine.toUpperCase()} BLOCK IN=eth0 SRC=${profile.ip} DST=${targetVps.ipAddress} PROTO=${protocol} DPT=${destinationPort} SYN`;
    } else if (subRoll < 0.56) {
      source = 'SSH';
      classification = 'SSH authentication failure';
      destinationPort = 22;
      protocol = 'SSH';
      username = SSH_USERNAMES[Math.floor(Math.random() * SSH_USERNAMES.length)];
      authMethod = Math.random() < 0.65 ? 'password' : 'publickey';
      rawLogSummary = `sshd[18492]: Failed ${authMethod} for invalid user ${username} from ${profile.ip} port ${41000 + Math.floor(Math.random() * 19000)} ssh2`;
    } else if (subRoll < 0.74) {
      source = 'mTLS';
      classification = 'mTLS rejection';
      destinationPort = 443;
      protocol = 'TLS';
      domain = PROTECTED_DOMAINS[Math.floor(Math.random() * PROTECTED_DOMAINS.length)];
      httpStatus = 495;
      authMethod = 'mtls-cert';
      rawLogSummary = `caddy.tls.handshake: client certificate verification failed for host=${domain} remote_ip=${profile.ip} reason=unknown_ca`;
    } else if (subRoll < 0.88) {
      source = 'Caddy';
      classification = Math.random() < 0.55 ? 'Country restriction' : 'Rate limit exceeded';
      destinationPort = 443;
      protocol = 'HTTPS';
      domain = PROTECTED_DOMAINS[Math.floor(Math.random() * PROTECTED_DOMAINS.length)];
      httpMethod = Math.random() < 0.7 ? 'GET' : 'POST';
      httpPath = SUSPICIOUS_PATHS[Math.floor(Math.random() * SUSPICIOUS_PATHS.length)];
      httpStatus = classification === 'Country restriction' ? 403 : 429;
      responseTimeMs = 2 + Math.floor(Math.random() * 9);
      rawLogSummary = `caddy.http.log.access: status=${httpStatus} method=${httpMethod} host=${domain} uri=${httpPath} remote_ip=${profile.ip}`;
    } else {
      source = 'Fail2Ban';
      classification = 'SSH authentication failure';
      destinationPort = 22;
      protocol = 'TCP';
      username = SSH_USERNAMES[Math.floor(Math.random() * 4)];
      ruleId = 'sshd-aggressive';
      rawLogSummary = `fail2ban.actions: [sshd] Ban ${profile.ip} after 5 failed authentication attempts on ${targetVps.name}`;
    }
  } else if (action === 'suspicious') {
    if (subRoll < 0.55) {
      source = 'Caddy';
      classification = 'Suspicious HTTP request';
      destinationPort = 443;
      protocol = 'HTTPS';
      domain = PROTECTED_DOMAINS[Math.floor(Math.random() * PROTECTED_DOMAINS.length)];
      httpMethod = Math.random() < 0.75 ? 'GET' : 'POST';
      httpPath = SUSPICIOUS_PATHS[Math.floor(Math.random() * SUSPICIOUS_PATHS.length)];
      httpStatus = Math.random() < 0.6 ? 404 : 401;
      responseTimeMs = 8 + Math.floor(Math.random() * 26);
      rawLogSummary = `caddy.http.log.access: status=${httpStatus} method=${httpMethod} host=${domain} uri=${httpPath} ua=python-requests/2.31`;
    } else if (subRoll < 0.82) {
      source = 'Linux firewall';
      classification = 'Possible port scan';
      const scanPorts = [8443, 8080, 5432, 6379, 22, 3306];
      destinationPort = scanPorts[Math.floor(Math.random() * scanPorts.length)];
      protocol = 'TCP';
      firewallEngine = targetVps.services.firewallBackend;
      ruleId = 'SYN-PROBE-DETECT';
      rawLogSummary = `[netfilter] Sequential SYN probe detected from ${profile.ip} across multiple ports targeting ${targetVps.name}`;
    } else {
      source = 'Caddy';
      classification = 'Rate limit exceeded';
      destinationPort = 443;
      protocol = 'HTTPS';
      domain = PROTECTED_DOMAINS[Math.floor(Math.random() * PROTECTED_DOMAINS.length)];
      httpMethod = 'POST';
      httpPath = '/api/v1/auth/session';
      httpStatus = 429;
      responseTimeMs = 5 + Math.floor(Math.random() * 11);
      rawLogSummary = `caddy.http.handlers.rate_limit: threshold exceeded (120 req/min) for ${profile.ip} on ${domain}`;
    }
  } else {
    // Allowed or informational
    if (subRoll < 0.84) {
      source = 'Caddy';
      classification = 'Allowed connection';
      action = 'allowed';
      destinationPort = 443;
      protocol = 'HTTPS';
      domain = PROTECTED_DOMAINS[Math.floor(Math.random() * PROTECTED_DOMAINS.length)];
      httpMethod = Math.random() < 0.72 ? 'GET' : Math.random() < 0.85 ? 'POST' : 'PUT';
      httpPath = NORMAL_PATHS[Math.floor(Math.random() * NORMAL_PATHS.length)];
      httpStatus = Math.random() < 0.9 ? 200 : 204;
      responseTimeMs = 11 + Math.floor(Math.random() * 48);
      rawLogSummary = `caddy.http.log.access: status=${httpStatus} method=${httpMethod} host=${domain} uri=${httpPath} tls=TLS1.3 mtls=verified`;
    } else {
      source = 'SSH';
      classification = 'Successful authentication';
      action = 'info';
      destinationPort = 22;
      protocol = 'SSH';
      username = Math.random() < 0.6 ? 'ops' : 'deploy';
      authMethod = 'publickey';
      rawLogSummary = `sshd[22104]: Accepted publickey for ${username} from ${profile.ip} port 54120 ssh2: ED25519 SHA256:xLabOpsKey`;
    }
  }

  return {
    id: `evt-${Date.now()}-${eventCounter}`,
    timestamp: new Date().toISOString(),
    sourceIp: profile.ip,
    geo: {
      countryCode: profile.countryCode,
      isoNumeric: profile.isoNumeric,
      countryName: profile.countryName,
      city: profile.city,
      latitude: profile.latitude,
      longitude: profile.longitude,
      isApproximate: true,
    },
    asn: profile.asn,
    isp: profile.isp,
    organization: profile.organization,
    vpsId: targetVps.id,
    vpsName: targetVps.name,
    vpsLocation: {
      countryCode: targetVps.countryCode,
      city: targetVps.city,
      latitude: targetVps.latitude,
      longitude: targetVps.longitude,
    },
    destinationPort,
    protocol,
    source,
    classification,
    action,
    domain,
    httpMethod,
    httpPath,
    httpStatus,
    responseTimeMs,
    username,
    authMethod,
    firewallEngine,
    ruleId,
    userAgent: source === 'Caddy' ? (action === 'allowed' ? 'Mozilla/5.0 (xLab Client)' : 'Go-http-client/1.1') : undefined,
    rawLogSummary,
  };
}

export function generateInitialEvents(servers: VpsServer[], count = 140): SecurityEvent[] {
  const now = Date.now();
  const list: SecurityEvent[] = [];
  for (let i = 0; i < count; i++) {
    const ev = generateLiveSecurityEvent(servers);
    ev.timestamp = new Date(now - i * (18000 + Math.floor(Math.random() * 24000))).toISOString();
    list.push(ev);
  }
  return list.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
}

function getServerScaleFactor(servers: VpsServer[], serverId: string): number {
  if (serverId === 'all') return 1;
  const idx = servers.findIndex((s) => s.id === serverId);
  if (idx === -1) return 0.25;
  const weights = [0.28, 0.22, 0.31, 0.14, 0.09];
  return weights[idx % weights.length];
}

export function buildMockOverview(
  servers: VpsServer[],
  serverId: string,
  timeRange: TimeRangeFilter
): OverviewData {
  const scale = getTimeScaleMultiplier(timeRange) * getServerScaleFactor(servers, serverId);
  const seed = serverId.split('').reduce((a, c) => a + c.charCodeAt(0), 0) + timeRange.preset.charCodeAt(0) * 19;
  const rand = seededRandom(seed);

  const totalRequests = Math.max(120, Math.round(701280 * scale));
  const blockedConnections = Math.max(24, Math.round(totalRequests * (0.148 + rand() * 0.04)));
  const suspiciousConnections = Math.max(12, Math.round(totalRequests * (0.045 + rand() * 0.02)));
  const allowedConnections = Math.max(80, totalRequests - blockedConnections - suspiciousConnections);
  const uniqueSourceIps = Math.max(18, Math.round(14820 * Math.pow(scale, 0.62)));
  const countriesDetected = Math.min(84, Math.max(12, Math.round(47 * Math.pow(scale, 0.22))));
  const failedAuthAttempts = Math.max(9, Math.round(blockedConnections * 0.24));
  const successfulMtlsAuthentications = Math.max(1, Math.round(allowedConnections * 0.02));
  const missingClientCertificates = Math.max(3, Math.round(blockedConnections * 0.09));
  const rejectedMtlsConnections = Math.max(4, Math.round(blockedConnections * 0.115));
  const onlineCount =
    serverId === 'all'
      ? servers.filter((s) => s.status === 'online').length
      : servers.find((s) => s.id === serverId)?.status === 'online'
      ? 1
      : 0;
  const totalVps = serverId === 'all' ? servers.length : 1;

  const makeTrend = (base: number, vol = 0.18) =>
    Array.from({ length: 12 }, (_, i) => Math.max(1, Math.round(base * (0.85 + Math.sin(i * 0.65 + rand()) * vol + rand() * 0.15))));

  // Group source profiles by country
  const byCountry = new Map<string, CountryAnalyticsItem>();
  for (const p of SOURCE_PROFILES) {
    const existing = byCountry.get(p.countryCode);
    const evCount = Math.max(4, Math.round(p.weight * 485 * scale * (0.85 + rand() * 0.35)));
    const blocked = Math.round(evCount * (p.typicalAction === 'blocked' ? 0.68 : p.typicalAction === 'suspicious' ? 0.34 : 0.08));
    const suspicious = Math.round(evCount * (p.typicalAction === 'suspicious' ? 0.44 : 0.14));
    const allowed = Math.max(0, evCount - blocked - suspicious);

    if (existing) {
      existing.totalEvents += evCount;
      existing.blocked += blocked;
      existing.suspicious += suspicious;
      existing.allowed += allowed;
    } else {
      const targetVps =
        serverId === 'all'
          ? servers[Math.floor(rand() * servers.length)]?.name || 'de-fra-edge-01'
          : servers.find((s) => s.id === serverId)?.name || 'de-fra-edge-01';
      byCountry.set(p.countryCode, {
        countryCode: p.countryCode,
        isoNumeric: p.isoNumeric,
        countryName: p.countryName,
        totalEvents: evCount,
        blocked,
        suspicious,
        allowed,
        sharePercent: 0,
        latitude: p.latitude,
        longitude: p.longitude,
        topCity: p.city,
        topIp: p.ip,
        topAsn: p.asn,
        topIsp: p.isp,
        targetedPorts: p.typicalAction === 'blocked' ? [22, 443, 5432] : [443, 8443],
        targetedVps: targetVps,
        lastObserved: new Date(Date.now() - Math.floor(rand() * 180000)).toISOString(),
        primaryClassification:
          p.typicalAction === 'blocked'
            ? 'Firewall blocked connection'
            : p.typicalAction === 'suspicious'
            ? 'Suspicious HTTP request'
            : 'Allowed connection',
      });
    }
  }

  const topCountries = [...byCountry.values()].sort((a, b) => b.totalEvents - a.totalEvents);
  const countryTotal = topCountries.reduce((a, c) => a + c.totalEvents, 0) || 1;
  topCountries.forEach((c) => {
    c.sharePercent = Number(((c.totalEvents / countryTotal) * 100).toFixed(1));
  });

  const portSeeds: Array<[number, number]> = [
    [443, 0.48],
    [22, 0.21],
    [80, 0.11],
    [8443, 0.065],
    [51820, 0.045],
    [5432, 0.032],
    [3306, 0.025],
    [6379, 0.018],
    [23, 0.015],
  ];

  const topPorts: PortAnalyticsItem[] = portSeeds.map(([port, share]) => {
    const meta = PORTS_META[port] || { service: 'Custom', protocol: 'TCP' };
    const events = Math.max(5, Math.round(totalRequests * share * (0.9 + rand() * 0.2)));
    const blockRatio = port === 443 ? 0.09 : port === 22 ? 0.91 : port === 80 ? 0.28 : 0.86;
    const blocked = Math.round(events * blockRatio);
    return {
      port,
      service: meta.service,
      protocol: meta.protocol,
      events,
      blocked,
      allowed: Math.max(0, events - blocked),
      sharePercent: Number((share * 100).toFixed(1)),
    };
  });

  const topSourceIps = SOURCE_PROFILES.slice(0, 12)
    .map((p) => {
      const events = Math.max(3, Math.round(p.weight * 290 * scale * (0.8 + rand() * 0.4)));
      const blocked = Math.round(events * (p.typicalAction === 'blocked' ? 0.78 : p.typicalAction === 'suspicious' ? 0.35 : 0.06));
      const suspicious = Math.round(events * (p.typicalAction === 'suspicious' ? 0.45 : 0.14));
      return {
        ip: p.ip,
        countryCode: p.countryCode,
        countryName: p.countryName,
        city: p.city,
        asn: p.asn,
        isp: p.isp,
        events,
        blocked,
        suspicious,
        lastSeen: new Date(Date.now() - Math.floor(rand() * 300000)).toISOString(),
        primaryClassification:
          p.typicalAction === 'blocked'
            ? ('Firewall blocked connection' as EventClassification)
            : p.typicalAction === 'suspicious'
            ? ('Suspicious HTTP request' as EventClassification)
            : ('Allowed connection' as EventClassification),
      };
    })
    .sort((a, b) => b.events - a.events);

  const topVpsTargets = servers
    .filter((s) => serverId === 'all' || s.id === serverId)
    .map((s) => ({
      name: s.name,
      sublabel: `${s.city}, ${s.countryCode}`,
      total: Math.max(40, Math.round(s.incomingTraffic24h * getTimeScaleMultiplier(timeRange))),
      blocked: Math.max(10, Math.round(s.blockedConnections24h * getTimeScaleMultiplier(timeRange))),
      allowed: Math.max(30, Math.round((s.incomingTraffic24h - s.blockedConnections24h) * getTimeScaleMultiplier(timeRange))),
    }))
    .sort((a, b) => b.total - a.total);

  const topDomains = PROTECTED_DOMAINS.map((dom, idx) => {
    const share = [0.31, 0.25, 0.16, 0.12, 0.09, 0.07][idx] || 0.05;
    const total = Math.max(20, Math.round(totalRequests * 0.62 * share));
    const blocked = Math.round(total * (0.08 + idx * 0.025));
    return {
      name: dom,
      sublabel: idx < 4 ? 'mTLS Enforced' : 'Public + GeoFilter',
      total,
      blocked,
      allowed: total - blocked,
    };
  });

  const bucketCount = timeRange.preset === '1h' ? 12 : timeRange.preset === '24h' ? 24 : timeRange.preset === '7d' ? 14 : 15;
  const now = Date.now();
  const stepMs =
    timeRange.preset === '1h'
      ? 5 * 60 * 1000
      : timeRange.preset === '24h'
      ? 3600 * 1000
      : timeRange.preset === '7d'
      ? 12 * 3600 * 1000
      : 2 * 86400 * 1000;

  const trafficSeries = Array.from({ length: bucketCount }, (_, i) => {
    const ts = new Date(now - (bucketCount - 1 - i) * stepMs);
    const label =
      timeRange.preset === '1h' || timeRange.preset === '24h'
        ? `${String(ts.getHours()).padStart(2, '0')}:${String(ts.getMinutes()).padStart(2, '0')}`
        : ts.toLocaleDateString('en-US', { month: 'short', day: '2-digit' });
    const wave = 0.78 + Math.sin(i * 0.55) * 0.22 + rand() * 0.18;
    const bucketTotal = Math.max(25, Math.round((totalRequests / bucketCount) * wave));
    const blocked = Math.round(bucketTotal * (0.14 + rand() * 0.06));
    const suspicious = Math.round(bucketTotal * (0.04 + rand() * 0.03));
    const allowed = Math.max(10, bucketTotal - blocked - suspicious);
    return {
      label,
      timestamp: ts.toISOString(),
      total: bucketTotal,
      allowed,
      blocked,
      suspicious,
    };
  });

  const httpStatusDistribution = [
    { name: '2xx OK', value: Math.round(allowedConnections * 0.89), color: '#10b981', detail: 'Verified responses' },
    { name: '3xx Redirect', value: Math.round(allowedConnections * 0.11), color: '#22d3ee', detail: 'HTTP → HTTPS upgrades' },
    { name: '401 / 403 Denied', value: Math.round(blockedConnections * 0.32), color: '#f59e0b', detail: 'Auth & country policy' },
    { name: '404 Probe', value: Math.round(suspiciousConnections * 0.65), color: '#818cf8', detail: 'Unmatched paths' },
    { name: '429 / 495 mTLS', value: Math.round(rejectedMtlsConnections + blockedConnections * 0.14), color: '#ef4444', detail: 'Rate limit & cert reject' },
    { name: '5xx Upstream', value: Math.max(4, Math.round(totalRequests * 0.002)), color: '#f43f5e', detail: 'Backend timeouts' },
  ];

  const authFailureTrend = trafficSeries.slice(-12).map((pt) => ({
    label: pt.label,
    sshFailed: Math.max(2, Math.round(pt.blocked * 0.21)),
    mtlsRejected: Math.max(1, Math.round(pt.blocked * 0.11)),
    httpAuthFailed: Math.max(1, Math.round(pt.suspicious * 0.28)),
  }));

  const eventCategories = [
    { name: 'Firewall blocked', value: Math.round(blockedConnections * 0.42), color: '#ef4444' },
    { name: 'SSH auth failure', value: Math.round(failedAuthAttempts * 0.72), color: '#f97316' },
    { name: 'mTLS rejection', value: rejectedMtlsConnections, color: '#e11d48' },
    { name: 'Suspicious HTTP', value: Math.round(suspiciousConnections * 0.68), color: '#f59e0b' },
    { name: 'Country policy', value: Math.round(blockedConnections * 0.16), color: '#a855f7' },
    { name: 'Port scan probe', value: Math.round(suspiciousConnections * 0.32), color: '#38bdf8' },
  ];

  const ispMap = new Map<string, { asn: string; isp: string; countryCode: string; events: number; blocked: number }>();
  for (const ipItem of topSourceIps) {
    const ex = ispMap.get(ipItem.asn);
    if (ex) {
      ex.events += ipItem.events;
      ex.blocked += ipItem.blocked;
    } else {
      ispMap.set(ipItem.asn, {
        asn: ipItem.asn,
        isp: ipItem.isp,
        countryCode: ipItem.countryCode,
        events: ipItem.events,
        blocked: ipItem.blocked,
      });
    }
  }

  const topIsps = [...ispMap.values()]
    .map((item) => ({
      asn: item.asn,
      isp: item.isp,
      countryCode: item.countryCode,
      events: item.events,
      blockedPercent: Math.round((item.blocked / (item.events || 1)) * 100),
    }))
    .sort((a, b) => b.events - a.events)
    .slice(0, 8);

  return {
    generatedAt: new Date().toISOString(),
    stats: {
      totalRequests: {
        id: 'totalRequests',
        label: 'Observed HTTP Requests',
        value: totalRequests,
        previousValue: Math.round(totalRequests * 0.91),
        changePercent: 9.4,
        trend: makeTrend(totalRequests / 12),
        sentiment: 'neutral',
      },
      blockedConnections: {
        id: 'blockedConnections',
        label: 'Blocked Events',
        value: blockedConnections,
        previousValue: Math.round(blockedConnections * 0.87),
        changePercent: 14.2,
        trend: makeTrend(blockedConnections / 12, 0.24),
        sentiment: 'danger',
      },
      allowedConnections: {
        id: 'allowedConnections',
        label: 'Allowed Events',
        value: allowedConnections,
        previousValue: Math.round(allowedConnections * 0.93),
        changePercent: 7.1,
        trend: makeTrend(allowedConnections / 12, 0.14),
        sentiment: 'positive',
      },
      uniqueSourceIps: {
        id: 'uniqueSourceIps',
        label: 'Unique Source IPs',
        value: uniqueSourceIps,
        previousValue: Math.round(uniqueSourceIps * 0.96),
        changePercent: 4.3,
        trend: makeTrend(uniqueSourceIps / 12, 0.16),
        sentiment: 'neutral',
      },
      countriesDetected: {
        id: 'countriesDetected',
        label: 'Countries Detected',
        value: countriesDetected,
        previousValue: Math.max(1, countriesDetected - 3),
        changePercent: 6.8,
        trend: makeTrend(countriesDetected, 0.08),
        sentiment: 'neutral',
      },
      failedAuthAttempts: {
        id: 'failedAuthAttempts',
        label: 'Failed Auth Attempts',
        value: failedAuthAttempts,
        previousValue: Math.round(failedAuthAttempts * 1.09),
        changePercent: -8.3,
        trend: makeTrend(failedAuthAttempts / 12, 0.25),
        sentiment: 'warning',
      },
      successfulMtlsAuthentications: {
        id: 'successfulMtlsAuthentications',
        label: 'Successful mTLS Authentications',
        value: successfulMtlsAuthentications,
        previousValue: Math.round(successfulMtlsAuthentications * 0.94),
        changePercent: 6.4,
        trend: makeTrend(successfulMtlsAuthentications / 12, 0.12),
        sentiment: 'positive',
      },
      missingClientCertificates: {
        id: 'missingClientCertificates',
        label: 'Missing Client Certificate',
        value: missingClientCertificates,
        previousValue: Math.round(missingClientCertificates * 0.9),
        changePercent: 11.1,
        trend: makeTrend(missingClientCertificates / 12, 0.2),
        sentiment: 'danger',
      },
      rejectedMtlsConnections: {
        id: 'rejectedMtlsConnections',
        label: 'Rejected mTLS Handshakes',
        value: rejectedMtlsConnections,
        previousValue: Math.round(rejectedMtlsConnections * 0.89),
        changePercent: 11.8,
        trend: makeTrend(rejectedMtlsConnections / 12, 0.22),
        sentiment: 'danger',
      },
      onlineVpsServers: {
        id: 'onlineVpsServers',
        label: 'Online VPS Servers',
        value: onlineCount,
        previousValue: totalVps,
        changePercent: totalVps > 0 ? Math.round((onlineCount / totalVps) * 100) : 0,
        unit: `/ ${totalVps}`,
        trend: Array.from({ length: 12 }, (_, i) => (i > 9 && onlineCount < totalVps ? onlineCount : totalVps)),
        sentiment: onlineCount === totalVps ? 'positive' : 'warning',
      },
    },
    topCountries,
    topPorts,
    topSourceIps,
    topVpsTargets,
    topDomains,
    trafficSeries,
    httpStatusDistribution,
    authFailureTrend,
    eventCategories,
    topIsps,
    telemetry: {
      Caddy: totalRequests,
      'Linux firewall': blockedConnections,
      SSH: failedAuthAttempts,
      'Fail2Ban': Math.round(blockedConnections * 0.03),
      mTLS: rejectedMtlsConnections,
    },
    telemetryAvailability: {
      mtls: {
        available: true,
        success_available: true,
        missing_available: true,
        rejection_available: true,
        success_state: 'active' as const,
        missing_state: 'active' as const,
        rejection_state: 'active' as const,
        configured: true,
        detail: 'Demo telemetry',
      },
    },
  };
}

export function buildMockCaddyAnalytics(
  servers: VpsServer[],
  events: SecurityEvent[],
  serverId: string,
  timeRange: TimeRangeFilter,
  domainFilter: string
): CaddyAnalyticsData {
  const scale =
    getTimeScaleMultiplier(timeRange) *
    getServerScaleFactor(servers, serverId) *
    (domainFilter === 'all' ? 1 : 0.24);
  const rand = seededRandom(domainFilter.length * 41 + serverId.length * 13);

  const totalRequests = Math.max(140, Math.round(438900 * scale));
  const deniedRequests = Math.round(totalRequests * (0.095 + rand() * 0.04));
  const allowedRequests = totalRequests - deniedRequests;
  const durationSeconds = timeRange.preset === '1h' ? 3600 : timeRange.preset === '24h' ? 86400 : timeRange.preset === '7d' ? 604800 : 2592000;

  const filteredEvents = events.filter(
    (e) =>
      (e.source === 'Caddy' || e.source === 'mTLS') &&
      (serverId === 'all' || e.vpsId === serverId) &&
      (domainFilter === 'all' || e.domain === domainFilter)
  );

  return {
    domains: PROTECTED_DOMAINS,
    summary: {
      totalRequests,
      requestsPerSecond: Number((totalRequests / durationSeconds).toFixed(2)),
      allowedRequests,
      deniedRequests,
      uniqueVisitors: Math.max(24, Math.round(8940 * Math.pow(scale, 0.65))),
      authFailures: Math.max(5, Math.round(deniedRequests * 0.22)),
      missingClientCertificates: Math.max(3, Math.round(deniedRequests * 0.095)),
      successfulMtlsAuthentications: Math.max(1, Math.round(allowedRequests * 0.018)),
      mtlsRejections: Math.max(3, Math.round(deniedRequests * 0.19)),
      countryRestrictions: Math.max(8, Math.round(deniedRequests * 0.34)),
      avgResponseTimeMs: Math.round(24 + rand() * 14),
      p95ResponseTimeMs: Math.round(68 + rand() * 34),
    },
    statusCodes: [
      { name: '200 OK', value: Math.round(allowedRequests * 0.84), color: '#10b981' },
      { name: '204 / 304', value: Math.round(allowedRequests * 0.11), color: '#22d3ee' },
      { name: '301 / 302', value: Math.round(allowedRequests * 0.05), color: '#38bdf8' },
      { name: '401 / 403', value: Math.round(deniedRequests * 0.42), color: '#f59e0b' },
      { name: '404 Not Found', value: Math.round(deniedRequests * 0.28), color: '#818cf8' },
      { name: '429 Rate Limit', value: Math.round(deniedRequests * 0.14), color: '#f97316' },
      { name: '495 mTLS Fail', value: Math.round(deniedRequests * 0.13), color: '#ef4444' },
      { name: '5xx Error', value: Math.max(2, Math.round(deniedRequests * 0.03)), color: '#e11d48' },
    ],
    httpMethods: [
      { name: 'GET', value: Math.round(totalRequests * 0.68), color: '#22d3ee' },
      { name: 'POST', value: Math.round(totalRequests * 0.21), color: '#6366f1' },
      { name: 'HEAD', value: Math.round(totalRequests * 0.05), color: '#94a3b8' },
      { name: 'PUT', value: Math.round(totalRequests * 0.035), color: '#10b981' },
      { name: 'OPTIONS', value: Math.round(totalRequests * 0.018), color: '#f59e0b' },
      { name: 'DELETE', value: Math.round(totalRequests * 0.007), color: '#ef4444' },
    ],
    topDomains: PROTECTED_DOMAINS.filter((d) => domainFilter === 'all' || d === domainFilter).map((d, idx) => {
      const reqs = Math.max(40, Math.round(totalRequests * ([0.32, 0.24, 0.16, 0.12, 0.09, 0.07][idx] || 0.15)));
      return {
        domain: d,
        requests: reqs,
        denied: Math.round(reqs * (0.07 + idx * 0.02)),
        avgMs: 18 + idx * 5,
        mtlsEnforced: idx < 4,
      };
    }),
    topPaths: [
      { path: '/api/v1/telemetry/ingest', domain: 'api.xlab.internal', requests: Math.round(totalRequests * 0.26), status4xx5xx: Math.round(deniedRequests * 0.04), avgMs: 19, flagged: false },
      { path: '/api/v1/health', domain: 'monitor.xlab.internal', requests: Math.round(totalRequests * 0.19), status4xx5xx: 12, avgMs: 6, flagged: false },
      { path: '/api/v1/auth/session', domain: 'auth.xlab.internal', requests: Math.round(totalRequests * 0.14), status4xx5xx: Math.round(deniedRequests * 0.18), avgMs: 31, flagged: false },
      { path: '/.env', domain: 'api.xlab.internal', requests: Math.round(deniedRequests * 0.16), status4xx5xx: Math.round(deniedRequests * 0.16), avgMs: 4, flagged: true },
      { path: '/wp-login.php', domain: 'monitor.xlab.internal', requests: Math.round(deniedRequests * 0.13), status4xx5xx: Math.round(deniedRequests * 0.13), avgMs: 3, flagged: true },
      { path: '/actuator/env', domain: 'vault.xlab.internal', requests: Math.round(deniedRequests * 0.09), status4xx5xx: Math.round(deniedRequests * 0.09), avgMs: 4, flagged: true },
      { path: '/.git/config', domain: 'git.xlab.internal', requests: Math.round(deniedRequests * 0.07), status4xx5xx: Math.round(deniedRequests * 0.07), avgMs: 5, flagged: true },
    ].filter((p) => domainFilter === 'all' || p.domain === domainFilter),
    sourceCountries: [
      { countryCode: 'DE', countryName: 'Germany', requests: Math.round(totalRequests * 0.26), denied: Math.round(deniedRequests * 0.06) },
      { countryCode: 'US', countryName: 'United States', requests: Math.round(totalRequests * 0.22), denied: Math.round(deniedRequests * 0.19) },
      { countryCode: 'NL', countryName: 'Netherlands', requests: Math.round(totalRequests * 0.13), denied: Math.round(deniedRequests * 0.11) },
      { countryCode: 'RU', countryName: 'Russia', requests: Math.round(totalRequests * 0.10), denied: Math.round(deniedRequests * 0.27) },
      { countryCode: 'CN', countryName: 'China', requests: Math.round(totalRequests * 0.08), denied: Math.round(deniedRequests * 0.21) },
      { countryCode: 'GB', countryName: 'United Kingdom', requests: Math.round(totalRequests * 0.07), denied: Math.round(deniedRequests * 0.04) },
    ],
    responseTimeSeries: Array.from({ length: 12 }, (_, i) => ({
      label: `${String((i * 2) % 24).padStart(2, '0')}:00`,
      p50: Math.round(16 + Math.sin(i * 0.7) * 5 + rand() * 4),
      p95: Math.round(52 + Math.cos(i * 0.5) * 14 + rand() * 11),
      p99: Math.round(98 + Math.sin(i * 0.4) * 28 + rand() * 19),
    })),
    mtlsCategories: [
      { name: 'mTLS authentication success', value: Math.max(1, Math.round(allowedRequests * 0.015)), color: '#10b981' },
      { name: 'mTLS missing client certificate', value: Math.max(1, Math.round(deniedRequests * 0.08)), color: '#e11d48' },
      { name: 'mTLS certificate invalid', value: Math.max(1, Math.round(deniedRequests * 0.055)), color: '#dc2626' },
      { name: 'mTLS certificate expired', value: Math.max(1, Math.round(deniedRequests * 0.025)), color: '#b91c1c' },
      { name: 'mTLS certificate revoked', value: Math.max(0, Math.round(deniedRequests * 0.012)), color: '#7f1d1d' },
      { name: 'mTLS hostname mismatch', value: Math.max(0, Math.round(deniedRequests * 0.018)), color: '#f97316' },
    ],
    mtlsMonitoringAvailable: true,
    mtlsSuccessMonitoringAvailable: true,
    mtlsMissingMonitoringAvailable: true,
    mtlsRejectionMonitoringAvailable: true,
    mtlsSuccessState: 'active' as const,
    mtlsMissingState: 'active' as const,
    mtlsRejectionState: 'active' as const,
    suspiciousPatterns: [
      { id: 'sp-1', pattern: 'Dotfile & secret discovery (/.env, /.git/config)', category: 'Credential Probe', hits: Math.max(12, Math.round(deniedRequests * 0.21)), uniqueIps: Math.max(4, Math.round(284 * scale)), samplePath: '/.env', actionTaken: '403 Policy Drop' },
      { id: 'sp-2', pattern: 'Path traversal sequence (../, %2e%2e/)', category: 'Directory Traversal', hits: Math.max(8, Math.round(deniedRequests * 0.14)), uniqueIps: Math.max(3, Math.round(142 * scale)), samplePath: '/cgi-bin/.%2e/.%2e/etc/passwd', actionTaken: '403 Blocked' },
      { id: 'sp-3', pattern: 'Invalid or missing client certificate on mTLS vhost', category: 'mTLS Handshake Failure', hits: Math.max(6, Math.round(deniedRequests * 0.19)), uniqueIps: Math.max(3, Math.round(196 * scale)), samplePath: '/api/v1/telemetry/ingest', actionTaken: '495 TLS Reject' },
      { id: 'sp-4', pattern: 'High-frequency auth endpoint burst (>120 req/min)', category: 'Rate Limit Trigger', hits: Math.max(5, Math.round(deniedRequests * 0.11)), uniqueIps: Math.max(2, Math.round(68 * scale)), samplePath: '/api/v1/auth/session', actionTaken: '429 Throttled' },
    ],
    recentRequests: filteredEvents.slice(0, 30),
  };
}

export function buildMockFirewallAnalytics(
  servers: VpsServer[],
  events: SecurityEvent[],
  serverId: string,
  timeRange: TimeRangeFilter
): FirewallAnalyticsData {
  const scale = getTimeScaleMultiplier(timeRange) * getServerScaleFactor(servers, serverId);
  const rand = seededRandom(serverId.length * 29 + timeRange.preset.length * 17);
  const totalBlocked = Math.max(45, Math.round(54210 * scale));
  const tcpBlocked = Math.round(totalBlocked * 0.81);
  const udpBlocked = totalBlocked - tcpBlocked;

  const fwEvents = events.filter(
    (e) =>
      (e.source === 'Linux firewall' || e.source === 'Fail2Ban') &&
      (serverId === 'all' || e.vpsId === serverId)
  );

  const portData: PortAnalyticsItem[] = [
    { port: 22, service: 'SSH', protocol: 'TCP', events: Math.round(totalBlocked * 0.31), blocked: Math.round(totalBlocked * 0.31), allowed: 0, sharePercent: 31.0 },
    { port: 443, service: 'HTTPS', protocol: 'TCP', events: Math.round(totalBlocked * 0.17), blocked: Math.round(totalBlocked * 0.17), allowed: 0, sharePercent: 17.0 },
    { port: 51820, service: 'WireGuard', protocol: 'UDP', events: Math.round(totalBlocked * 0.12), blocked: Math.round(totalBlocked * 0.12), allowed: 0, sharePercent: 12.0 },
    { port: 5432, service: 'PostgreSQL', protocol: 'TCP', events: Math.round(totalBlocked * 0.10), blocked: Math.round(totalBlocked * 0.10), allowed: 0, sharePercent: 10.0 },
    { port: 23, service: 'Telnet Probe', protocol: 'TCP', events: Math.round(totalBlocked * 0.09), blocked: Math.round(totalBlocked * 0.09), allowed: 0, sharePercent: 9.0 },
    { port: 3306, service: 'MySQL', protocol: 'TCP', events: Math.round(totalBlocked * 0.08), blocked: Math.round(totalBlocked * 0.08), allowed: 0, sharePercent: 8.0 },
    { port: 6379, service: 'Redis', protocol: 'TCP', events: Math.round(totalBlocked * 0.07), blocked: Math.round(totalBlocked * 0.07), allowed: 0, sharePercent: 7.0 },
    { port: 3389, service: 'RDP Probe', protocol: 'TCP', events: Math.round(totalBlocked * 0.06), blocked: Math.round(totalBlocked * 0.06), allowed: 0, sharePercent: 6.0 },
  ];

  const blockedProfiles = SOURCE_PROFILES.filter((p) => p.typicalAction !== 'allowed');

  return {
    summary: {
      totalBlocked,
      tcpBlocked,
      udpBlocked,
      uniqueSources: Math.max(14, Math.round(6210 * Math.pow(scale, 0.6))),
      suspectedPortScans: Math.max(6, Math.round(312 * Math.pow(scale, 0.7))),
      peakEventsPerMin: Math.max(12, Math.round(184 * Math.pow(getServerScaleFactor(servers, serverId), 0.5))),
    },
    protocolBreakdown: [
      { name: 'TCP SYN Drops', value: tcpBlocked, color: '#ef4444' },
      { name: 'UDP Packet Drops', value: udpBlocked, color: '#f59e0b' },
    ],
    topPorts: portData,
    topSourceIps: blockedProfiles.slice(0, 8).map((p) => {
      const evs = Math.max(5, Math.round(p.weight * 195 * scale));
      return {
        ip: p.ip,
        countryCode: p.countryCode,
        countryName: p.countryName,
        city: p.city,
        asn: p.asn,
        isp: p.isp,
        events: evs,
        blocked: evs,
        suspicious: Math.round(evs * 0.2),
        lastSeen: new Date(Date.now() - Math.floor(rand() * 240000)).toISOString(),
        primaryClassification: 'Firewall blocked connection',
      };
    }),
    topCountries: [
      { countryCode: 'RU', countryName: 'Russia', blocked: Math.round(totalBlocked * 0.26), sharePercent: 26.0 },
      { countryCode: 'CN', countryName: 'China', blocked: Math.round(totalBlocked * 0.21), sharePercent: 21.0 },
      { countryCode: 'US', countryName: 'United States', blocked: Math.round(totalBlocked * 0.16), sharePercent: 16.0 },
      { countryCode: 'BR', countryName: 'Brazil', blocked: Math.round(totalBlocked * 0.10), sharePercent: 10.0 },
      { countryCode: 'VN', countryName: 'Vietnam', blocked: Math.round(totalBlocked * 0.08), sharePercent: 8.0 },
      { countryCode: 'NL', countryName: 'Netherlands', blocked: Math.round(totalBlocked * 0.07), sharePercent: 7.0 },
    ],
    blockedOverTime: Array.from({ length: 14 }, (_, i) => ({
      label: `${String((i * 2) % 24).padStart(2, '0')}:00`,
      tcp: Math.max(8, Math.round((tcpBlocked / 14) * (0.75 + Math.sin(i * 0.6) * 0.25 + rand() * 0.2))),
      udp: Math.max(3, Math.round((udpBlocked / 14) * (0.75 + Math.cos(i * 0.5) * 0.25 + rand() * 0.2))),
      portScan: Math.max(2, Math.round((totalBlocked / 65) * (0.6 + rand() * 0.8))),
    })),
    portScanners: blockedProfiles.slice(0, 6).map((p, idx) => ({
      ip: p.ip,
      countryCode: p.countryCode,
      countryName: p.countryName,
      asn: p.asn,
      isp: p.isp,
      distinctPorts: 14 + idx * 9,
      portsSample: [22, 23, 80, 443, 3306, 5432, 6379, 8080, 8443].slice(0, 5 + (idx % 4)),
      attempts: Math.max(18, Math.round((420 - idx * 48) * Math.max(0.25, scale))),
      targetVps: servers[idx % servers.length]?.name || 'de-fra-edge-01',
      lastSeen: new Date(Date.now() - idx * 47000).toISOString(),
      engine: servers[idx % servers.length]?.services.firewallBackend || 'nftables',
    })),
    recentEvents: fwEvents.slice(0, 30),
  };
}

export function buildMockSshAnalytics(
  servers: VpsServer[],
  events: SecurityEvent[],
  serverId: string,
  timeRange: TimeRangeFilter
): SshAnalyticsData {
  const scale = getTimeScaleMultiplier(timeRange) * getServerScaleFactor(servers, serverId);
  const rand = seededRandom(serverId.length * 37 + 91);

  const failedLogins = Math.max(22, Math.round(18640 * scale));
  const successfulLogins = Math.max(2, Math.round(64 * Math.pow(scale, 0.7)));

  const sshEvents = events.filter(
    (e) =>
      (e.source === 'SSH' || e.source === 'Fail2Ban') &&
      (serverId === 'all' || e.vpsId === serverId)
  );

  const bruteProfiles = SOURCE_PROFILES.filter((p) => p.typicalAction === 'blocked').slice(0, 6);

  return {
    summary: {
      failedLogins,
      successfulLogins,
      uniqueSourceIps: Math.max(12, Math.round(1940 * Math.pow(scale, 0.58))),
      suspectedBruteForceIps: Math.max(4, Math.round(148 * Math.pow(scale, 0.62))),
      fail2banBannedIps: Math.max(3, Math.round(92 * Math.pow(scale, 0.55))),
    },
    topUsernames: [
      { username: 'root', attempts: Math.round(failedLogins * 0.44), sharePercent: 44.0 },
      { username: 'admin', attempts: Math.round(failedLogins * 0.16), sharePercent: 16.0 },
      { username: 'ubuntu', attempts: Math.round(failedLogins * 0.11), sharePercent: 11.0 },
      { username: 'postgres', attempts: Math.round(failedLogins * 0.08), sharePercent: 8.0 },
      { username: 'deploy', attempts: Math.round(failedLogins * 0.07), sharePercent: 7.0 },
      { username: 'oracle', attempts: Math.round(failedLogins * 0.05), sharePercent: 5.0 },
      { username: 'test', attempts: Math.round(failedLogins * 0.05), sharePercent: 5.0 },
      { username: 'git', attempts: Math.round(failedLogins * 0.04), sharePercent: 4.0 },
    ],
    authMethods: [
      { name: 'Password (Rejected)', value: Math.round(failedLogins * 0.69), color: '#ef4444' },
      { name: 'Publickey (Rejected)', value: Math.round(failedLogins * 0.24), color: '#f59e0b' },
      { name: 'Keyboard-Interactive', value: Math.round(failedLogins * 0.07), color: '#fb923c' },
      { name: 'Publickey (Accepted)', value: successfulLogins, color: '#10b981' },
    ],
    timeline: Array.from({ length: 14 }, (_, i) => ({
      label: `${String((i * 2) % 24).padStart(2, '0')}:00`,
      failed: Math.max(4, Math.round((failedLogins / 14) * (0.7 + Math.sin(i * 0.7) * 0.3 + rand() * 0.2))),
      successful: i % 3 === 0 ? Math.max(1, Math.round(successfulLogins / 6)) : 0,
    })),
    sourceCountries: [
      { countryCode: 'RU', countryName: 'Russia', failed: Math.round(failedLogins * 0.29), successful: 0 },
      { countryCode: 'CN', countryName: 'China', failed: Math.round(failedLogins * 0.23), successful: 0 },
      { countryCode: 'BR', countryName: 'Brazil', failed: Math.round(failedLogins * 0.14), successful: 0 },
      { countryCode: 'VN', countryName: 'Vietnam', failed: Math.round(failedLogins * 0.11), successful: 0 },
      { countryCode: 'US', countryName: 'United States', failed: Math.round(failedLogins * 0.09), successful: Math.round(successfulLogins * 0.2) },
      { countryCode: 'DE', countryName: 'Germany', failed: Math.round(failedLogins * 0.03), successful: Math.round(successfulLogins * 0.8) },
    ],
    bruteForceAlerts: bruteProfiles.map((p, i) => ({
      ip: p.ip,
      countryCode: p.countryCode,
      countryName: p.countryName,
      isp: p.isp,
      attempts: Math.max(25, Math.round((890 - i * 110) * Math.max(0.2, scale))),
      targetedUsernames: ['root', 'admin', 'ubuntu', 'deploy'].slice(0, 2 + (i % 3)),
      targetVps: servers[i % servers.length]?.name || 'de-fra-edge-01',
      firstSeen: new Date(Date.now() - (i + 3) * 3600000).toISOString(),
      lastSeen: new Date(Date.now() - i * 45000).toISOString(),
      status: i < 4 ? 'Banned (Fail2Ban)' : i === 4 ? 'Rate Limited' : 'Active Probe',
    })),
    bannedIps: bruteProfiles.slice(0, 5).map((p, i) => ({
      ip: p.ip,
      countryCode: p.countryCode,
      countryName: p.countryName,
      jail: i % 2 === 0 ? 'sshd-aggressive' : 'sshd',
      targetVps: servers[i % servers.length]?.name || 'de-fra-edge-01',
      bannedAt: new Date(Date.now() - (i + 1) * 1800000).toISOString(),
      expiresIn: `${23 - i * 2}h ${42 - i * 6}m`,
      failures: 15 + i * 7,
    })),
    recentEvents: sshEvents.slice(0, 30),
  };
}

export function buildMockIpIntelligence(
  address: string,
  events: SecurityEvent[],
  servers: VpsServer[],
  reputationProvider: string
): IpIntelligenceData {
  const cleanIp = address.trim() || SOURCE_PROFILES[0].ip;
  const matchedProfile = SOURCE_PROFILES.find((p) => p.ip === cleanIp);

  // Synthesize consistent approximate profile if user enters a custom IP
  const seed = cleanIp.split('').reduce((a, c) => a + c.charCodeAt(0), 0);
  const rand = seededRandom(seed);
  const fallbackProfile = SOURCE_PROFILES[seed % SOURCE_PROFILES.length];
  const profile = matchedProfile || {
    ...fallbackProfile,
    ip: cleanIp,
  };

  const matchingEvents = events.filter((e) => e.sourceIp === cleanIp);
  const syntheticEvents: SecurityEvent[] =
    matchingEvents.length >= 6
      ? matchingEvents
      : [
          ...matchingEvents,
          ...Array.from({ length: 10 }, (_, idx) => {
            const ev = generateLiveSecurityEvent(servers);
            ev.sourceIp = cleanIp;
            ev.geo = {
              countryCode: profile.countryCode,
              isoNumeric: profile.isoNumeric,
              countryName: profile.countryName,
              city: profile.city,
              latitude: profile.latitude,
              longitude: profile.longitude,
              isApproximate: true,
            };
            ev.asn = profile.asn;
            ev.isp = profile.isp;
            ev.organization = profile.organization;
            ev.timestamp = new Date(Date.now() - (idx + 1) * 420000).toISOString();
            return ev;
          }),
        ].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  const blockedCount = syntheticEvents.filter((e) => e.action === 'blocked').length * 14 + Math.round(rand() * 80);
  const suspiciousCount = syntheticEvents.filter((e) => e.action === 'suspicious').length * 9 + Math.round(rand() * 35);
  const allowedCount = syntheticEvents.filter((e) => e.action === 'allowed' || e.action === 'info').length * 12;
  const totalEvents = blockedCount + suspiciousCount + allowedCount;

  const targetedServers = [...new Set(syntheticEvents.map((e) => e.vpsName))];
  const targetedPorts = [...new Set(syntheticEvents.map((e) => e.destinationPort))].sort((a, b) => a - b);

  const classMap = new Map<EventClassification, number>();
  syntheticEvents.forEach((ev) => {
    classMap.set(ev.classification, (classMap.get(ev.classification) || 0) + 12);
  });

  const isRepConfigured = reputationProvider !== 'None (Disabled)';

  return {
    ip: cleanIp,
    geo: {
      countryCode: profile.countryCode,
      isoNumeric: profile.isoNumeric,
      countryName: profile.countryName,
      city: profile.city,
      latitude: profile.latitude,
      longitude: profile.longitude,
      isApproximate: true,
    },
    isp: profile.isp,
    asn: profile.asn,
    organization: profile.organization,
    firstSeen: new Date(Date.now() - (6 + Math.floor(rand() * 24)) * 86400000).toISOString(),
    lastSeen: syntheticEvents[0]?.timestamp || new Date().toISOString(),
    totalEvents,
    blockedEvents: blockedCount,
    suspiciousEvents: suspiciousCount,
    allowedEvents: allowedCount,
    targetedServers,
    targetedPorts,
    classifications: [...classMap.entries()].map(([name, count]) => ({ name, count })),
    activityHistory: Array.from({ length: 12 }, (_, i) => ({
      label: `-${(12 - i) * 2}h`,
      blocked: Math.round((blockedCount / 12) * (0.6 + rand() * 0.9)),
      suspicious: Math.round((suspiciousCount / 12) * (0.5 + rand() * 1.1)),
      allowed: Math.round((allowedCount / 12) * (0.7 + rand() * 0.6)),
    })),
    associatedEvents: syntheticEvents.slice(0, 25),
    // Never fabricate reputation scores! Only display when a real provider is integrated on the backend.
    reputation: {
      providerConfigured: false,
      providerName: isRepConfigured ? reputationProvider : 'Not configured',
      score: null,
      note: isRepConfigured
        ? `${reputationProvider} requires an active FastAPI backend proxy with a server-side API key. Scores are never fabricated in demonstration mode.`
        : 'No external IP reputation provider configured. Connect AbuseIPDB or VirusTotal on the FastAPI backend to retrieve verified reputation scores.',
    },
  };
}

export function createServerFromPayload(payload: NewServerPayload): VpsServer {
  return {
    id: `vps-${payload.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${Date.now().toString().slice(-4)}`,
    name: payload.name,
    hostname: payload.hostname,
    ipAddress: payload.ipAddress,
    countryCode: payload.countryCode,
    countryName: payload.countryName,
    city: payload.city,
    latitude: payload.latitude,
    longitude: payload.longitude,
    status: 'online',
    agentStatus: 'connected',
    agentVersion: '0.9.4-linux-amd64',
    lastHeartbeat: new Date().toISOString(),
    cpuUsage: 14,
    ramUsage: 32,
    diskUsage: 21,
    uptimeSeconds: 3600,
    incomingTraffic24h: 1240,
    blockedConnections24h: 185,
    services: {
      caddy: payload.enableCaddy ? 'active' : 'inactive',
      firewall: 'active',
      firewallBackend: payload.firewallBackend,
      sshMonitor: payload.enableSshMonitor ? 'active' : 'inactive',
      mtlsEnabled: payload.mtlsEnabled,
    },
    os: 'Debian 12.8 Bookworm',
    kernel: '6.1.0-28-amd64',
  };
}
