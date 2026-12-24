export type NavigationPage =
  | 'overview'
  | 'threat-map'
  | 'events'
  | 'caddy'
  | 'firewall'
  | 'ssh'
  | 'ip-intel'
  | 'servers'
  | 'settings';

export type TimeRangePreset = '1h' | '24h' | '7d' | '30d' | 'custom';

export interface TimeRangeFilter {
  preset: TimeRangePreset;
  customStart?: string; // ISO date string YYYY-MM-DD
  customEnd?: string;   // ISO date string YYYY-MM-DD
}

export type EventSource = 'Caddy' | 'Linux firewall' | 'SSH' | 'Fail2Ban' | 'mTLS';

export type EventClassification =
  | 'Firewall blocked connection'
  | 'SSH authentication failure'
  | 'mTLS rejection'
  | 'mTLS authentication success'
  | 'mTLS certificate missing'
  | 'mTLS missing client certificate'
  | 'mTLS certificate invalid'
  | 'mTLS certificate expired'
  | 'mTLS certificate revoked'
  | 'mTLS hostname mismatch'
  | 'Country restriction'
  | 'Suspicious HTTP request'
  | 'Possible port scan'
  | 'Rate limit exceeded'
  | 'Allowed connection'
  | 'Successful authentication'
  | 'Fail2Ban ban'
  | 'Fail2Ban unban'
  | 'TLS handshake failure'
  | 'HTTP authentication failure'
  | 'HTTP request denied'
  | 'Reverse proxy failure'
  | 'Unknown activity';

export type EventAction = 'blocked' | 'suspicious' | 'allowed' | 'info';

export type ProtocolType = 'TCP' | 'UDP' | 'HTTPS' | 'HTTP' | 'SSH' | 'TLS' | 'ICMP' | 'ICMPv6';

export interface GeoLocation {
  countryCode: string;     // ISO 3166-1 alpha-2 (e.g., "DE")
  isoNumeric: string;      // ISO 3166-1 numeric 3-digit string matching Natural Earth / world-atlas (e.g., "276")
  countryName: string;
  city: string;            // Approximate city from GeoIP
  latitude: number;
  longitude: number;
  isApproximate: true;
  /** False when GeoIP is unavailable or the address is private/reserved. */
  hasLocation?: boolean;
}

export interface NetworkIdentity {
  ip: string;
  asn: string;
  isp: string;
  organization: string;
}

export interface SecurityEvent {
  id: string;
  timestamp: string; // ISO-8601
  sourceIp: string;
  sourcePort?: number | null;
  destinationIp?: string | null;
  geo: GeoLocation;
  asn: string;
  isp: string;
  organization: string;
  vpsId: string;
  vpsName: string;
  vpsLocation: {
    countryCode: string;
    city: string;
    latitude: number;
    longitude: number;
  };
  destinationPort: number;
  protocol: ProtocolType;
  source: EventSource;
  classification: EventClassification;
  action: EventAction;
  domain?: string;
  httpMethod?: string;
  httpPath?: string;
  httpStatus?: number;
  responseTimeMs?: number;
  username?: string;
  authMethod?: 'publickey' | 'password' | 'keyboard-interactive' | 'mtls-cert';
  firewallEngine?: 'ufw' | 'nftables' | 'iptables' | 'netfilter';
  networkInterface?: string;
  policyReason?: string;
  ruleId?: string;
  userAgent?: string;
  rawLogSummary: string;
}

export interface StatMetric {
  id: string;
  label: string;
  value: number;
  previousValue: number;
  changePercent: number;
  unit?: string;
  trend: number[];
  sentiment: 'neutral' | 'positive' | 'danger' | 'warning';
}

export interface OverviewData {
  generatedAt: string;
  stats: {
    totalRequests: StatMetric;
    blockedConnections: StatMetric;
    allowedConnections: StatMetric;
    uniqueSourceIps: StatMetric;
    countriesDetected: StatMetric;
    failedAuthAttempts: StatMetric;
    missingClientCertificates: StatMetric;
    successfulMtlsAuthentications: StatMetric;
    rejectedMtlsConnections: StatMetric;
    onlineVpsServers: StatMetric;
  };
  topCountries: CountryAnalyticsItem[];
  topPorts: PortAnalyticsItem[];
  topSourceIps: TopSourceIpItem[];
  topVpsTargets: TargetMetricItem[];
  topDomains: TargetMetricItem[];
  trafficSeries: TrafficSeriesPoint[];
  httpStatusDistribution: DistributionItem[];
  authFailureTrend: AuthFailurePoint[];
  eventCategories: DistributionItem[];
  topIsps: IspMetricItem[];
  telemetry?: Record<string, number>;
  telemetryAvailability?: {
    mtls?: {
      available: boolean;
      success_available?: boolean;
      missing_available?: boolean;
      rejection_available?: boolean;
      success_state?: 'active' | 'disabled' | 'unavailable';
      missing_state?: 'active' | 'disabled' | 'unavailable';
      rejection_state?: 'active' | 'disabled' | 'unavailable';
      success_configured?: boolean;
      missing_configured?: boolean;
      rejection_configured?: boolean;
      success_detail?: string;
      missing_detail?: string;
      rejection_detail?: string;
      configured: boolean;
      detail?: string;
    };
  };
}

export interface CountryAnalyticsItem {
  countryCode: string;
  isoNumeric: string;
  countryName: string;
  totalEvents: number;
  blocked: number;
  suspicious: number;
  allowed: number;
  sharePercent: number;
  latitude: number;
  longitude: number;
  topCity: string;
  topIp: string;
  topAsn: string;
  topIsp: string;
  targetedPorts: number[];
  targetedVps: string;
  lastObserved: string;
  primaryClassification: EventClassification;
}

export interface PortAnalyticsItem {
  port: number;
  service: string;
  protocol: 'TCP' | 'UDP';
  events: number;
  blocked: number;
  allowed: number;
  sharePercent: number;
}

export interface TopSourceIpItem {
  ip: string;
  countryCode: string;
  countryName: string;
  city: string;
  asn: string;
  isp: string;
  events: number;
  blocked: number;
  suspicious: number;
  lastSeen: string;
  primaryClassification: EventClassification;
}

export interface TargetMetricItem {
  name: string;
  sublabel: string;
  total: number;
  blocked: number;
  allowed: number;
}

export interface TrafficSeriesPoint {
  label: string;
  timestamp: string;
  total: number;
  allowed: number;
  blocked: number;
  suspicious: number;
}

export interface DistributionItem {
  name: string;
  value: number;
  color: string;
  detail?: string;
}

export interface AuthFailurePoint {
  label: string;
  sshFailed: number;
  mtlsRejected: number;
  httpAuthFailed: number;
}

export interface IspMetricItem {
  asn: string;
  isp: string;
  countryCode: string;
  events: number;
  blockedPercent: number;
}

export interface CaddyAnalyticsData {
  domains: string[];
  summary: {
    totalRequests: number;
    requestsPerSecond: number;
    allowedRequests: number;
    deniedRequests: number;
    uniqueVisitors: number;
    authFailures: number;
    missingClientCertificates: number;
    successfulMtlsAuthentications: number;
    mtlsRejections: number;
    countryRestrictions: number;
    avgResponseTimeMs: number;
    p95ResponseTimeMs: number;
  };
  statusCodes: DistributionItem[];
  httpMethods: DistributionItem[];
  topDomains: { domain: string; requests: number; denied: number; avgMs: number; mtlsEnforced: boolean }[];
  topPaths: { path: string; domain: string; requests: number; status4xx5xx: number; avgMs: number; flagged: boolean }[];
  sourceCountries: { countryCode: string; countryName: string; requests: number; denied: number }[];
  responseTimeSeries: { label: string; p50: number; p95: number; p99: number }[];
  mtlsCategories?: DistributionItem[];
  mtlsMonitoringAvailable?: boolean;
  mtlsSuccessMonitoringAvailable?: boolean;
  mtlsMissingMonitoringAvailable?: boolean;
  mtlsRejectionMonitoringAvailable?: boolean;
  mtlsSuccessState?: 'active' | 'disabled' | 'unavailable';
  mtlsMissingState?: 'active' | 'disabled' | 'unavailable';
  mtlsRejectionState?: 'active' | 'disabled' | 'unavailable';
  mtlsSuccessDetail?: string;
  mtlsMissingDetail?: string;
  mtlsRejectionDetail?: string;
  mtlsAvailabilityDetail?: string;
  suspiciousPatterns: {
    id: string;
    pattern: string;
    category: string;
    hits: number;
    uniqueIps: number;
    samplePath: string;
    actionTaken: string;
  }[];
  recentRequests: SecurityEvent[];
}

export interface FirewallAnalyticsData {
  summary: {
    totalBlocked: number;
    tcpBlocked: number;
    udpBlocked: number;
    uniqueSources: number;
    suspectedPortScans: number;
    peakEventsPerMin: number;
  };
  protocolBreakdown: DistributionItem[];
  topPorts: PortAnalyticsItem[];
  topSourceIps: TopSourceIpItem[];
  topCountries: { countryCode: string; countryName: string; blocked: number; sharePercent: number }[];
  blockedOverTime: { label: string; tcp: number; udp: number; portScan: number }[];
  portScanners: {
    ip: string;
    countryCode: string;
    countryName: string;
    asn: string;
    isp: string;
    distinctPorts: number;
    portsSample: number[];
    attempts: number;
    targetVps: string;
    lastSeen: string;
    engine: 'ufw' | 'nftables' | 'iptables' | 'netfilter';
  }[];
  recentEvents: SecurityEvent[];
}

export interface SshAnalyticsData {
  summary: {
    failedLogins: number;
    successfulLogins: number;
    uniqueSourceIps: number;
    suspectedBruteForceIps: number;
    fail2banBannedIps: number;
  };
  topUsernames: { username: string; attempts: number; sharePercent: number }[];
  authMethods: DistributionItem[];
  timeline: { label: string; failed: number; successful: number }[];
  sourceCountries: { countryCode: string; countryName: string; failed: number; successful: number }[];
  bruteForceAlerts: {
    ip: string;
    countryCode: string;
    countryName: string;
    isp: string;
    attempts: number;
    targetedUsernames: string[];
    targetVps: string;
    firstSeen: string;
    lastSeen: string;
    status: 'Banned (Fail2Ban)' | 'Rate Limited' | 'Active Probe';
  }[];
  bannedIps: {
    ip: string;
    countryCode: string;
    countryName: string;
    jail: string;
    targetVps: string;
    bannedAt: string;
    expiresIn: string;
    failures: number;
  }[];
  recentEvents: SecurityEvent[];
}

export interface IpIntelligenceData {
  ip: string;
  geo: GeoLocation;
  isp: string;
  asn: string;
  organization: string;
  firstSeen: string;
  lastSeen: string;
  totalEvents: number;
  blockedEvents: number;
  suspiciousEvents: number;
  allowedEvents: number;
  targetedServers: string[];
  targetedPorts: number[];
  classifications: { name: EventClassification; count: number }[];
  activityHistory: { label: string; blocked: number; suspicious: number; allowed: number }[];
  associatedEvents: SecurityEvent[];
  reputation: {
    providerConfigured: boolean;
    providerName: string;
    score: number | null;
    note: string;
  };
}

export interface ServerEnrollment {
  token: string;
  tokenPrefix: string;
  expiresAt: string;
  serverId: string;
  installCommand?: string;
}

export interface AgentCollectorHealth {
  configured: boolean;
  active: boolean;
  detail?: string;
  lastEventAt?: string;
}

export interface AgentHealth {
  queueDepth: number;
  droppedEvents: number;
  rejectedEvents: number;
  deliveryFailures: number;
  lastDelivery?: string;
  collectors: Record<string, AgentCollectorHealth>;
}

export interface VpsServer {
  id: string;
  name: string;
  hostname: string;
  ipAddress: string;
  countryCode: string;
  countryName: string;
  city: string;
  latitude: number;
  longitude: number;
  status: 'online' | 'degraded' | 'offline';
  agentStatus: 'connected' | 'reconnecting' | 'disconnected';
  agentVersion: string;
  lastHeartbeat: string;
  cpuUsage: number;
  ramUsage: number;
  diskUsage: number;
  uptimeSeconds: number;
  incomingTraffic24h: number;
  blockedConnections24h: number;
  services: {
    caddy: 'active' | 'degraded' | 'inactive';
    firewall: 'active' | 'inactive';
    firewallBackend: 'ufw' | 'nftables' | 'iptables' | 'netfilter';
    sshMonitor: 'active' | 'inactive';
    mtlsEnabled: boolean;
  };
  os: string;
  kernel: string;
  agentHealth?: AgentHealth;
  /** Present only in the response that creates a server or rotates a credential. */
  enrollment?: ServerEnrollment;
}

export interface NewServerPayload {
  name: string;
  hostname: string;
  ipAddress: string;
  countryCode: string;
  countryName: string;
  city: string;
  latitude: number;
  longitude: number;
  firewallBackend: 'ufw' | 'nftables' | 'iptables';
  enableCaddy: boolean;
  enableSshMonitor: boolean;
  mtlsEnabled: boolean;
}

export interface SystemStatus {
  databaseSizeBytes: number;
  eventCount: number;
  oldestEvent: string;
  latestEvent: string;
  storageLimitBytes: number;
  storageUsedBytes?: number;
  availableStorageBytes: number | null;
  retentionDays: number;
  lastCleanup: string;
  lastCleanupResult: Record<string, unknown>;
  geoip: {
    available: boolean;
    country_database: boolean;
    city_database: boolean;
    asn_database: boolean;
    last_update: string | null;
    age_seconds: number | null;
  };
  warnings: string[];
}

export interface AppSettings {
  apiBaseUrl: string;
  wsBaseUrl: string;
  demoMode: boolean;
  refreshIntervalSec: 5 | 15 | 30 | 60;
  mapAnimationSpeed: 0.5 | 1 | 1.5 | 2;
  dataRetentionDays: 7 | 30 | 90 | 180;
  timezone: string;
  notifications: {
    bruteForceAlerts: boolean;
    mtlsRejections: boolean;
    serverOffline: boolean;
    portScanBursts: boolean;
  };
  geoIpProvider: 'MaxMind GeoLite2 (Local)' | 'DB-IP Lite (Local)' | 'IP2Location (Local)';
  ipReputationProvider: 'None (Disabled)' | 'AbuseIPDB (Backend Proxy)' | 'VirusTotal (Backend Proxy)';
  theme: 'dark' | 'light' | 'system';
  privacyMode: boolean;
}

export type ConnectionState = 'demo' | 'connected' | 'polling' | 'connecting' | 'disconnected' | 'error';
