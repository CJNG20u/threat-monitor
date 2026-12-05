import type {
  AppSettings,
  CaddyAnalyticsData,
  CountryAnalyticsItem,
  FirewallAnalyticsData,
  IpIntelligenceData,
  NewServerPayload,
  OverviewData,
  PortAnalyticsItem,
  SecurityEvent,
  ServerEnrollment,
  SystemStatus,
  SshAnalyticsData,
  TimeRangeFilter,
  TrafficSeriesPoint,
  VpsServer,
} from '../types/security';
import {
  buildMockCaddyAnalytics,
  buildMockFirewallAnalytics,
  buildMockIpIntelligence,
  buildMockOverview,
  buildMockSshAnalytics,
  createServerFromPayload,
  generateInitialEvents,
  INITIAL_VPS_SERVERS,
} from './mockEngine';

export class BackendUnavailableError extends Error {
  public readonly endpoint: string;
  public readonly statusCode?: number;

  constructor(endpoint: string, message: string, statusCode?: number) {
    super(message);
    this.name = 'BackendUnavailableError';
    this.endpoint = endpoint;
    this.statusCode = statusCode;
  }
}

export const DEFAULT_SETTINGS: AppSettings = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL || '',
  wsBaseUrl: import.meta.env.VITE_WS_BASE_URL || '',
  demoMode: import.meta.env.VITE_DEMO_MODE === 'true',
  refreshIntervalSec: 15,
  mapAnimationSpeed: 1,
  dataRetentionDays: 30,
  timezone: 'UTC',
  notifications: {
    bruteForceAlerts: true,
    mtlsRejections: true,
    serverOffline: true,
    portScanBursts: false,
  },
  geoIpProvider: 'MaxMind GeoLite2 (Local)',
  ipReputationProvider: 'None (Disabled)',
  theme: 'dark',
  privacyMode: false,
};

/**
 * Centralized typed API service layer prepared for the self-hosted Python FastAPI backend.
 *
 * CRITICAL SECURITY & RELIABILITY INVARIANT:
 * - Mock data is returned ONLY when `settings.demoMode === true`.
 * - When `settings.demoMode === false`, all calls hit the configured same-origin or custom FastAPI endpoint.
 * - If the real backend is unavailable, a BackendUnavailableError is thrown rather than silently substituting mock data.
 */
export class ThreatMonitorApi {
  private settings: AppSettings;
  private mockServers: VpsServer[] = [...INITIAL_VPS_SERVERS];
  private mockEvents: SecurityEvent[] = [];

  constructor(initialSettings: AppSettings) {
    this.settings = initialSettings;
    if (initialSettings.demoMode) {
      this.mockEvents = generateInitialEvents(INITIAL_VPS_SERVERS, 180);
    }
  }

  public updateSettings(next: AppSettings): void {
    this.settings = next;
    if (next.demoMode && this.mockEvents.length === 0) {
      this.mockEvents = generateInitialEvents(this.mockServers, 180);
    }
  }

  public getMockServers(): VpsServer[] {
    return this.mockServers;
  }

  public getMockEvents(): SecurityEvent[] {
    return this.mockEvents;
  }

  public prependMockEvents(events: SecurityEvent[]): void {
    this.mockEvents = [...events, ...this.mockEvents].slice(0, 600);
  }

  private buildUrl(path: string, params?: Record<string, string | undefined>): string {
    const base = this.settings.apiBaseUrl.trim().replace(/\/+$/, '');
    const search = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== '') search.set(k, v);
      });
    }
    const qs = search.toString();
    return `${base}${path}${qs ? `?${qs}` : ''}`;
  }

  private timeParams(serverId: string, range: TimeRangeFilter): Record<string, string | undefined> {
    return {
      server_id: serverId,
      range: range.preset,
      start: range.preset === 'custom' ? range.customStart : undefined,
      end: range.preset === 'custom' ? range.customEnd : undefined,
    };
  }

  private async request<T>(path: string, init?: RequestInit, params?: Record<string, string | undefined>): Promise<T> {
    const url = this.buildUrl(path, params);
    try {
      const hasBody = init?.body !== undefined && init?.body !== null;
      const method = (init?.method || 'GET').toUpperCase();
      let csrfToken = '';
      try {
        csrfToken = sessionStorage.getItem('xlab_csrf') || '';
      } catch {
        csrfToken = '';
      }
      const response = await fetch(url, {
        ...init,
        credentials: 'same-origin', // Works behind trusted proxies and local sessions
        headers: {
          Accept: 'application/json',
          ...(hasBody ? { 'Content-Type': 'application/json' } : {}),
          ...(csrfToken && !['GET', 'HEAD', 'OPTIONS'].includes(method)
            ? { 'X-CSRF-Token': csrfToken }
            : {}),
          ...(init?.headers || {}),
        },
      });
      if (!response.ok) {
        let detail = '';
        try {
          const errorText = await response.text();
          if (errorText) {
            const parsed = JSON.parse(errorText) as { detail?: unknown };
            if (typeof parsed.detail === 'string') detail = parsed.detail;
          }
        } catch {
          detail = '';
        }
        throw new BackendUnavailableError(
          url,
          detail || `FastAPI backend returned HTTP ${response.status} for ${path}`,
          response.status
        );
      }
      // 204 No Content and empty bodies are valid for DELETE and some PUTs.
      if (response.status === 204) return undefined as T;
      const text = await response.text();
      if (!text) return undefined as T;
      return JSON.parse(text) as T;
    } catch (err) {
      if (err instanceof BackendUnavailableError) throw err;
      throw new BackendUnavailableError(
        url,
        `Cannot reach backend endpoint ${url}. Verify your FastAPI service and Caddy mTLS proxy, or enable Demonstration Mode in Settings.`
      );
    }
  }

  // 1. GET /api/overview
  public async getOverview(serverId: string, range: TimeRangeFilter): Promise<OverviewData> {
    if (this.settings.demoMode) {
      return buildMockOverview(this.mockServers, serverId, range);
    }
    return this.request<OverviewData>('/api/overview', undefined, this.timeParams(serverId, range));
  }

  // 2. GET /api/events
  public async getEvents(serverId: string, range: TimeRangeFilter, limit = 200): Promise<SecurityEvent[]> {
    if (this.settings.demoMode) {
      return this.mockEvents
        .filter((e) => serverId === 'all' || e.vpsId === serverId)
        .slice(0, limit);
    }
    return this.request<SecurityEvent[]>('/api/events', undefined, {
      ...this.timeParams(serverId, range),
      limit: String(limit),
    });
  }

  // 3. GET /api/events/live
  public async getLiveEvents(serverId: string): Promise<SecurityEvent[]> {
    if (this.settings.demoMode) {
      return this.mockEvents
        .filter((e) => serverId === 'all' || e.vpsId === serverId)
        .slice(0, 40);
    }
    return this.request<SecurityEvent[]>('/api/events/live', undefined, { server_id: serverId });
  }

  // 4. GET /api/analytics/countries
  public async getCountryAnalytics(serverId: string, range: TimeRangeFilter): Promise<CountryAnalyticsItem[]> {
    if (this.settings.demoMode) {
      return buildMockOverview(this.mockServers, serverId, range).topCountries;
    }
    return this.request<CountryAnalyticsItem[]>('/api/analytics/countries', undefined, this.timeParams(serverId, range));
  }

  // 5. GET /api/analytics/ports
  public async getPortAnalytics(serverId: string, range: TimeRangeFilter): Promise<PortAnalyticsItem[]> {
    if (this.settings.demoMode) {
      return buildMockOverview(this.mockServers, serverId, range).topPorts;
    }
    return this.request<PortAnalyticsItem[]>('/api/analytics/ports', undefined, this.timeParams(serverId, range));
  }

  // 6. GET /api/analytics/traffic
  public async getTrafficAnalytics(serverId: string, range: TimeRangeFilter): Promise<TrafficSeriesPoint[]> {
    if (this.settings.demoMode) {
      return buildMockOverview(this.mockServers, serverId, range).trafficSeries;
    }
    return this.request<TrafficSeriesPoint[]>('/api/analytics/traffic', undefined, this.timeParams(serverId, range));
  }

  // 7. GET /api/analytics/caddy
  public async getCaddyAnalytics(
    serverId: string,
    range: TimeRangeFilter,
    domain = 'all'
  ): Promise<CaddyAnalyticsData> {
    if (this.settings.demoMode) {
      return buildMockCaddyAnalytics(this.mockServers, this.mockEvents, serverId, range, domain);
    }
    return this.request<CaddyAnalyticsData>('/api/analytics/caddy', undefined, {
      ...this.timeParams(serverId, range),
      domain,
    });
  }

  // 8. GET /api/analytics/firewall
  public async getFirewallAnalytics(serverId: string, range: TimeRangeFilter): Promise<FirewallAnalyticsData> {
    if (this.settings.demoMode) {
      return buildMockFirewallAnalytics(this.mockServers, this.mockEvents, serverId, range);
    }
    return this.request<FirewallAnalyticsData>('/api/analytics/firewall', undefined, this.timeParams(serverId, range));
  }

  // 9. GET /api/analytics/ssh
  public async getSshAnalytics(serverId: string, range: TimeRangeFilter): Promise<SshAnalyticsData> {
    if (this.settings.demoMode) {
      return buildMockSshAnalytics(this.mockServers, this.mockEvents, serverId, range);
    }
    return this.request<SshAnalyticsData>('/api/analytics/ssh', undefined, this.timeParams(serverId, range));
  }

  // 10. GET /api/servers
  public async getServers(): Promise<VpsServer[]> {
    if (this.settings.demoMode) {
      return [...this.mockServers];
    }
    return this.request<VpsServer[]>('/api/servers');
  }

  // 11. GET /api/servers/{id}
  public async getServerById(id: string): Promise<VpsServer | null> {
    if (this.settings.demoMode) {
      return this.mockServers.find((s) => s.id === id) || null;
    }
    return this.request<VpsServer>(`/api/servers/${encodeURIComponent(id)}`);
  }

  public async addServer(payload: NewServerPayload): Promise<VpsServer> {
    if (this.settings.demoMode) {
      const created = createServerFromPayload(payload);
      this.mockServers = [...this.mockServers, created];
      return created;
    }
    return this.request<VpsServer>('/api/servers', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  public async createEnrollment(serverId: string): Promise<ServerEnrollment> {
    if (this.settings.demoMode) {
      return {
        token: 'demo-enrollment-token-not-sent-to-production',
        tokenPrefix: 'demo-enrollment',
        expiresAt: new Date(Date.now() + 86400000).toISOString(),
        serverId,
      };
    }
    return this.request<ServerEnrollment>(
      `/api/servers/${encodeURIComponent(serverId)}/enrollment`,
      { method: 'POST' }
    );
  }

  public async rotateCredential(serverId: string): Promise<ServerEnrollment> {
    if (this.settings.demoMode) {
      return this.createEnrollment(serverId);
    }
    return this.request<ServerEnrollment>(
      `/api/servers/${encodeURIComponent(serverId)}/rotate-credential`,
      { method: 'POST' }
    );
  }

  public async revokeCredential(serverId: string): Promise<void> {
    if (this.settings.demoMode) return;
    await this.request<void>(
      `/api/servers/${encodeURIComponent(serverId)}/revoke-credential`,
      { method: 'POST' }
    );
  }

  public async removeServer(id: string): Promise<void> {
    if (this.settings.demoMode) {
      this.mockServers = this.mockServers.filter((s) => s.id !== id);
      return;
    }
    await this.request<void>(`/api/servers/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  // 12. GET /api/ip/{address}
  public async getIpIntelligence(address: string): Promise<IpIntelligenceData> {
    if (this.settings.demoMode) {
      return buildMockIpIntelligence(
        address,
        this.mockEvents,
        this.mockServers,
        this.settings.ipReputationProvider
      );
    }
    return this.request<IpIntelligenceData>(`/api/ip/${encodeURIComponent(address)}`);
  }

  public async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    if (this.settings.demoMode) return;
    await this.request<void>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });
  }

  public async logout(): Promise<void> {
    if (this.settings.demoMode) return;
    await this.request<void>('/api/auth/logout', { method: 'POST' });
    try {
      sessionStorage.removeItem('xlab_csrf');
      sessionStorage.removeItem('xlab_auth_mode');
    } catch {
      // Ignore storage errors.
    }
  }

  // Additional: storage / retention / GeoIP status
  public async getSystemStatus(): Promise<SystemStatus> {
    return this.request<SystemStatus>('/api/system/status');
  }

  // 13. GET /api/settings
  public async getSettings(): Promise<AppSettings> {
    if (this.settings.demoMode) {
      return { ...this.settings };
    }
    return this.request<AppSettings>('/api/settings');
  }

  // 14. PUT /api/settings
  public async saveSettings(next: AppSettings): Promise<AppSettings> {
    this.settings = next;
    if (next.demoMode) {
      return { ...next };
    }
    return this.request<AppSettings>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(next),
    });
  }
}
