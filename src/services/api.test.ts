import { beforeEach, describe, expect, it, vi } from 'vitest';
import { BackendUnavailableError, DEFAULT_SETTINGS, ThreatMonitorApi } from './api';
import type { AppSettings } from '../types/security';

function liveSettings(overrides: Partial<AppSettings> = {}): AppSettings {
  return { ...DEFAULT_SETTINGS, demoMode: false, ...overrides };
}

describe('ThreatMonitorApi production mode', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('never substitutes mock data when production mode is selected', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ generatedAt: 'now', stats: {} }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    );
    vi.stubGlobal('fetch', fetchMock);
    const api = new ThreatMonitorApi(liveSettings());
    await api.getOverview('all', { preset: '24h' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0][0])).toContain('/api/overview');
  });

  it('handles HTTP 204 without attempting to parse JSON', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetchMock);
    const api = new ThreatMonitorApi(liveSettings());
    await expect(api.removeServer('vps-1')).resolves.toBeUndefined();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/servers/vps-1',
      expect.objectContaining({ method: 'DELETE' })
    );
  });

  it('surfaces backend errors instead of falling back to demonstration data', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('nope', { status: 503 })));
    const api = new ThreatMonitorApi(liveSettings());
    await expect(api.getServers()).rejects.toBeInstanceOf(BackendUnavailableError);
  });

  it('sends the local-session CSRF header on mutating requests', async () => {
    sessionStorage.setItem('xlab_csrf', 'csrf-fixture');
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ...DEFAULT_SETTINGS }), { status: 200 })
    );
    vi.stubGlobal('fetch', fetchMock);
    const api = new ThreatMonitorApi(liveSettings());
    await api.saveSettings({ ...DEFAULT_SETTINGS });
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/settings',
      expect.objectContaining({
        method: 'PUT',
        headers: expect.objectContaining({ 'X-CSRF-Token': 'csrf-fixture' }),
      })
    );
    sessionStorage.removeItem('xlab_csrf');
  });

  it('uses the backend payload for same-origin requests', async () => {
    const payload = { generatedAt: '2026-01-01T00:00:00Z', stats: {}, topCountries: [] };
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(payload), { status: 200 })
    );
    vi.stubGlobal('fetch', fetchMock);
    const api = new ThreatMonitorApi(liveSettings());
    await expect(api.getOverview('all', { preset: '1h' })).resolves.toEqual(payload);
  });
});

describe('ThreatMonitorApi demonstration mode', () => {
  it('never calls the network and labels simulated data locally', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const api = new ThreatMonitorApi({ ...DEFAULT_SETTINGS, demoMode: true });
    const overview = await api.getOverview('all', { preset: '24h' });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(overview.topCountries.length).toBeGreaterThan(0);
  });
});
