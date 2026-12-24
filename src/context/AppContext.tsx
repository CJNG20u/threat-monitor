import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { DEFAULT_SETTINGS, ThreatMonitorApi } from '../services/api';
import { EventStreamClient } from '../services/websocket';
import type {
  AppSettings,
  ConnectionState,
  NavigationPage,
  NewServerPayload,
  SecurityEvent,
  TimeRangeFilter,
  VpsServer,
} from '../types/security';

const SETTINGS_STORAGE_KEY = 'xlab_threat_monitor_prefs_v1';

function loadSafePreferences(): AppSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return {
      ...DEFAULT_SETTINGS,
      ...parsed,
      notifications: {
        ...DEFAULT_SETTINGS.notifications,
        ...(parsed.notifications || {}),
      },
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

interface AppContextValue {
  api: ThreatMonitorApi;
  currentPage: NavigationPage;
  setCurrentPage: (page: NavigationPage) => void;
  investigateIp: (ip: string) => void;
  inspectedIp: string;
  setInspectedIp: (ip: string) => void;
  selectedServerId: string;
  setSelectedServerId: (id: string) => void;
  timeRange: TimeRangeFilter;
  setTimeRange: (range: TimeRangeFilter) => void;
  settings: AppSettings;
  updateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  togglePrivacyMode: () => void;
  servers: VpsServer[];
  serversLoading: boolean;
  serversError: string | null;
  refreshServers: () => Promise<void>;
  addServer: (payload: NewServerPayload) => Promise<VpsServer>;
  removeServer: (id: string) => Promise<void>;
  liveEvents: SecurityEvent[];
  totalStreamEvents: number;
  streamPaused: boolean;
  setStreamPaused: (paused: boolean) => void;
  connectionState: ConnectionState;
  connectionDetail: string;
  selectedEvent: SecurityEvent | null;
  setSelectedEvent: (event: SecurityEvent | null) => void;
  appVersion: string;
}

const AppContext = createContext<AppContextValue | null>(null);

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [settings, setSettings] = useState<AppSettings>(() => loadSafePreferences());
  const apiRef = useRef<ThreatMonitorApi | null>(null);
  if (!apiRef.current) {
    apiRef.current = new ThreatMonitorApi(settings);
  }
  const api = apiRef.current;

  const [currentPage, setCurrentPage] = useState<NavigationPage>('overview');
  const [inspectedIp, setInspectedIp] = useState<string>('');
  const [selectedServerId, setSelectedServerId] = useState<string>('all');
  const [timeRange, setTimeRange] = useState<TimeRangeFilter>({ preset: '24h' });

  const [servers, setServers] = useState<VpsServer[]>([]);
  const [serversLoading, setServersLoading] = useState<boolean>(true);
  const [serversError, setServersError] = useState<string | null>(null);

  const [liveEvents, setLiveEvents] = useState<SecurityEvent[]>([]);
  const [totalStreamEvents, setTotalStreamEvents] = useState<number>(0);
  const [streamPaused, setStreamPausedState] = useState<boolean>(false);
  const [connectionState, setConnectionState] = useState<ConnectionState>(
    settings.demoMode ? 'demo' : 'connecting'
  );
  const [connectionDetail, setConnectionDetail] = useState<string>(
    settings.demoMode ? 'Simulated live telemetry' : 'Connecting to backend...'
  );
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const serversRef = useRef<VpsServer[]>(servers);
  serversRef.current = servers;
  const streamRef = useRef<EventStreamClient | null>(null);

  // Sync Tailwind dark class with settings.theme
  useEffect(() => {
    const root = document.documentElement;
    const applyTheme = () => {
      const wantsDark =
        settings.theme === 'dark' ||
        (settings.theme === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
      if (wantsDark) {
        root.classList.add('dark');
      } else {
        root.classList.remove('dark');
      }
      const metaTheme = document.querySelector('meta[name="theme-color"]');
      if (metaTheme) {
        metaTheme.setAttribute('content', wantsDark ? '#060913' : '#f8fafc');
      }
    };
    applyTheme();

    if (settings.theme === 'system') {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      mq.addEventListener('change', applyTheme);
      return () => mq.removeEventListener('change', applyTheme);
    }
  }, [settings.theme]);

  // Keep API client aligned with latest settings
  useEffect(() => {
    api.updateSettings(settings);
    try {
      // Only store non-sensitive UI preferences (never private keys or agent secrets)
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // Ignore storage quota errors
    }
  }, [api, settings]);

  const refreshServers = useCallback(async () => {
    setServersLoading(true);
    setServersError(null);
    try {
      const list = await api.getServers();
      setServers(list);
      const initialEvents = await api.getEvents('all', { preset: '24h' }, 200);
      setLiveEvents(initialEvents);
      setTotalStreamEvents(initialEvents.length);
      setInspectedIp((current) => current || initialEvents[0]?.sourceIp || '');
    } catch (err) {
      setServers([]);
      setLiveEvents([]);
      setServersError(err instanceof Error ? err.message : 'Unable to fetch VPS fleet');
    } finally {
      setServersLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void refreshServers();
  }, [refreshServers, settings.demoMode, settings.apiBaseUrl]);

  // Switching between production and demonstration mode must clear stale state.
  useEffect(() => {
    streamRef.current?.dispose();
    streamRef.current = null;
    setLiveEvents([]);
    setTotalStreamEvents(0);
    setSelectedEvent(null);
  }, [settings.demoMode, settings.apiBaseUrl, settings.wsBaseUrl]);

  // Live WebSocket / Demo Stream lifecycle
  useEffect(() => {
    streamRef.current?.dispose();

    const client = new EventStreamClient({
      demoMode: settings.demoMode,
      wsBaseUrl: settings.wsBaseUrl,
      getServers: () => serversRef.current,
      selectedServerId,
      batchIntervalMs: 900,
      onEventsBatch: (batch) => {
        if (settings.demoMode) {
          api.prependMockEvents(batch);
        }
        setLiveEvents((prev) => {
          const existing = new Set(prev.map((event) => event.id));
          const fresh = batch.filter((event) => !existing.has(event.id));
          return [...fresh, ...prev].slice(0, 500);
        });
        setTotalStreamEvents((c) => c + batch.length);
      },
      onStatusChange: (state, detail) => {
        setConnectionState(state);
        if (detail) setConnectionDetail(detail);
      },
      pollEvents: () => api.getLiveEvents('all'),
      onReconnect: () => {
        void refreshServers();
      },
    });

    client.setPaused(streamPaused);
    client.start();
    streamRef.current = client;

    return () => {
      client.dispose();
    };
  }, [api, refreshServers, settings.demoMode, settings.wsBaseUrl]);

  useEffect(() => {
    streamRef.current?.updateSelectedServer(selectedServerId);
  }, [selectedServerId]);

  const setStreamPaused = useCallback((paused: boolean) => {
    setStreamPausedState(paused);
    streamRef.current?.setPaused(paused);
  }, []);

  const updateSettings = useCallback(
    async (patch: Partial<AppSettings>) => {
      const next: AppSettings = {
        ...settings,
        ...patch,
        notifications: {
          ...settings.notifications,
          ...(patch.notifications || {}),
        },
      };
      setSettings(next);
      api.updateSettings(next);
      if (!next.demoMode) {
        try {
          await api.saveSettings(next);
        } catch {
          // Preferences remain locally applied even if backend save is pending
        }
      }
    },
    [api, settings]
  );

  const togglePrivacyMode = useCallback(() => {
    setSettings((prev) => ({ ...prev, privacyMode: !prev.privacyMode }));
  }, []);

  const investigateIp = useCallback((ip: string) => {
    setInspectedIp(ip);
    setCurrentPage('ip-intel');
  }, []);

  const addServer = useCallback(
    async (payload: NewServerPayload) => {
      const created = await api.addServer(payload);
      setServers((prev) => [...prev, created]);
      return created;
    },
    [api]
  );

  const removeServer = useCallback(
    async (id: string) => {
      await api.removeServer(id);
      setServers((prev) => prev.filter((s) => s.id !== id));
      if (selectedServerId === id) {
        setSelectedServerId('all');
      }
    },
    [api, selectedServerId]
  );

  const value = useMemo<AppContextValue>(
    () => ({
      api,
      currentPage,
      setCurrentPage,
      investigateIp,
      inspectedIp,
      setInspectedIp,
      selectedServerId,
      setSelectedServerId,
      timeRange,
      setTimeRange,
      settings,
      updateSettings,
      togglePrivacyMode,
      servers,
      serversLoading,
      serversError,
      refreshServers,
      addServer,
      removeServer,
      liveEvents,
      totalStreamEvents,
      streamPaused,
      setStreamPaused,
      connectionState,
      connectionDetail,
      selectedEvent,
      setSelectedEvent,
      appVersion: `v${__APP_VERSION__}`,
    }),
    [
      api,
      currentPage,
      investigateIp,
      inspectedIp,
      selectedServerId,
      timeRange,
      settings,
      updateSettings,
      togglePrivacyMode,
      servers,
      serversLoading,
      serversError,
      refreshServers,
      addServer,
      removeServer,
      liveEvents,
      totalStreamEvents,
      streamPaused,
      setStreamPaused,
      connectionState,
      connectionDetail,
      selectedEvent,
    ]
  );

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
};

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}
