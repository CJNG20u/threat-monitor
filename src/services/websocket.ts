import type { ConnectionState, SecurityEvent, VpsServer } from '../types/security';
import { generateLiveSecurityEvent } from './mockEngine';

export interface EventStreamOptions {
  demoMode: boolean;
  wsBaseUrl: string;
  getServers: () => VpsServer[];
  selectedServerId: string;
  batchIntervalMs?: number;
  onEventsBatch: (events: SecurityEvent[]) => void;
  onStatusChange: (state: ConnectionState, detail?: string) => void;
}

/**
 * Manages live security event streaming over WS /ws/events with exponential backoff
 * and automatic event batching to prevent excessive re-renders on high-volume traffic.
 * Only simulates events when demoMode is explicitly true.
 */
export class EventStreamClient {
  private ws: WebSocket | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private demoTimer: ReturnType<typeof setInterval> | null = null;
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  private buffer: SecurityEvent[] = [];
  private attempt = 0;
  private disposed = false;
  private paused = false;
  private options: EventStreamOptions;

  constructor(options: EventStreamOptions) {
    this.options = options;
  }

  public start(): void {
    this.disposed = false;
    this.startFlushLoop();
    if (this.options.demoMode) {
      this.startDemoStream();
    } else {
      this.connectWebSocket();
    }
  }

  public setPaused(paused: boolean): void {
    this.paused = paused;
  }

  public updateSelectedServer(serverId: string): void {
    this.options.selectedServerId = serverId;
  }

  public dispose(): void {
    this.disposed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.demoTimer) {
      clearInterval(this.demoTimer);
      this.demoTimer = null;
    }
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.ws) {
      this.ws.onopen = null;
      this.ws.onmessage = null;
      this.ws.onerror = null;
      this.ws.onclose = null;
      try {
        this.ws.close(1000, 'Client cleanup');
      } catch {
        // Ignore close errors
      }
      this.ws = null;
    }
    this.buffer = [];
  }

  private startFlushLoop(): void {
    const interval = this.options.batchIntervalMs ?? 900;
    this.flushTimer = setInterval(() => {
      if (this.buffer.length === 0) return;
      const batch = this.buffer.splice(0, 25);
      this.options.onEventsBatch(batch);
    }, interval);
  }

  private startDemoStream(): void {
    this.options.onStatusChange('demo', 'Simulated live telemetry');
    this.demoTimer = setInterval(() => {
      if (this.paused || this.disposed) return;
      const servers = this.options.getServers();
      if (servers.length === 0) return;
      const burst = Math.random() < 0.25 ? 2 : 1;
      for (let i = 0; i < burst; i++) {
        this.buffer.push(generateLiveSecurityEvent(servers, this.options.selectedServerId));
      }
    }, 1150);
  }

  private resolveWsUrl(): string {
    const configured = this.options.wsBaseUrl.trim();
    if (configured) {
      const normalized = configured.replace(/\/+$/, '');
      return normalized.endsWith('/ws/events') ? normalized : `${normalized}/ws/events`;
    }
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${protocol}//${window.location.host}/ws/events`;
  }

  private connectWebSocket(): void {
    if (this.disposed) return;
    const url = this.resolveWsUrl();
    this.options.onStatusChange('connecting', `Connecting to ${url}`);

    try {
      const socket = new WebSocket(url);
      this.ws = socket;

      socket.onopen = () => {
        if (this.disposed) return;
        this.attempt = 0;
        this.options.onStatusChange('connected', `Live stream: ${url}`);
      };

      socket.onmessage = (msg) => {
        if (this.paused || this.disposed) return;
        try {
          const parsed = JSON.parse(msg.data as string);
          if (Array.isArray(parsed)) {
            this.buffer.push(...(parsed as SecurityEvent[]));
          } else if (parsed && typeof parsed === 'object' && 'id' in parsed) {
            this.buffer.push(parsed as SecurityEvent);
          }
        } catch {
          // Ignore malformed payloads
        }
      };

      socket.onerror = () => {
        if (this.disposed) return;
        this.options.onStatusChange('error', 'Backend WebSocket unreachable');
      };

      socket.onclose = () => {
        if (this.disposed) return;
        this.ws = null;
        this.scheduleReconnect();
      };
    } catch {
      this.options.onStatusChange('error', 'Failed to initialize WebSocket');
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    if (this.disposed) return;
    this.attempt += 1;
    // Exponential backoff capped at 30 seconds with small jitter
    const baseDelay = Math.min(30000, 1000 * Math.pow(2, Math.min(this.attempt, 5)));
    const jitter = Math.floor(Math.random() * 500);
    const delay = baseDelay + jitter;
    this.options.onStatusChange(
      'disconnected',
      `Backend disconnected · retry in ${Math.round(delay / 1000)}s`
    );
    this.reconnectTimer = setTimeout(() => {
      this.connectWebSocket();
    }, delay);
  }
}
