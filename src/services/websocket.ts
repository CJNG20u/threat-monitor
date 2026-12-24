import type { ConnectionState, SecurityEvent, VpsServer } from '../types/security';

const MAX_BUFFERED_EVENTS = 500;
const MAX_EVENTS_PER_MESSAGE = 200;
const MAX_MESSAGE_BYTES = 2 * 1024 * 1024;
/** A blocked handshake can hang without ever failing, so give up and retry. */
const CONNECT_TIMEOUT_MS = 10_000;
/** The server sends a heartbeat every 25 s; longer silence means a dead connection. */
const SILENCE_TIMEOUT_MS = 60_000;
const POLL_INTERVAL_MS = 10_000;

function isSecurityEvent(value: unknown): value is SecurityEvent {
  if (!value || typeof value !== 'object') return false;
  const event = value as Partial<SecurityEvent>;
  return (
    typeof event.id === 'string' &&
    typeof event.timestamp === 'string' &&
    !Number.isNaN(new Date(event.timestamp).getTime()) &&
    typeof event.sourceIp === 'string' &&
    event.sourceIp.length > 0 &&
    typeof event.vpsId === 'string' &&
    typeof event.vpsName === 'string' &&
    typeof event.classification === 'string' &&
    typeof event.source === 'string' &&
    (event.action === 'blocked' || event.action === 'suspicious' || event.action === 'allowed' || event.action === 'info') &&
    !!event.geo &&
    typeof event.geo === 'object' &&
    typeof event.geo.latitude === 'number' &&
    typeof event.geo.longitude === 'number' &&
    typeof event.geo.countryCode === 'string'
  );
}
import { generateLiveSecurityEvent } from './mockEngine';

export interface EventStreamOptions {
  demoMode: boolean;
  wsBaseUrl: string;
  getServers: () => VpsServer[];
  selectedServerId: string;
  batchIntervalMs?: number;
  onEventsBatch: (events: SecurityEvent[]) => void;
  onStatusChange: (state: ConnectionState, detail?: string) => void;
  onReconnect?: () => void;
  /** Newest events over plain HTTP, used only while the live stream is down. */
  pollEvents?: () => Promise<SecurityEvent[]>;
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
  private dropped = 0;
  private attempt = 0;
  private watchdog: ReturnType<typeof setTimeout> | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private polling = false;
  private polledIds = new Set<string>();
  private newestSeen = Date.now();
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
    this.stopPolling();
    this.dropSocket();
    this.buffer = [];
  }

  private dropSocket(): void {
    if (this.watchdog) clearTimeout(this.watchdog);
    this.watchdog = null;
    if (!this.ws) return;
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

  /** Replaces the socket if nothing happens on it for `ms`. */
  private expectActivity(ms: number): void {
    if (this.watchdog) clearTimeout(this.watchdog);
    this.watchdog = setTimeout(() => {
      this.dropSocket();
      this.scheduleReconnect();
    }, ms);
  }

  /** While polling delivers events, a retry in the background isn't worth showing. */
  private report(state: ConnectionState, detail: string): void {
    if (this.polling) return;
    this.options.onStatusChange(state, detail);
  }

  private startPolling(): void {
    if (this.pollTimer || !this.options.pollEvents) return;
    this.pollTimer = setInterval(() => void this.poll(), POLL_INTERVAL_MS);
    void this.poll();
  }

  private stopPolling(): void {
    if (this.pollTimer) clearInterval(this.pollTimer);
    this.pollTimer = null;
    this.polling = false;
    this.polledIds.clear();
  }

  private async poll(): Promise<void> {
    if (this.paused || (typeof document !== 'undefined' && document.hidden)) return;
    try {
      const events = (await this.options.pollEvents?.()) ?? [];
      if (this.disposed || !this.pollTimer) return;
      this.enqueue(
        events.filter(
          (event) => new Date(event.timestamp).getTime() >= this.newestSeen && !this.polledIds.has(event.id)
        )
      );
      this.polledIds = new Set(events.map((event) => event.id));
      if (!this.polling) {
        this.options.onStatusChange('polling', 'Live stream blocked · checking every 10 seconds');
        this.polling = true;
      }
    } catch {
      if (this.disposed || !this.pollTimer) return;
      this.polling = false;
      this.report('disconnected', 'Backend unreachable · retrying');
    }
  }

  private enqueue(events: SecurityEvent[]): void {
    if (events.length === 0) return;
    const valid = events.filter(isSecurityEvent).slice(0, MAX_EVENTS_PER_MESSAGE);
    if (valid.length === 0) return;
    this.buffer.push(...valid);
    if (this.buffer.length > MAX_BUFFERED_EVENTS) {
      const overflow = this.buffer.length - MAX_BUFFERED_EVENTS;
      this.buffer.splice(0, overflow);
      this.dropped += overflow;
    }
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
      const generated = Array.from({ length: burst }, () =>
        generateLiveSecurityEvent(servers, this.options.selectedServerId)
      );
      this.enqueue(generated);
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
    this.report('connecting', `Connecting to ${url}`);

    try {
      const socket = new WebSocket(url);
      this.ws = socket;
      this.expectActivity(CONNECT_TIMEOUT_MS);

      socket.onopen = () => {
        if (this.disposed) return;
        const wasReconnect = this.attempt > 0;
        this.attempt = 0;
        this.stopPolling();
        this.newestSeen = Date.now();
        this.expectActivity(SILENCE_TIMEOUT_MS);
        this.options.onStatusChange('connected', `Live stream: ${url}`);
        if (wasReconnect && this.options.onReconnect) {
          this.options.onReconnect();
        }
      };

      socket.onmessage = (msg) => {
        this.expectActivity(SILENCE_TIMEOUT_MS);
        this.newestSeen = Date.now();
        if (this.paused || this.disposed) return;
        if (typeof msg.data !== 'string' || msg.data.length > MAX_MESSAGE_BYTES) return;
        try {
          const parsed: unknown = JSON.parse(msg.data);
          if (Array.isArray(parsed)) {
            this.enqueue(parsed as SecurityEvent[]);
          } else if (parsed && typeof parsed === 'object' && 'id' in parsed) {
            this.enqueue([parsed as SecurityEvent]);
          }
          // Heartbeat/status objects are intentionally ignored.
        } catch {
          // Ignore malformed payloads; never render untrusted JSON directly.
        }
      };

      socket.onerror = () => {
        if (this.disposed) return;
        this.report('error', 'Backend WebSocket unreachable');
      };

      socket.onclose = () => {
        if (this.disposed) return;
        this.dropSocket();
        this.scheduleReconnect();
      };
    } catch {
      this.report('error', 'Failed to initialize WebSocket');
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
    this.startPolling();
    this.report(
      'disconnected',
      `Backend disconnected · retry in ${Math.round(delay / 1000)}s`
    );
    this.reconnectTimer = setTimeout(() => {
      this.connectWebSocket();
    }, delay);
  }
}
