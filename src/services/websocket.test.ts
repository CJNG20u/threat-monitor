import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { EventStreamClient } from './websocket';
import type { SecurityEvent } from '../types/security';

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((message: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: (() => void) | null = null;
  closed = false;

  constructor(public url: string) {
    FakeWebSocket.instances.push(this);
  }

  close() {
    this.closed = true;
  }

  emitMessage(data: unknown) {
    this.onmessage?.({ data: typeof data === 'string' ? data : JSON.stringify(data) });
  }
}

function event(index: number): SecurityEvent {
  return {
    id: `event-${index}`,
    timestamp: new Date().toISOString(),
    sourceIp: `203.0.113.${(index % 200) + 1}`,
    geo: {
      countryCode: 'DE',
      isoNumeric: '276',
      countryName: 'Germany',
      city: 'Frankfurt',
      latitude: 50.1,
      longitude: 8.6,
      isApproximate: true,
      hasLocation: true,
    },
    asn: 'AS64500',
    isp: 'Fixture ISP',
    organization: 'Fixture',
    vpsId: 'vps-1',
    vpsName: 'edge-1',
    vpsLocation: { countryCode: 'DE', city: 'Frankfurt', latitude: 50.1, longitude: 8.6 },
    destinationPort: 443,
    protocol: 'HTTPS',
    source: 'Caddy',
    classification: 'Allowed connection',
    action: 'allowed',
    rawLogSummary: 'fixture',
  };
}

describe('EventStreamClient', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    FakeWebSocket.instances = [];
    vi.stubGlobal('WebSocket', FakeWebSocket as unknown as typeof WebSocket);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  function buildClient(onEventsBatch: (events: SecurityEvent[]) => void) {
    const client = new EventStreamClient({
      demoMode: false,
      wsBaseUrl: '',
      getServers: () => [],
      selectedServerId: 'all',
      batchIntervalMs: 900,
      onEventsBatch,
      onStatusChange: () => undefined,
    });
    client.start();
    const socket = FakeWebSocket.instances[0];
    socket.onopen?.();
    return { client, socket };
  }

  it('rejects malformed WebSocket payloads', async () => {
    const batches: SecurityEvent[][] = [];
    const { client, socket } = buildClient((batch) => batches.push(batch));
    socket.emitMessage('not-json');
    socket.emitMessage({ type: 'heartbeat', ts: 1 });
    socket.emitMessage([{ id: 'bad' }, event(1)]);
    await vi.advanceTimersByTimeAsync(1000);
    expect(batches.flat().map((item) => item.id)).toEqual(['event-1']);
    client.dispose();
  });

  it('bounds the in-memory buffer under high event volume', async () => {
    const delivered: SecurityEvent[] = [];
    const { client, socket } = buildClient((batch) => delivered.push(...batch));
    socket.emitMessage(Array.from({ length: 700 }, (_, index) => event(index)));
    for (let index = 0; index < 60; index += 1) {
      await vi.advanceTimersByTimeAsync(1000);
    }
    expect(delivered.length).toBeGreaterThan(0);
    expect(delivered.length).toBeLessThanOrEqual(500);
    expect(new Set(delivered.map((item) => item.id)).size).toBe(delivered.length);
    client.dispose();
  });

  it('does not fabricate an event for unknown geolocation', async () => {
    const batches: SecurityEvent[][] = [];
    const { client, socket } = buildClient((batch) => batches.push(batch));
    const unknown = {
      ...event(9),
      geo: { ...event(9).geo, countryCode: 'XX', hasLocation: false, latitude: 0, longitude: 0 },
    };
    socket.emitMessage([unknown]);
    await vi.advanceTimersByTimeAsync(1000);
    // The transport may carry it, but the map renderer excludes it; the event
    // still has no invented coordinates.
    expect(batches[0][0].geo.latitude).toBe(0);
    expect(batches[0][0].geo.hasLocation).toBe(false);
    client.dispose();
  });
});
