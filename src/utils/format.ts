import type { EventAction, SecurityEvent } from '../types/security';

export function countryCodeToFlag(code: string): string {
  if (!code || code.length !== 2) return '🌐';
  const upper = code.toUpperCase();
  const codePoints = [...upper].map((char) => 127397 + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}

export function maskIp(ip: string, privacyMode: boolean): string {
  if (!privacyMode) return ip;
  if (ip.includes(':')) {
    const parts = ip.split(':');
    return `${parts[0] || '2001'}:${parts[1] || 'db8'}:••••:••••`;
  }
  const octets = ip.split('.');
  if (octets.length === 4) {
    return `${octets[0]}.${octets[1]}.•••.•••`;
  }
  return '•••.•••.•••.•••';
}

export function maskHostname(hostname: string, privacyMode: boolean): string {
  if (!privacyMode) return hostname;
  const parts = hostname.split('.');
  if (parts.length > 1) {
    return `${parts[0].slice(0, 3)}••••.${parts[parts.length - 1]}`;
  }
  return 'host-••••';
}

export function maskDomain(domain: string, privacyMode: boolean): string {
  if (!privacyMode) return domain;
  const parts = domain.split('.');
  if (parts.length >= 2) {
    return `••••.${parts.slice(-1)[0]}`;
  }
  return '••••.local';
}

export function maskLocation(city: string, countryName: string, privacyMode: boolean): string {
  if (!privacyMode) return `${city}, ${countryName}`;
  return `Masked City, ${countryName}`;
}

export function maskCoordinates(lat: number, lng: number, privacyMode: boolean): string {
  if (!privacyMode) return `${lat.toFixed(2)}°, ${lng.toFixed(2)}°`;
  return '••.••°, ••.••°';
}

export function formatCompactNumber(num: number): string {
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(2)}M`;
  if (num >= 10_000) return `${(num / 1_000).toFixed(1)}K`;
  return num.toLocaleString('en-US');
}

export function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  return `${hours}h ${mins}m`;
}

export function formatTimestamp(iso: string, timezone?: string, includeDate = false): string {
  try {
    const date = new Date(iso);
    const options: Intl.DateTimeFormatOptions = includeDate
      ? {
          month: 'short',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hour12: false,
          ...(timezone && timezone !== 'Local' ? { timeZone: timezone } : {}),
        }
      : {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hour12: false,
          ...(timezone && timezone !== 'Local' ? { timeZone: timezone } : {}),
        };
    return new Intl.DateTimeFormat('en-US', options).format(date);
  } catch {
    return iso.slice(11, 19);
  }
}

export function formatRelativeTime(iso: string): string {
  if (!iso || Number.isNaN(new Date(iso).getTime())) return 'Never';
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 5) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

export function actionColorClass(action: EventAction): string {
  switch (action) {
    case 'blocked':
      return 'text-red-500 dark:text-red-400';
    case 'suspicious':
      return 'text-amber-600 dark:text-amber-400';
    case 'allowed':
      return 'text-emerald-600 dark:text-emerald-400';
    case 'info':
      return 'text-cyan-600 dark:text-cyan-400';
  }
}

export function actionLabel(action: EventAction): string {
  switch (action) {
    case 'blocked':
      return 'Blocked';
    case 'suspicious':
      return 'Suspicious';
    case 'allowed':
      return 'Allowed';
    case 'info':
      return 'Logged';
  }
}

/**
 * Sanitizes untrusted log text so control characters / escape sequences cannot spoof terminal or UI rendering.
 */
export function sanitizeLogText(raw: string): string {
  return raw.replace(/[\u0000-\u001F\u007F-\u009F]/g, ' ').slice(0, 600);
}

export function exportEventsToCsv(events: SecurityEvent[], privacyMode: boolean): void {
  const headers = [
    'Timestamp',
    'Source IP',
    'Country',
    'City (Approx)',
    'ASN',
    'ISP',
    'Destination VPS',
    'Port',
    'Protocol',
    'Source',
    'Classification',
    'Action',
  ];
  const escapeCsv = (val: string | number) => {
    const str = String(val ?? '');
    if (str.includes(',') || str.includes('"') || str.includes('\n')) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  };

  const rows = events.map((ev) => [
    ev.timestamp,
    maskIp(ev.sourceIp, privacyMode),
    ev.geo.countryName,
    privacyMode ? 'Masked' : ev.geo.city,
    ev.asn,
    ev.isp,
    ev.vpsName,
    ev.destinationPort,
    ev.protocol,
    ev.source,
    ev.classification,
    ev.action,
  ]);

  const csvContent = [headers, ...rows].map((row) => row.map(escapeCsv).join(',')).join('\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `xlab-security-events-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportEventsToJson(events: SecurityEvent[], privacyMode: boolean): void {
  const payload = events.map((ev) => ({
    ...ev,
    sourceIp: maskIp(ev.sourceIp, privacyMode),
    destinationIp: ev.destinationIp ? maskIp(ev.destinationIp, privacyMode) : ev.destinationIp,
    rawLogSummary: privacyMode
      ? ev.rawLogSummary.replace(ev.sourceIp, maskIp(ev.sourceIp, true))
      : ev.rawLogSummary,
    geo: {
      ...ev.geo,
      city: privacyMode ? 'Masked' : ev.geo.city,
      latitude: privacyMode ? 0 : ev.geo.latitude,
      longitude: privacyMode ? 0 : ev.geo.longitude,
    },
    vpsLocation: {
      ...ev.vpsLocation,
      city: privacyMode ? 'Masked' : ev.vpsLocation.city,
      latitude: privacyMode ? 0 : ev.vpsLocation.latitude,
      longitude: privacyMode ? 0 : ev.vpsLocation.longitude,
    },
    domain: ev.domain ? maskDomain(ev.domain, privacyMode) : undefined,
  }));
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `xlab-security-events-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
