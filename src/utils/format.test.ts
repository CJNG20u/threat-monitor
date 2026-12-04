import { describe, expect, it } from 'vitest';
import {
  maskCoordinates,
  maskDomain,
  maskHostname,
  maskIp,
  maskLocation,
  sanitizeLogText,
} from './format';

describe('privacy mode masking', () => {
  it('masks IPv4 and IPv6 addresses', () => {
    expect(maskIp('203.0.113.50', true)).toBe('203.0.•••.•••');
    expect(maskIp('2001:db8::1', true)).toBe('2001:db8:••••:••••');
    expect(maskIp('203.0.113.50', false)).toBe('203.0.113.50');
  });

  it('masks hostnames, domains, locations and coordinates', () => {
    expect(maskHostname('edge01.lon.example.com', true)).toBe('edg••••.com');
    expect(maskDomain('monitor.example.com', true)).toBe('••••.com');
    expect(maskLocation('Frankfurt', 'Germany', true)).toBe('Masked City, Germany');
    expect(maskCoordinates(50.1109, 8.6821, true)).toBe('••.••°, ••.••°');
  });

  it('strips terminal control characters from untrusted log text', () => {
    expect(sanitizeLogText('hello\u001b[31mworld\u0000')).toBe('hello [31mworld ');
  });
});
