/**
 * Priority 15: X-Forwarded-For must only be trusted from a configured
 * trusted-proxy CIDR — otherwise any client can spoof their IP to dodge
 * per-IP rate limiting or forge the IP recorded in audit logs.
 */
import { describe, test, expect } from 'bun:test';
import { createTrustedProxyChecker, resolveClientIp } from '../../../src/shared/utils/client-ip.js';

function fakeServer(address: string | null) {
  return {
    requestIP: () => (address ? { address } : null),
  };
}

describe('createTrustedProxyChecker', () => {
  test('matches an IPv4 address inside a configured CIDR', () => {
    const isTrustedProxy = createTrustedProxyChecker(['10.0.0.0/8']);
    expect(isTrustedProxy('10.1.2.3')).toBe(true);
  });

  test('rejects an IPv4 address outside any configured CIDR', () => {
    const isTrustedProxy = createTrustedProxyChecker(['10.0.0.0/8']);
    expect(isTrustedProxy('192.168.1.1')).toBe(false);
  });

  test('matches an exact IPv6 address with /128', () => {
    const isTrustedProxy = createTrustedProxyChecker(['::1/128']);
    expect(isTrustedProxy('::1')).toBe(true);
  });

  test('with no CIDRs configured, nothing is ever trusted', () => {
    const isTrustedProxy = createTrustedProxyChecker([]);
    expect(isTrustedProxy('10.1.2.3')).toBe(false);
  });
});

describe('resolveClientIp', () => {
  test('ignores X-Forwarded-For from an untrusted socket peer (no proxy configured)', () => {
    const request = new Request('https://example.com', {
      headers: { 'x-forwarded-for': '1.2.3.4' },
    });
    const ip = resolveClientIp({
      request,
      server: fakeServer('203.0.113.9'),
      isTrustedProxy: () => false,
    });
    expect(ip).toBe('203.0.113.9');
  });

  test('honors X-Forwarded-For only when the socket peer is a trusted proxy', () => {
    const request = new Request('https://example.com', {
      headers: { 'x-forwarded-for': '1.2.3.4, 10.0.0.5' },
    });
    const ip = resolveClientIp({
      request,
      server: fakeServer('10.0.0.5'),
      isTrustedProxy: (candidate) => candidate === '10.0.0.5',
    });
    expect(ip).toBe('1.2.3.4');
  });

  test('falls back to "unknown" when there is no socket address at all', () => {
    const request = new Request('https://example.com');
    const ip = resolveClientIp({
      request,
      server: fakeServer(null),
      isTrustedProxy: () => false,
    });
    expect(ip).toBe('unknown');
  });
});
