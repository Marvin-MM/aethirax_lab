import { describe, expect, test } from 'vitest';
import { asPublicRequest, clientIp, trustedProxies } from '../app/lib/net.server';

const proxies = trustedProxies('127.0.0.1/32,10.0.0.0/8,::1/128');

describe('client IP behind proxies', () => {
  test('X-Forwarded-For from an untrusted peer is ignored', () => {
    expect(clientIp('203.0.113.9', '198.51.100.1', proxies)).toBe('203.0.113.9');
  });

  test('from a trusted proxy, the right-most untrusted address wins', () => {
    expect(clientIp('127.0.0.1', '198.51.100.1, 203.0.113.7, 10.1.2.3', proxies)).toBe('203.0.113.7');
  });

  test('a forged left-most entry does not win', () => {
    expect(clientIp('127.0.0.1', '1.1.1.1, 203.0.113.7', proxies)).toBe('203.0.113.7');
  });

  test('IPv4-mapped IPv6 peers and missing headers', () => {
    expect(clientIp('::ffff:127.0.0.1', '203.0.113.5', proxies)).toBe('203.0.113.5');
    expect(clientIp('127.0.0.1', null, proxies)).toBe('127.0.0.1');
    expect(clientIp(null, null, proxies)).toBe('unknown');
  });

  test('invalid CIDRs are rejected at start-up', () => {
    expect(() => trustedProxies('not-an-ip/8')).toThrow();
  });
});

describe('public request URL behind a TLS-terminating proxy', () => {
  test('path, query, method, headers and body are kept; the origin becomes the public one', async () => {
    const internal = new Request('http://op.example.test:3000/login?interaction=ix_1', {
      method: 'POST',
      headers: { origin: 'https://op.example.test', 'content-type': 'application/x-www-form-urlencoded' },
      body: 'email=a%40b.test',
    });
    const pub = asPublicRequest(internal, 'https://op.example.test');
    expect(pub.url).toBe('https://op.example.test/login?interaction=ix_1');
    expect(pub.method).toBe('POST');
    expect(pub.headers.get('origin')).toBe('https://op.example.test');
    expect(await pub.text()).toBe('email=a%40b.test');
  });
});
