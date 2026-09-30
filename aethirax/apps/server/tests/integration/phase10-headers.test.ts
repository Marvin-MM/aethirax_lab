/**
 * Phase 10 — backend browser security headers (§14.9).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, type Harness } from '../regression/harness.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

describe('security headers (§14.9)', () => {
  test.each([
    ['GET', '/.well-known/openid-configuration'],
    ['POST', '/oauth/token'],
    ['GET', '/api/account/v1/me'],
    ['GET', '/health/live'],
    ['GET', '/api/v1/auth/csrf'],
  ])('%s %s carries HSTS, nosniff and the referrer policy', async (method, path) => {
    const res = await fetch(`${h.baseUrl}${path}`, { method });
    expect(res.headers.get('strict-transport-security')).toContain('max-age=63072000');
    expect(res.headers.get('strict-transport-security')).toContain('includeSubDomains');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('referrer-policy')).toBe('strict-origin-when-cross-origin');
  });

  test('HTML error pages cannot be framed and send no referrer', async () => {
    const res = await fetch(`${h.baseUrl}/oauth/authorize?client_id=unknown`);
    expect(res.headers.get('content-type')).toContain('text/html');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
  });
});
