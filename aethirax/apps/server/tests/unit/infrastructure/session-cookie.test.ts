/**
 * Session cookie attributes (§7.3, decision D11).
 */
import { describe, expect, test } from 'bun:test';
import { SessionCookies } from '../../../src/contexts/session/adapters/http/session-cookies.js';
import { DEFAULT_SESSION_CLASS_POLICY } from '../../../src/contexts/session/domain/session-class.js';

function cookiesFor(publicOrigin: string, legacyDomain = '') {
  return new SessionCookies({
    publicOrigin,
    classPolicy: DEFAULT_SESSION_CLASS_POLICY,
    cookieKeyRing: 'cookie-signing-key-at-least-32-characters',
    csrfKeyRing: 'csrf-signing-key-at-least-32-characters!!',
    legacy: { enabled: true, name: 'aethirax_sid', domain: legacyDomain, sameSite: 'lax', secure: true },
  });
}

function setCookies(set: { headers: Record<string, unknown> }): string[] {
  const value = set.headers['set-cookie'];
  return Array.isArray(value) ? value : value ? [value as string] : [];
}

const SECRET = 'S'.repeat(43);

describe('hosted SSO session cookie', () => {
  test('__Host-aethirax_session: HttpOnly; Secure; Path=/; no Domain; SameSite=Lax (not Strict)', async () => {
    const set = { headers: {} as Record<string, unknown> };
    await cookiesFor('https://auth.example.com').issue(set, { sessionSecret: SECRET, sessionHandle: 'ses_1', sessionClass: 'standard' }, { legacy: false });
    const session = setCookies(set).find((c) => c.startsWith('__Host-aethirax_session='))!;
    expect(session).toContain(`__Host-aethirax_session=${SECRET}`);
    for (const attr of ['HttpOnly', 'Secure', 'Path=/', 'SameSite=Lax']) expect(session).toContain(attr);
    expect(session).not.toContain('Domain=');
    expect(session).not.toContain('SameSite=Strict');
  });

  test('standard sessions use a browser-session cookie; remembered sessions are persistent', async () => {
    const standard = { headers: {} as Record<string, unknown> };
    await cookiesFor('https://auth.example.com').issue(standard, { sessionSecret: SECRET, sessionHandle: 'ses_1', sessionClass: 'standard' }, { legacy: false });
    expect(setCookies(standard).find((c) => c.startsWith('__Host-aethirax_session='))).not.toContain('Max-Age');

    const remembered = { headers: {} as Record<string, unknown> };
    await cookiesFor('https://auth.example.com').issue(remembered, { sessionSecret: SECRET, sessionHandle: 'ses_1', sessionClass: 'remembered' }, { legacy: false });
    expect(setCookies(remembered).find((c) => c.startsWith('__Host-aethirax_session='))).toContain(`Max-Age=${DEFAULT_SESSION_CLASS_POLICY.remembered.absoluteSeconds}`);
  });

  test('the CSRF cookie is readable (not HttpOnly) and also SameSite=Lax', async () => {
    const set = { headers: {} as Record<string, unknown> };
    await cookiesFor('https://auth.example.com').issue(set, { sessionSecret: SECRET, sessionHandle: 'ses_1', sessionClass: 'standard' }, { legacy: false });
    const csrf = setCookies(set).find((c) => c.startsWith('__Host-aethirax_csrf='))!;
    expect(csrf).not.toContain('HttpOnly');
    expect(csrf).toContain('SameSite=Lax');
  });

  test('localhost counts as a secure origin; other plain-HTTP origins drop the prefix', () => {
    expect(cookiesFor('http://localhost:5000').sessionCookieName).toBe('__Host-aethirax_session');
    expect(cookiesFor('http://auth.lan').sessionCookieName).toBe('aethirax_session');
  });
});

describe('legacy shared-domain cookie (D12)', () => {
  test('carries the HMAC-signed secret, the configured Domain, and is only set for legacy responses', async () => {
    const set = { headers: {} as Record<string, unknown> };
    await cookiesFor('https://auth.example.com', '.example.com').issue(set, { sessionSecret: SECRET, sessionHandle: 'ses_1', sessionClass: 'standard' }, { legacy: true });
    const legacy = setCookies(set).find((c) => c.startsWith('aethirax_sid='))!;
    expect(legacy).toContain('Domain=.example.com');
    expect(legacy).not.toContain(`aethirax_sid=${SECRET};`);
    // value.signature (plus a leading kid when a key ring is configured)
    expect(legacy.split(';')[0]!.split('=')[1]!.split('.').length).toBeGreaterThanOrEqual(2);

    const hostedOnly = { headers: {} as Record<string, unknown> };
    await cookiesFor('https://auth.example.com', '.example.com').issue(hostedOnly, { sessionSecret: SECRET, sessionHandle: 'ses_1', sessionClass: 'standard' }, { legacy: false });
    expect(setCookies(hostedOnly).some((c) => c.startsWith('aethirax_sid='))).toBe(false);
  });

  test('clearAll expires both the hosted and legacy cookies', () => {
    const set = { headers: {} as Record<string, unknown> };
    cookiesFor('https://auth.example.com', '.example.com').clearAll(set);
    const cleared = setCookies(set);
    expect(cleared.some((c) => c.startsWith('__Host-aethirax_session=;') && c.includes('Max-Age=0'))).toBe(true);
    expect(cleared.some((c) => c.startsWith('aethirax_sid=;') && c.includes('Max-Age=0') && c.includes('Domain=.example.com'))).toBe(true);
  });
});
