import { describe, expect, test } from 'bun:test';
import { clearSessionCookie, effectiveCookieName } from '../../../src/adapters/inbound/http/middleware/session.middleware.js';

// clearSessionCookie now writes via appendSetCookie, which stores
// set.headers['set-cookie'] (lowercase) as an array — see set-cookie.ts.
function getSetCookies(set: { headers: Record<string, unknown> }): string[] {
  const value = set.headers['set-cookie'];
  return Array.isArray(value) ? value : value ? [value as string] : [];
}

describe('clearSessionCookie', () => {
  test('dev (secure=false): expires the bare, domain-scoped cookie', () => {
    const set = { headers: {} as Record<string, unknown> };

    clearSessionCookie({
      set: set as { headers: Record<string, string | undefined> },
      cookieName: 'aethirax_sid',
      domain: '.example.com',
      secure: false,
    });

    const [cookie] = getSetCookies(set);
    expect(cookie).toContain('Max-Age=0');
    expect(cookie).toContain('Domain=.example.com');
    expect(cookie).toContain('aethirax_sid=');
    expect(cookie).not.toContain('__Host-');
  });

  // Priority 16: the session cookie is a platform-wide SSO cookie, shared
  // across every first-party subdomain (auth, products, and
  // future services) via a parent-domain `Domain` attribute. The __Host-
  // prefix forbids a Domain attribute and restricts a cookie to the exact
  // host that set it — incompatible with that requirement — so production
  // never uses it for the session cookie (CSRF's own cookie still does;
  // see csrf.middleware.ts, which is single-service).
  test('production (secure=true): still uses the bare name and Domain attribute (Priority 16 — SSO requirement overrides the earlier __Host- cutover)', () => {
    const set = { headers: {} as Record<string, unknown> };

    clearSessionCookie({
      set: set as { headers: Record<string, string | undefined> },
      cookieName: 'aethirax_sid',
      domain: '.example.com',
      secure: true,
    });

    const [cookie] = getSetCookies(set);
    expect(cookie).toContain('Max-Age=0');
    expect(cookie).toContain('aethirax_sid=');
    expect(cookie).not.toContain('__Host-');
    expect(cookie).toContain('Domain=.example.com');
    expect(cookie).toContain('Secure');
  });
});

describe('effectiveCookieName (used only by CSRF\'s single-service cookie, Priority 5/9)', () => {
  test('applies the __Host- prefix only when secure', () => {
    expect(effectiveCookieName('csrf', true)).toBe('__Host-csrf');
    expect(effectiveCookieName('csrf', false)).toBe('csrf');
  });
});
