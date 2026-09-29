/**
 * Priority 9: CSRF defense — signed double-submit token.
 */
import { describe, test, expect } from 'bun:test';
import Elysia from 'elysia';
import { generateCsrfToken, verifyCsrfToken, CSRF_ANONYMOUS_BINDING } from '../../../src/shared/crypto/csrf-signer.js';
import { createCsrfPlugin } from '../../../src/adapters/inbound/http/middleware/csrf.middleware.js';
import { SessionCookies } from '../../../src/contexts/session/adapters/http/session-cookies.js';
import { DEFAULT_SESSION_CLASS_POLICY } from '../../../src/contexts/session/domain/session-class.js';
import { appendSetCookie } from '../../../src/shared/http/set-cookie.js';

const SECRET = 'test-csrf-signing-key-at-least-32-chars-long';

describe('csrf-signer (Priority 9)', () => {
  test('a freshly generated token verifies against the session it was bound to', () => {
    const token = generateCsrfToken('session-abc', SECRET);
    expect(verifyCsrfToken(token, 'session-abc', SECRET)).toBe(true);
  });

  test('a token bound to one session does not verify against a different session', () => {
    const token = generateCsrfToken('session-abc', SECRET);
    expect(verifyCsrfToken(token, 'session-xyz', SECRET)).toBe(false);
  });

  test('a tampered signature fails verification', () => {
    const token = generateCsrfToken('session-abc', SECRET);
    const [nonce] = token.split('.');
    const tampered = `${nonce}.${'0'.repeat(64)}`;
    expect(verifyCsrfToken(tampered, 'session-abc', SECRET)).toBe(false);
  });

  test('a malformed token (no separator) fails verification rather than throwing', () => {
    expect(verifyCsrfToken('not-a-valid-token', 'session-abc', SECRET)).toBe(false);
  });

  test('a different signing key produces a token that does not verify', () => {
    const token = generateCsrfToken('session-abc', SECRET);
    expect(verifyCsrfToken(token, 'session-abc', 'a-totally-different-signing-key-32-chars')).toBe(false);
  });

  test('anonymous (pre-auth) binding works the same way as a session binding', () => {
    const token = generateCsrfToken(CSRF_ANONYMOUS_BINDING, SECRET);
    expect(verifyCsrfToken(token, CSRF_ANONYMOUS_BINDING, SECRET)).toBe(true);
    expect(verifyCsrfToken(token, 'session-abc', SECRET)).toBe(false);
  });
});

/** Plain-HTTP, non-localhost origin: hosted cookies carry no __Host- prefix. */
function testCookies(): SessionCookies {
  return new SessionCookies({
    publicOrigin: 'http://auth.test',
    classPolicy: DEFAULT_SESSION_CLASS_POLICY,
    cookieKeyRing: 'cookie-signing-key-at-least-32-characters',
    csrfKeyRing: SECRET,
    legacy: { enabled: true, name: 'aethirax_sid', domain: '', sameSite: 'lax', secure: false },
  });
}

describe('SessionCookies.issueCsrf (rotates with the session)', () => {
  test('issues a readable token bound to the session handle', () => {
    const set = { headers: {} as Record<string, unknown> };
    const token = testCookies().issueCsrf(set, 'ses_abc');
    expect(verifyCsrfToken(token, 'ses_abc', SECRET)).toBe(true);
    expect(verifyCsrfToken(token, 'ses_other', SECRET)).toBe(false);
    const cookies = set.headers['set-cookie'] as string[];
    expect(cookies.some((c) => c.startsWith(`aethirax_csrf=${token}`) && !c.includes('HttpOnly'))).toBe(true);
  });
});

describe('appendSetCookie (Priority 9: session + CSRF cookies must coexist)', () => {
  test('a second Set-Cookie does not clobber the first', () => {
    const set = { headers: {} as Record<string, unknown> };
    appendSetCookie(set, 'session=abc');
    appendSetCookie(set, 'csrf=xyz');

    const cookies = set.headers['set-cookie'] as string[];
    expect(cookies).toEqual(['session=abc', 'csrf=xyz']);
  });

  test('normalizes a pre-existing plain string into an array before appending', () => {
    const set = { headers: { 'set-cookie': 'session=abc' } as Record<string, unknown> };
    appendSetCookie(set, 'csrf=xyz');

    expect(set.headers['set-cookie']).toEqual(['session=abc', 'csrf=xyz']);
  });
});

describe('csrf middleware Origin/Referer enforcement', () => {
  function makeApp() {
    return new Elysia()
      .onError(({ error, set }) => {
        const err = error as Error & { statusCode?: number; code?: string };
        set.status = err.statusCode ?? 500;
        return { error: { code: err.code ?? 'INTERNAL_ERROR' } };
      })
      .use(createCsrfPlugin({ cookies: testCookies(), allowedOrigins: ['http://frontend.local'] }))
      .post('/mutate', () => ({ ok: true }));
  }

  test('accepts a mutating request with an allowed Origin and a matching anonymous token', async () => {
    const token = generateCsrfToken(CSRF_ANONYMOUS_BINDING, SECRET);
    const response = await makeApp().handle(new Request('http://localhost/mutate', {
      method: 'POST',
      headers: { origin: 'http://frontend.local', cookie: `aethirax_csrf=${token}`, 'x-csrf-token': token },
    }));
    expect(response.status).toBe(200);
  });

  test('rejects a header token that does not match the cookie (403 CSRF_TOKEN_INVALID)', async () => {
    const token = generateCsrfToken(CSRF_ANONYMOUS_BINDING, SECRET);
    const other = generateCsrfToken(CSRF_ANONYMOUS_BINDING, SECRET);
    const response = await makeApp().handle(new Request('http://localhost/mutate', {
      method: 'POST',
      headers: { origin: 'http://frontend.local', cookie: `aethirax_csrf=${token}`, 'x-csrf-token': other },
    }));
    const body = await response.json() as { error: { code: string } };
    expect(response.status).toBe(403);
    expect(body.error.code).toBe('CSRF_TOKEN_INVALID');
  });

  test('rejects mutating requests with a missing Origin/Referer', async () => {
    const token = generateCsrfToken(CSRF_ANONYMOUS_BINDING, SECRET);
    const response = await makeApp().handle(new Request('http://localhost/mutate', {
      method: 'POST',
      headers: {
        cookie: `csrf=${token}`,
        'x-csrf-token': token,
      },
    }));
    const body = await response.json() as { error: { code: string } };

    expect(response.status).toBe(403);
    expect(body.error.code).toBe('ORIGIN_NOT_ALLOWED');
  });

  test('rejects mutating requests with a mismatched Origin', async () => {
    const token = generateCsrfToken(CSRF_ANONYMOUS_BINDING, SECRET);
    const response = await makeApp().handle(new Request('http://localhost/mutate', {
      method: 'POST',
      headers: {
        origin: 'http://evil.local',
        cookie: `csrf=${token}`,
        'x-csrf-token': token,
      },
    }));
    const body = await response.json() as { error: { code: string } };

    expect(response.status).toBe(403);
    expect(body.error.code).toBe('ORIGIN_NOT_ALLOWED');
  });
});
