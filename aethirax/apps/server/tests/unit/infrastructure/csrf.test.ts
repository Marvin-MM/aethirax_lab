/**
 * Priority 9: CSRF defense — signed double-submit token.
 */
import { describe, test, expect } from 'bun:test';
import Elysia from 'elysia';
import { generateCsrfToken, verifyCsrfToken, CSRF_ANONYMOUS_BINDING } from '../../../src/shared/crypto/csrf-signer.js';
import { createCsrfPlugin, setCsrfCookie } from '../../../src/adapters/inbound/http/middleware/csrf.middleware.js';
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

describe('setCsrfCookie (Priority 9: rotates with session)', () => {
  test('issues a cookie bound to the given session ID, verifiable with that session', () => {
    const set = { headers: {} as Record<string, unknown> };
    setCsrfCookie({ set, sessionId: 'new-session-id', csrfSigningKey: SECRET, secure: true, ttlSeconds: 3600, domain: '', sameSite: 'lax' });

    const cookies = set.headers['set-cookie'] as string[];
    expect(Array.isArray(cookies)).toBe(true);
    const [cookieLine] = cookies;
    const token = cookieLine!.split(';')[0]!.split('=')[1]!;
    expect(verifyCsrfToken(token, 'new-session-id', SECRET)).toBe(true);
  });

  test('uses the __Host- prefix when secure, omitting it when not', () => {
    const secureSet = { headers: {} as Record<string, unknown> };
    setCsrfCookie({ set: secureSet, sessionId: 's1', csrfSigningKey: SECRET, secure: true, ttlSeconds: 3600, domain: '', sameSite: 'lax' });
    expect((secureSet.headers['set-cookie'] as string[])[0]).toContain('__Host-csrf=');

    const devSet = { headers: {} as Record<string, unknown> };
    setCsrfCookie({ set: devSet, sessionId: 's1', csrfSigningKey: SECRET, secure: false, ttlSeconds: 3600, domain: '', sameSite: 'lax' });
    expect((devSet.headers['set-cookie'] as string[])[0]).toContain('csrf=');
    expect((devSet.headers['set-cookie'] as string[])[0]).not.toContain('__Host-');
  });

  test('is NOT HttpOnly — the frontend must be able to read it to echo as a header', () => {
    const set = { headers: {} as Record<string, unknown> };
    setCsrfCookie({ set, sessionId: 's1', csrfSigningKey: SECRET, secure: true, ttlSeconds: 3600, domain: '', sameSite: 'lax' });
    expect((set.headers['set-cookie'] as string[])[0]).not.toContain('HttpOnly');
  });
});

describe('csrf cookie with a configured cookie domain (subdomain SPA support)', () => {
  test('uses the bare name + Domain attribute instead of __Host- so a sibling-subdomain SPA can read it', () => {
    const set = { headers: {} as Record<string, unknown> };
    setCsrfCookie({ set, sessionId: 's1', csrfSigningKey: SECRET, secure: true, ttlSeconds: 3600, domain: '.example.com', sameSite: 'lax' });
    const cookie = (set.headers['set-cookie'] as string[])[0]!;
    expect(cookie.startsWith('csrf=')).toBe(true);
    expect(cookie).not.toContain('__Host-');
    expect(cookie).toContain('Domain=.example.com');
    expect(cookie).toContain('SameSite=Lax');
  });

  test('SameSite=None forces Secure even when secure=false', () => {
    const set = { headers: {} as Record<string, unknown> };
    setCsrfCookie({ set, sessionId: 's1', csrfSigningKey: SECRET, secure: false, ttlSeconds: 3600, domain: '', sameSite: 'none' });
    const cookie = (set.headers['set-cookie'] as string[])[0]!;
    expect(cookie).toContain('SameSite=None');
    expect(cookie).toContain('Secure');
  });

  test('returns the token it set so /csrf can expose it in the body', () => {
    const set = { headers: {} as Record<string, unknown> };
    const token = setCsrfCookie({ set, sessionId: 's1', csrfSigningKey: SECRET, secure: true, ttlSeconds: 3600, domain: '', sameSite: 'lax' });
    expect(verifyCsrfToken(token, 's1', SECRET)).toBe(true);
    expect((set.headers['set-cookie'] as string[])[0]).toContain(token);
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
      .use(createCsrfPlugin({
        csrfSigningKey: SECRET,
        secure: false,
        allowedOrigins: ['http://frontend.local'],
        anonymousCookieTtlSeconds: 3600,
        cookieDomain: '',
        sameSite: 'lax',
      }))
      .post('/mutate', () => ({ ok: true }));
  }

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
