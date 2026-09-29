/**
 * Priority 15: secret rotation. Cookies/CSRF tokens signed with the
 * previous secret must keep verifying during a configured rotation window,
 * so rotating COOKIE_SECRET / CSRF_SIGNING_KEY never forces every active
 * session to re-authenticate at once.
 */
import { describe, test, expect } from 'bun:test';
import { signCookie, verifyCookie } from '../../../src/shared/crypto/cookie-signer.js';
import { generateCsrfToken, verifyCsrfToken } from '../../../src/shared/crypto/csrf-signer.js';
import { decryptWithKeyRing, encrypt, encryptWithKeyRing } from '../../../src/shared/crypto/encryption.js';
import { parseKeyRingJson, type KeyRing } from '../../../src/shared/crypto/key-ring.js';

const cookieRing: KeyRing = {
  currentKid: '2026-07',
  keys: {
    '2026-07': { secret: 'new-secret-minimum-32-characters-long', notAfter: null },
    '2026-06': { secret: 'old-secret-minimum-32-characters-long', notAfter: new Date(Date.now() + 60_000) },
  },
};

describe('cookie-signer rotation', () => {
  test('verifies against the current secret with no previous secret configured', async () => {
    const signed = await signCookie('session-1', 'current-secret-minimum-32-characters');
    const value = await verifyCookie(signed, 'current-secret-minimum-32-characters');
    expect(value).toBe('session-1');
  });

  test('a cookie signed with the previous secret still verifies during the rotation window', async () => {
    const signedWithOld = await signCookie('session-1', 'old-secret-minimum-32-characters-long');
    const value = await verifyCookie(
      signedWithOld,
      'new-secret-minimum-32-characters-long',
      'old-secret-minimum-32-characters-long',
    );
    expect(value).toBe('session-1');
  });

  test('rejects a cookie signed with neither the current nor the previous secret', async () => {
    const signedWithUnknown = await signCookie('session-1', 'attacker-secret-minimum-32-characters');
    const value = await verifyCookie(
      signedWithUnknown,
      'new-secret-minimum-32-characters-long',
      'old-secret-minimum-32-characters-long',
    );
    expect(value).toBeNull();
  });

  test('key-ring cookies include kid and verify with the matching active key', async () => {
    const signed = await signCookie('session-1', cookieRing);
    expect(signed.startsWith('2026-07.')).toBe(true);
    expect(await verifyCookie(signed, cookieRing)).toBe('session-1');
  });

  test('legacy two-part cookies still verify against active ring keys', async () => {
    const signedWithOld = await signCookie('session-1', 'old-secret-minimum-32-characters-long');
    expect(await verifyCookie(signedWithOld, cookieRing)).toBe('session-1');
  });
});

describe('csrf-signer rotation', () => {
  test('a token signed with the previous secret still verifies during the rotation window', () => {
    const token = generateCsrfToken('session-1', 'old-csrf-secret-minimum-32-chars');
    const valid = verifyCsrfToken(
      token,
      'session-1',
      'new-csrf-secret-minimum-32-chars',
      'old-csrf-secret-minimum-32-chars',
    );
    expect(valid).toBe(true);
  });

  test('rejects a token signed with neither the current nor the previous secret', () => {
    const token = generateCsrfToken('session-1', 'attacker-csrf-secret-minimum-32-chars');
    const valid = verifyCsrfToken(
      token,
      'session-1',
      'new-csrf-secret-minimum-32-chars',
      'old-csrf-secret-minimum-32-chars',
    );
    expect(valid).toBe(false);
  });

  test('key-ring CSRF tokens include kid and verify with the matching active key', () => {
    const token = generateCsrfToken('session-1', cookieRing);
    expect(token.startsWith('2026-07.')).toBe(true);
    expect(verifyCsrfToken(token, 'session-1', cookieRing)).toBe(true);
  });
});

describe('AES key-ring envelopes', () => {
  const encryptionRing = parseKeyRingJson(JSON.stringify({
    current_kid: '2026-07',
    keys: {
      '2026-07': { secret: 'a'.repeat(64) },
      '2026-06': { secret: 'b'.repeat(64), not_after: new Date(Date.now() + 60_000).toISOString() },
    },
  }));

  test('new encrypted values carry kid and decrypt through the ring', async () => {
    const encrypted = await encryptWithKeyRing('totp-secret', encryptionRing);
    expect(JSON.parse(encrypted).kid).toBe('2026-07');
    expect(await decryptWithKeyRing(encrypted, encryptionRing)).toBe('totp-secret');
  });

  test('legacy ciphertexts without kid try active ring keys', async () => {
    const legacy = await encrypt('totp-secret', 'b'.repeat(64));
    expect(await decryptWithKeyRing(legacy, encryptionRing)).toBe('totp-secret');
  });
});
