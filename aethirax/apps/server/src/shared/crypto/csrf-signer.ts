/**
 * Signed double-submit CSRF token (Priority 9).
 *
 * A naive double-submit cookie (cookie value === header value, no
 * signature) is vulnerable to subdomain cookie injection: an attacker who
 * can set ANY cookie on a sibling subdomain (e.g. via a misconfigured
 * service on attacker.example.com when this app is app.example.com) can
 * plant their own matching cookie+header pair. Binding the token to the
 * current session ID via HMAC closes that gap — forging a valid token
 * requires the signing key, not just cookie-write access.
 *
 * Token shape on the wire: `${nonce}.${signature}`
 * signature = HMAC-SHA256(CSRF_SIGNING_KEY, nonce + boundTo)
 * where boundTo is the current session ID, or the literal 'anonymous' for
 * pre-auth requests (login, signup, password-reset) where no session
 * exists yet. Binding to 'anonymous' still defends against cross-origin
 * forgery — the Same-Origin Policy already prevents an attacker page from
 * reading the cookie value to echo it as a header, signed or not; the
 * signature's purpose is specifically to rule out the subdomain-cookie
 * forgery case above.
 */
import { createHmac, timingSafeEqual, randomBytes } from 'node:crypto';
import { activeVerificationKeys, currentKey, findVerificationKey, type KeyLike } from './key-ring.js';

export const CSRF_ANONYMOUS_BINDING = 'anonymous';

function sign(nonce: string, boundTo: string, secret: string): string {
  return createHmac('sha256', secret).update(`${nonce}:${boundTo}`).digest('hex');
}

export function generateCsrfToken(boundTo: string, secret: KeyLike): string {
  const nonce = randomBytes(16).toString('hex');
  const selected = typeof secret === 'string' ? { kid: null, secret } : currentKey(secret);
  const signature = sign(nonce, boundTo, selected.secret);
  if (selected.kid) return `${selected.kid}.${nonce}.${signature}`;
  return `${nonce}.${signature}`;
}

/**
 * Verifies a CSRF token against the current secret, falling back to
 * `previousSecret` (Priority 15 rotation window) so tokens issued before a
 * `CSRF_SIGNING_KEY` rotation keep verifying until they naturally expire.
 */
export function verifyCsrfToken(token: string, boundTo: string, secret: KeyLike, previousSecret?: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 2 && parts.length !== 3) return false;
  const kid = parts.length === 3 ? parts[0] : null;
  const nonce = parts.length === 3 ? parts[1] : parts[0];
  const signature = parts.length === 3 ? parts[2] : parts[1];
  if (!nonce || !signature) return false;

  const actualBuf = Buffer.from(signature, 'hex');

  const keyLike = previousSecret && typeof secret === 'string'
    ? { currentKid: 'v1', keys: { v1: { secret, notAfter: null }, previous: { secret: previousSecret, notAfter: null } } }
    : secret;
  const candidates = kid ? findVerificationKey(keyLike, kid) : activeVerificationKeys(keyLike);

  for (const candidate of candidates) {
    const expectedBuf = Buffer.from(sign(nonce, boundTo, candidate.secret), 'hex');
    if (expectedBuf.length !== actualBuf.length) continue;
    if (timingSafeEqual(expectedBuf, actualBuf)) return true;
  }

  return false;
}
