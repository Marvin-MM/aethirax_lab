/**
 * HMAC-SHA256 cookie signer and verifier.
 * Session IDs are stored as: base64url(sessionId) + "." + base64url(signature)
 * This prevents tampering with session cookies without requiring decryption.
 */
import { COOKIE_SIGNATURE_SEPARATOR } from '../constants.js';
import { activeVerificationKeys, currentKey, findVerificationKey, type KeyLike } from './key-ring.js';

/**
 * Signs a value with HMAC-SHA256 using the provided secret.
 * Returns: `${base64url(value)}.${base64url(signature)}`
 */
export async function signCookie(value: string, secret: KeyLike): Promise<string> {
  const selected = typeof secret === 'string' ? { kid: null, secret } : currentKey(secret);
  const key = await importHmacKey(selected.secret);
  const data = new TextEncoder().encode(value);
  const signature = await crypto.subtle.sign('HMAC', key, data as BufferSource);
  const sigBase64 = bytesToBase64Url(new Uint8Array(signature));
  const valBase64 = bytesToBase64Url(new TextEncoder().encode(value));
  if (selected.kid) return `${selected.kid}${COOKIE_SIGNATURE_SEPARATOR}${valBase64}${COOKIE_SIGNATURE_SEPARATOR}${sigBase64}`;
  return `${valBase64}${COOKIE_SIGNATURE_SEPARATOR}${sigBase64}`;
}

/**
 * Verifies a signed cookie value against the current secret, falling back
 * to `previousSecret` (Priority 15 rotation window) so cookies signed
 * before a `COOKIE_SECRET` rotation keep verifying until they naturally
 * expire — no forced mass re-login on every secret rotation.
 * Returns the original value if valid, or null if tampered/invalid.
 */
export async function verifyCookie(
  signed: string,
  secret: KeyLike,
  previousSecret?: string,
): Promise<string | null> {
  const parts = signed.split(COOKIE_SIGNATURE_SEPARATOR);
  if (parts.length !== 2 && parts.length !== 3) return null;

  const kid = parts.length === 3 ? parts[0] : null;
  const valBase64 = parts.length === 3 ? parts[1] : parts[0];
  const sigBase64 = parts.length === 3 ? parts[2] : parts[1];
  if (!valBase64 || !sigBase64) return null;

  let value: string;
  let sigBytes: Uint8Array;

  try {
    value = new TextDecoder().decode(base64UrlToBytes(valBase64));
    sigBytes = base64UrlToBytes(sigBase64);
  } catch {
    return null;
  }

  const data = new TextEncoder().encode(value);

  const keyLike = previousSecret && typeof secret === 'string'
    ? { currentKid: 'v1', keys: { v1: { secret, notAfter: null }, previous: { secret: previousSecret, notAfter: null } } }
    : secret;
  const candidates = kid ? findVerificationKey(keyLike, kid) : activeVerificationKeys(keyLike);

  for (const candidate of candidates) {
    const key = await importHmacKey(candidate.secret);
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      sigBytes as BufferSource,
      data as BufferSource,
    );
    if (valid) return value;
  }

  return null;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function importHmacKey(secret: string): Promise<CryptoKey> {
  const keyData = new TextEncoder().encode(secret);
  return crypto.subtle.importKey(
    'raw',
    keyData as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function base64UrlToBytes(base64url: string): Uint8Array {
  const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
