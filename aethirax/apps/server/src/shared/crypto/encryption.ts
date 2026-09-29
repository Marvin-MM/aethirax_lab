/**
 * AES-256-GCM encryption utility for storing OAuth tokens at rest.
 * Uses the Web Crypto API (available in Bun natively).
 * The key is derived from the ENCRYPTION_KEY environment variable (32-byte hex).
 */
import { ENCRYPTION_IV_BYTES } from '../constants.js';
import { activeVerificationKeys, currentKey, findVerificationKey, type KeyLike } from './key-ring.js';

interface EncryptedEnvelope {
  v: 1;
  kid: string;
  ciphertext: string;
}

/**
 * Encrypts plaintext using AES-256-GCM.
 * Returns a base64-encoded string containing [IV + ciphertext + auth-tag].
 */
export async function encrypt(plaintext: string, keyHex: string): Promise<string> {
  const keyBytes = hexToBytes(keyHex);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  );

  const iv = crypto.getRandomValues(new Uint8Array(ENCRYPTION_IV_BYTES));
  const encoded = new TextEncoder().encode(plaintext);

  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    cryptoKey,
    encoded as BufferSource,
  );

  // Combine IV + ciphertext into one buffer
  const combined = new Uint8Array(iv.byteLength + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.byteLength);

  return bytesToBase64(combined);
}

/**
 * Decrypts a base64-encoded string produced by `encrypt`.
 */
export async function decrypt(encryptedBase64: string, keyHex: string): Promise<string> {
  const keyBytes = hexToBytes(keyHex);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  );

  const combined = base64ToBytes(encryptedBase64);
  const iv = combined.slice(0, ENCRYPTION_IV_BYTES);
  const ciphertext = combined.slice(ENCRYPTION_IV_BYTES);

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    cryptoKey,
    ciphertext as BufferSource,
  );

  return new TextDecoder().decode(decrypted);
}

export async function encryptWithKeyRing(plaintext: string, keyLike: KeyLike): Promise<string> {
  if (typeof keyLike === 'string') return encrypt(plaintext, keyLike);
  const selected = currentKey(keyLike);
  const envelope: EncryptedEnvelope = {
    v: 1,
    kid: selected.kid,
    ciphertext: await encrypt(plaintext, selected.secret),
  };
  return JSON.stringify(envelope);
}

export async function decryptWithKeyRing(encryptedValue: string, keyLike: KeyLike): Promise<string> {
  const envelope = parseEnvelope(encryptedValue);
  if (envelope) {
    for (const candidate of findVerificationKey(keyLike, envelope.kid)) {
      try {
        return await decrypt(envelope.ciphertext, candidate.secret);
      } catch {
        // Try the next active candidate, if any.
      }
    }
    throw new Error(`Unable to decrypt value with key id "${envelope.kid}"`);
  }

  for (const candidate of activeVerificationKeys(keyLike)) {
    try {
      return await decrypt(encryptedValue, candidate.secret);
    } catch {
      // Legacy ciphertexts did not record a kid. Try every active key.
    }
  }
  throw new Error('Unable to decrypt value with active encryption keys');
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

function parseEnvelope(value: string): EncryptedEnvelope | null {
  if (!value.startsWith('{')) return null;
  try {
    const parsed = JSON.parse(value) as Partial<EncryptedEnvelope>;
    if (parsed.v !== 1 || typeof parsed.kid !== 'string' || typeof parsed.ciphertext !== 'string') {
      return null;
    }
    return parsed as EncryptedEnvelope;
  } catch {
    return null;
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
