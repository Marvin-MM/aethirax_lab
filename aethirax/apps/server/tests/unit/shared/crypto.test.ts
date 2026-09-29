/**
 * Unit tests for shared crypto utilities.
 */
import { describe, it, expect } from 'bun:test';
import { signCookie, verifyCookie } from '../../../src/shared/crypto/cookie-signer.js';
import { encrypt, decrypt } from '../../../src/shared/crypto/encryption.js';

const SECRET = 'a-very-long-test-secret-for-hmac-testing-purposes';
const KEY_HEX = 'a'.repeat(64); // 32 bytes of 0xAA

describe('Cookie signer', () => {
  it('produces a signed string with a separator', async () => {
    const signed = await signCookie('my-session-id', SECRET);
    expect(signed).toContain('.');
  });

  it('verifies a correctly signed cookie', async () => {
    const value = 'sess_abc123';
    const signed = await signCookie(value, SECRET);
    const verified = await verifyCookie(signed, SECRET);
    expect(verified).toBe(value);
  });

  it('returns null for a tampered value', async () => {
    const signed = await signCookie('real-value', SECRET);
    const parts = signed.split('.');
    // Tamper with the payload part
    const tampered = `ZmFrZQ.${parts[1] ?? ''}`;
    const result = await verifyCookie(tampered, SECRET);
    expect(result).toBeNull();
  });

  it('returns null for a tampered signature', async () => {
    const signed = await signCookie('real-value', SECRET);
    const parts = signed.split('.');
    const tampered = `${parts[0] ?? ''}.invalidsignatureXXX`;
    const result = await verifyCookie(tampered, SECRET);
    expect(result).toBeNull();
  });

  it('returns null for a completely invalid string', async () => {
    const result = await verifyCookie('notvalid', SECRET);
    expect(result).toBeNull();
  });

  it('uses a different secret and fails verification', async () => {
    const signed = await signCookie('value', SECRET);
    const result = await verifyCookie(signed, 'wrong-secret');
    expect(result).toBeNull();
  });

  it('correctly signs and verifies a session ID with special characters', async () => {
    const sessionId = 'abc-123_XYZ+/=';
    const signed = await signCookie(sessionId, SECRET);
    const verified = await verifyCookie(signed, SECRET);
    expect(verified).toBe(sessionId);
  });
});

describe('AES-256-GCM encryption', () => {
  it('encrypts and decrypts a plaintext string', async () => {
    const plaintext = 'hello world';
    const encrypted = await encrypt(plaintext, KEY_HEX);
    const decrypted = await decrypt(encrypted, KEY_HEX);
    expect(decrypted).toBe(plaintext);
  });

  it('produces a different ciphertext each call (random IV)', async () => {
    const plaintext = 'same-value';
    const enc1 = await encrypt(plaintext, KEY_HEX);
    const enc2 = await encrypt(plaintext, KEY_HEX);
    expect(enc1).not.toBe(enc2);
  });

  it('throws when decrypting with the wrong key', async () => {
    const encrypted = await encrypt('secret', KEY_HEX);
    const wrongKey = 'b'.repeat(64);
    await expect(decrypt(encrypted, wrongKey)).rejects.toThrow();
  });

  it('encrypts unicode content correctly', async () => {
    const plaintext = '🔐 KES 1,234.56 — äöü';
    const encrypted = await encrypt(plaintext, KEY_HEX);
    const decrypted = await decrypt(encrypted, KEY_HEX);
    expect(decrypted).toBe(plaintext);
  });

  it('encrypts empty string', async () => {
    const encrypted = await encrypt('', KEY_HEX);
    const decrypted = await decrypt(encrypted, KEY_HEX);
    expect(decrypted).toBe('');
  });
});
