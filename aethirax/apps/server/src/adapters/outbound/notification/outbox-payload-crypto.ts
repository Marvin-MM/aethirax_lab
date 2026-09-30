import { encrypt, decrypt } from '../../../shared/crypto/encryption.js';
import { activeVerificationKeys, currentKey, findVerificationKey, type KeyLike } from '../../../shared/crypto/key-ring.js';

export class OutboxPayloadExpiredError extends Error {
  constructor(message = 'Outbox sensitive payload expired before delivery') {
    super(message);
    this.name = 'OutboxPayloadExpiredError';
  }
}

export interface EncryptedOutboxSecret {
  encrypted: true;
  kid: string;
  ciphertext: string;
}

export async function encryptOutboxSecret(value: string, keyLike: KeyLike): Promise<EncryptedOutboxSecret> {
  const selected = typeof keyLike === 'string' ? { kid: 'v1', secret: keyLike } : currentKey(keyLike);
  return {
    encrypted: true,
    kid: selected.kid,
    ciphertext: await encrypt(value, selected.secret),
  };
}

export async function decryptOutboxSecret(value: unknown, keyLike: KeyLike): Promise<string | null> {
  if (!value || typeof value !== 'object') return null;
  const record = value as Partial<EncryptedOutboxSecret>;
  if (record.encrypted !== true || typeof record.ciphertext !== 'string') return null;
  const candidates = typeof record.kid === 'string'
    ? findVerificationKey(keyLike, record.kid)
    : activeVerificationKeys(keyLike);
  for (const candidate of candidates) {
    try {
      return await decrypt(record.ciphertext, candidate.secret);
    } catch {
      // Try the next active key.
    }
  }
  return null;
}

export async function decryptSensitiveOutboxPayload(
  payload: Record<string, unknown>,
  keyLike: KeyLike,
): Promise<Record<string, unknown>> {
  const next = { ...payload };
  if ('otpEncrypted' in next) {
    const expiresAt = typeof next['otpExpiresAt'] === 'string' ? new Date(next['otpExpiresAt']) : null;
    if (expiresAt && Date.now() > expiresAt.getTime()) {
      throw new OutboxPayloadExpiredError('Outbox OTP payload expired before delivery');
    }
    const otp = await decryptOutboxSecret(next['otpEncrypted'], keyLike);
    if (!otp) throw new Error('Outbox OTP payload could not be decrypted');
    next['otp'] = otp;
  }
  // Security-notification codes (§10.1–§10.3).
  for (const [encryptedKey, plainKey] of [['reportCodeEncrypted', 'reportCode'], ['cancelCodeEncrypted', 'cancelCode'], ['revertCodeEncrypted', 'revertCode']] as const) {
    if (!(encryptedKey in next)) continue;
    const value = await decryptOutboxSecret(next[encryptedKey], keyLike);
    if (!value) throw new Error('Outbox security code could not be decrypted');
    next[plainKey] = value;
  }
  return next;
}
