/**
 * HMAC-SHA256 OTP hasher (Priority 7).
 *
 * OTPs are 6-digit codes — a tiny keyspace where Argon2id's memory-hard cost
 * buys nothing (brute-force protection comes from rate limiting, attempt
 * caps, one-time use, and the 10-minute expiry) and is a needless
 * memory-DoS vector at request scale. HMAC-SHA256 with a server-side secret
 * is the correct primitive here: hashing still means a DB-only compromise
 * (injection, backup leak, insider) can't directly read usable codes within
 * their validity window, without the memory cost.
 *
 * `kid` identifies which secret signed a given hash. New writes use the
 * current key; verification accepts active previous keys during rotation.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { IOtpHasher } from '../../../ports/outbound/index.js';
import { activeVerificationKeys, currentKey, findVerificationKey, type KeyLike } from '../../../shared/crypto/key-ring.js';

export class HmacOtpHasher implements IOtpHasher {
  constructor(private readonly keyLike: KeyLike) {}

  currentKid(): string {
    return typeof this.keyLike === 'string' ? 'v1' : this.keyLike.currentKid;
  }

  async hash(otp: string): Promise<string> {
    const selected = typeof this.keyLike === 'string' ? { secret: this.keyLike } : currentKey(this.keyLike);
    return createHmac('sha256', selected.secret).update(otp).digest('hex');
  }

  async verify(hash: string, otp: string, kid?: string): Promise<boolean> {
    const actualBuf = Buffer.from(hash, 'hex');
    const candidates = kid ? findVerificationKey(this.keyLike, kid) : activeVerificationKeys(this.keyLike);

    for (const candidate of candidates) {
      const expected = createHmac('sha256', candidate.secret).update(otp).digest('hex');
      const expectedBuf = Buffer.from(expected, 'hex');
      if (expectedBuf.length !== actualBuf.length) continue;
      if (timingSafeEqual(expectedBuf, actualBuf)) return true;
    }

    return false;
  }
}
