/**
 * Issues and verifies 12-digit security codes (keyed HMAC-SHA256 with key
 * id, constant-time comparison, single use).
 */
import { createHmac } from 'node:crypto';
import { generateSecurityCode, normalizeSecurityCode, SECURITY_CODE_TTL_SECONDS } from '../domain/security-code.js';
import type { ISecurityCodeRepository, SecurityCodePurpose, StoredSecurityCode } from '../ports/recovery.ports.js';
import { constantTimeEquals } from '../../../shared/crypto/hash.js';
import { activeVerificationKeys, currentKey, findVerificationKey, type KeyLike } from '../../../shared/crypto/key-ring.js';

export class SecurityCodeService {
  constructor(
    private readonly repo: ISecurityCodeRepository,
    private readonly key: KeyLike,
  ) {}

  hash(code: string): { kid: string; hash: string } {
    const selected = typeof this.key === 'string' ? { kid: 'v1', secret: this.key } : currentKey(this.key);
    return { kid: selected.kid, hash: createHmac('sha256', selected.secret).update(code, 'utf8').digest('hex') };
  }

  /** True when `input` is the code behind (hash, kid). */
  matches(input: string, hash: string, kid: string): boolean {
    const code = normalizeSecurityCode(input);
    if (!code) return false;
    const keys = findVerificationKey(this.key, kid);
    const candidates = keys.length > 0 ? keys : activeVerificationKeys(this.key);
    return candidates.some((k) => constantTimeEquals(createHmac('sha256', k.secret).update(code, 'utf8').digest('hex'), hash));
  }

  /** Creates and stores a code; returns the plaintext digits (deliver, never log). */
  async issue(userId: string, purpose: SecurityCodePurpose, refId: string | null, ttlSeconds = SECURITY_CODE_TTL_SECONDS): Promise<string> {
    const code = generateSecurityCode();
    const { kid, hash } = this.hash(code);
    await this.repo.create({ userId, purpose, refId, codeHash: hash, kid, expiresAt: new Date(Date.now() + ttlSeconds * 1000) });
    return code;
  }

  /** Verifies and consumes a code of the user; null when none matches. */
  async consume(userId: string, purpose: SecurityCodePurpose, input: string, now: Date = new Date()): Promise<StoredSecurityCode | null> {
    if (!normalizeSecurityCode(input)) return null;
    const candidates = await this.repo.findUsable(userId, purpose, now);
    let matched: StoredSecurityCode | null = null;
    // Compare against every candidate: timing must not reveal which matched.
    for (const candidate of candidates) {
      if (this.matches(input, candidate.codeHash, candidate.kid) && !matched) matched = candidate;
    }
    if (!matched) return null;
    return (await this.repo.markUsed(matched.id, now)) ? matched : null;
  }

  invalidate(userId: string, purpose: SecurityCodePurpose, refId: string | null): Promise<void> {
    return this.repo.invalidateAll(userId, purpose, refId, new Date());
  }

  /** Retention: expired or used codes are deleted. */
  purgeExpired(before: Date): Promise<number> {
    return this.repo.purgeExpired(before);
  }
}
