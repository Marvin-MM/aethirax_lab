/**
 * Verifies a second-factor code (TOTP or single-use recovery code) for a
 * user. Shared by hosted sign-in, legacy MFA completion and step-up.
 *
 * - TOTP: ±1 step, and the accepted time step is CLAIMED atomically
 *   (compare-and-set) so a code can never be used twice, even by two
 *   concurrent requests.
 * - Recovery codes: HMAC-hashed, consumed in a row-locked transaction.
 * - Per-user attempt counters per method (callers choose the scope name).
 *
 * Returns the factor that verified (for acr/amr), or null.
 */
import type { ICacheStore, IMfaFactorRepository, IOtpHasher, IRecoveryCodeRepository, ITotpService } from '../../../ports/outbound/index.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';
import { decryptWithKeyRing } from '../../../shared/crypto/encryption.js';
import { normalizeRecoveryCode } from '../../../shared/crypto/recovery-codes.js';
import { AuthError } from '../../../shared/errors/index.js';

const MAX_ATTEMPTS = 5;
const ATTEMPT_WINDOW_SECONDS = 5 * 60;

export type VerifiedSecondFactor = 'totp' | 'recovery_code';

export class SecondFactorVerifier {
  constructor(
    private readonly factors: IMfaFactorRepository,
    private readonly recoveryCodes: IRecoveryCodeRepository,
    private readonly totp: ITotpService,
    private readonly recoveryCodeHasher: IOtpHasher,
    private readonly cache: ICacheStore,
    private readonly encryptionKey: KeyLike,
  ) {}

  /** Recovery codes are longer than 6 characters; everything else is treated as TOTP. */
  static detectMethod(code: string): VerifiedSecondFactor {
    return normalizeRecoveryCode(code).length > 6 ? 'recovery_code' : 'totp';
  }

  async verify(userId: string, code: string, scope: string, method: VerifiedSecondFactor = SecondFactorVerifier.detectMethod(code)): Promise<VerifiedSecondFactor | null> {
    const attempts = await this.cache.incr(`${scope}_${method}_attempts:${userId}`, ATTEMPT_WINDOW_SECONDS);
    if (attempts > MAX_ATTEMPTS) {
      throw new AuthError('Too many authentication-code attempts. Please try again later.', 'OTP_MAX_ATTEMPTS', 429);
    }

    let verified = false;
    if (method === 'recovery_code') {
      const normalized = normalizeRecoveryCode(code);
      verified = await this.recoveryCodes.consume(userId, (hash, kid) => this.recoveryCodeHasher.verify(hash, normalized, kid));
    } else {
      const factor = await this.factors.findActiveTotpByUserId(userId);
      if (factor?.secretEncrypted) {
        const secret = await decryptWithKeyRing(factor.secretEncrypted, this.encryptionKey);
        const lastStepKey = `totp_last_step:${factor.id}`;
        const lastStepRaw = await this.cache.get(lastStepKey);
        const afterTimeStep = lastStepRaw ? Number.parseInt(lastStepRaw, 10) : undefined;
        const result = await this.totp.verify(secret, code.trim(), afterTimeStep);
        // The atomic claim is what consumes the code (replay protection).
        verified = result.valid
          && result.timeStep !== undefined
          && (await this.cache.setIfGreater(lastStepKey, result.timeStep, 120));
        if (verified) await this.factors.touchLastUsedAt(factor.id);
      }
    }

    if (verified) await this.cache.del(`${scope}_${method}_attempts:${userId}`);
    return verified ? method : null;
  }
}
