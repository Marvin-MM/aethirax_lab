/**
 * TOTP (RFC 6238) via otplib (Priority 11).
 * 30-second step, ±1 window (epochTolerance = one period), and replay
 * protection via afterTimeStep — the caller persists the last accepted
 * time step (in Redis, keyed by factor) and passes it back in so a code
 * can never be accepted twice within the same or an earlier step.
 */
import { TOTP, NobleCryptoPlugin, ScureBase32Plugin } from 'otplib';
import type { ITotpService } from '../../../ports/outbound/index.js';

const PERIOD_SECONDS = 30;

export class OtplibTotpService implements ITotpService {
  private readonly totp: TOTP;

  constructor(private readonly issuer: string) {
    this.totp = new TOTP({
      issuer,
      period: PERIOD_SECONDS,
      crypto: new NobleCryptoPlugin(),
      base32: new ScureBase32Plugin(),
    });
  }

  generateSecret(): string {
    return this.totp.generateSecret();
  }

  buildOtpauthUri(secret: string, accountLabel: string): string {
    return this.totp.toURI({ secret, label: accountLabel, issuer: this.issuer });
  }

  async verify(secret: string, token: string, afterTimeStep?: number): Promise<{ valid: boolean; timeStep?: number }> {
    const result = await this.totp.verify(token, {
      secret,
      epochTolerance: PERIOD_SECONDS, // ±1 step
      ...(afterTimeStep !== undefined && { afterTimeStep }),
    });

    if (!result.valid) return { valid: false };
    return { valid: true, timeStep: result.timeStep };
  }
}
