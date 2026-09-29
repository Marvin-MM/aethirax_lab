/**
 * Argon2id adapters for password and OTP hashing.
 * Uses argon2id variant with configurable memory/time/parallelism parameters.
 */
import argon2 from 'argon2';
import type { IPasswordHasher, IOtpHasher } from '../../../ports/outbound/index.js';

export interface Argon2Config {
  memoryCost: number;
  timeCost: number;
  parallelism: number;
}

export class Argon2PasswordHasher implements IPasswordHasher {
  private readonly options: argon2.Options;

  constructor(config: Argon2Config) {
    this.options = {
      type: argon2.argon2id,
      memoryCost: config.memoryCost,
      timeCost: config.timeCost,
      parallelism: config.parallelism,
    };
  }

  async hash(password: string): Promise<string> {
    return argon2.hash(password, this.options);
  }

  async verify(hash: string, password: string): Promise<boolean> {
    try {
      return await argon2.verify(hash, password);
    } catch {
      return false;
    }
  }
}

/**
 * LEGACY (Priority 7): retained only to dual-verify in-flight OTP rows that
 * were hashed before the HMAC-SHA256 migration. New OTPs use
 * HmacOtpHasher — see hmac-otp.hasher.ts for why Argon2 is the wrong tool
 * for a 6-digit keyspace. Since OTPs expire in 10 minutes, this class
 * becomes dead weight shortly after the migration deploys and is removed
 * in a fast-follow cleanup once no `otp_hash_algorithm = 'argon2id'` rows
 * remain unexpired.
 */
export class Argon2OtpHasher implements IOtpHasher {
  private readonly options: argon2.Options;

  constructor(config: Argon2Config) {
    // OTPs can use slightly lower parameters since they're short-lived
    // (10 min) and have attempt counting in Redis
    this.options = {
      type: argon2.argon2id,
      memoryCost: Math.min(config.memoryCost, 32768), // 32MB max for OTPs (faster)
      timeCost: config.timeCost,
      parallelism: config.parallelism,
    };
  }

  async hash(otp: string): Promise<string> {
    return argon2.hash(otp, this.options);
  }

  async verify(hash: string, otp: string): Promise<boolean> {
    try {
      return await argon2.verify(hash, otp);
    } catch {
      return false;
    }
  }
}
