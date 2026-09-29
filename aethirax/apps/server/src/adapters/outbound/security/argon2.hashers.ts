/**
 * Argon2id adapters for password and OTP hashing.
 * Uses argon2id variant with configurable memory/time/parallelism parameters.
 */
import argon2 from 'argon2';
import type { IPasswordHasher } from '../../../ports/outbound/index.js';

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
