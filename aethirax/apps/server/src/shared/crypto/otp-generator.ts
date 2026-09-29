/**
 * Cryptographically secure OTP generation (Priority 7).
 * node:crypto's randomInt is natively unbiased over [min, max) — simpler
 * and just as correct as hand-rolled rejection sampling.
 * OTPs are 6-digit numeric strings.
 */
import { randomInt } from 'node:crypto';
import { OTP_DIGITS } from '../constants.js';

/**
 * Generates a cryptographically secure 6-digit OTP.
 * Returns a zero-padded string (e.g. "042391").
 */
export function generateOtp(): string {
  const max = Math.pow(10, OTP_DIGITS);
  const otp = randomInt(0, max);
  return otp.toString().padStart(OTP_DIGITS, '0');
}

/**
 * Calculates the OTP expiry date from now.
 */
export function getOtpExpiresAt(expiryMinutes: number): Date {
  const now = new Date();
  now.setMinutes(now.getMinutes() + expiryMinutes);
  return now;
}

/**
 * Checks if an OTP has expired.
 */
export function isOtpExpired(expiresAt: Date): boolean {
  return new Date() > expiresAt;
}
