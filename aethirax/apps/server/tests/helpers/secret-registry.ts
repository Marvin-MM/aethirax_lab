/**
 * Records every raw secret the tests observe (session cookies, OTPs, tokens,
 * client secrets, recovery codes …) so scripts/scan-logs.ts can prove none
 * of them reached the captured logs (Backend Quality Gate, §16).
 */
import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const SECRET_KEYS = new Set([
  'access_token', 'refresh_token', 'id_token', 'client_secret', 'secret', 'recovery_codes', 'recoveryCodes',
  'otp', 'preAuthToken', 'signing_secret', 'logout_token', 'sessionSecret', 'qr_svg',
]);

export function registerSecret(kind: string, value: unknown): void {
  const file = process.env['AETHIRAX_SECRET_REGISTRY'];
  if (!file || typeof value !== 'string' || value.length < 6) return;
  mkdirSync(dirname(file), { recursive: true });
  appendFileSync(file, `${JSON.stringify({ kind, value })}\n`);
}

/** Walks a JSON response body and registers values under secret-bearing keys. */
export function registerSecretsIn(body: unknown, depth = 0): void {
  if (depth > 6 || body === null || typeof body !== 'object') return;
  for (const [key, value] of Object.entries(body as Record<string, unknown>)) {
    if (SECRET_KEYS.has(key)) {
      if (Array.isArray(value)) value.forEach((v) => registerSecret(key, v));
      else if (typeof value === 'string' && key !== 'qr_svg') registerSecret(key, value);
    }
    if (value && typeof value === 'object') registerSecretsIn(value, depth + 1);
  }
}
