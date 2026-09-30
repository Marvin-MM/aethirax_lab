/**
 * Cloudflare Turnstile siteverify (§14.1), behind a circuit breaker. Any
 * transport failure, timeout or open circuit is `unavailable` — the caller
 * then applies stricter rate limits; it never counts as a pass.
 */
import type CircuitBreaker from 'opossum';
import { createCircuitBreaker } from '../../../infrastructure/circuit-breaker/index.js';
import type { ChallengeResult, IChallengeVerifier } from '../ports/bot-protection.port.js';

export const TURNSTILE_SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

export class TurnstileVerifier implements IChallengeVerifier {
  private readonly breaker: CircuitBreaker<[string, string], ChallengeResult>;

  constructor(options: { secretKey: string; verifyUrl?: string; timeoutMs?: number; fetchImpl?: typeof fetch }) {
    const url = options.verifyUrl ?? TURNSTILE_SITEVERIFY_URL;
    const doFetch = options.fetchImpl ?? fetch;
    this.breaker = createCircuitBreaker('turnstile', async (token: string, remoteIp: string): Promise<ChallengeResult> => {
      const res = await doFetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ secret: options.secretKey, response: token, remoteip: remoteIp }),
        signal: AbortSignal.timeout(options.timeoutMs ?? 3000),
      });
      if (!res.ok) throw new Error(`siteverify HTTP ${res.status}`);
      const body = (await res.json()) as { success?: boolean };
      return body.success === true ? 'pass' : 'fail';
    }, { failureThreshold: 5, resetTimeoutMs: 30_000, callTimeoutMs: (options.timeoutMs ?? 3000) + 500 });
  }

  async verify(token: string, remoteIp: string): Promise<ChallengeResult> {
    if (!token || token.length > 4096) return 'fail';
    try {
      return await this.breaker.fire(token, remoteIp);
    } catch {
      return 'unavailable';
    }
  }
}
