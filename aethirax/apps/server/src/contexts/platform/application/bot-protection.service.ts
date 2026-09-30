/**
 * Adaptive bot protection (§14.1). A challenge (Cloudflare Turnstile) is
 * required only on risk signals — failures per IP or per account, request
 * velocity per IP and action, or the global `elevated_threat` switch — not
 * on every request.
 *
 * Never fails open: when Turnstile is unavailable (or not configured), a
 * challenged request passes only under a much stricter rate limit.
 */
import { createHash } from 'node:crypto';
import type { IChallengeVerifier, ProtectedAction } from '../ports/bot-protection.port.js';
import type { IFeatureGate } from '../ports/feature-gate.port.js';
import type { IAuditLogRepository, ICacheStore, IRateLimiter } from '../../../ports/outbound/index.js';
import { AuthError, RateLimitError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export interface BotProtectionConfig {
  ipFailureThreshold: number;
  accountFailureThreshold: number;
  /** Requests per IP per action per minute before a challenge is required. */
  velocityThreshold: number;
  /** Challenged requests allowed per IP per action per 10 minutes while Turnstile is unavailable. */
  fallbackMax: number;
}

export class ChallengeRequiredError extends AuthError {
  constructor() {
    super('Please complete the verification challenge and try again.', 'CHALLENGE_REQUIRED', 403);
  }
}

class ChallengeFailedError extends AuthError {
  constructor() {
    super('The verification challenge failed. Please try again.', 'CHALLENGE_FAILED', 403);
  }
}

const FAILURE_WINDOW_SECONDS = 15 * 60;
const FALLBACK_WINDOW_MS = 10 * 60 * 1000;

function accountKey(value: string): string {
  return createHash('sha256').update(value.trim().toLowerCase()).digest('hex').slice(0, 32);
}

export class BotProtectionService {
  constructor(
    private readonly deps: {
      verifier: IChallengeVerifier | null;
      cache: ICacheStore;
      rateLimiter: IRateLimiter;
      features: IFeatureGate;
      audit: IAuditLogRepository;
      config: BotProtectionConfig;
    },
  ) {}

  /** Whether the next `action` from this IP (and account) must be challenged. Does not count the request. */
  async challengeRequired(action: ProtectedAction, ip: string, account?: string | null): Promise<boolean> {
    return this.risky(action, ip, account, await this.velocity(action, ip, false));
  }

  /** Enforces the policy for one attempt; throws when the attempt may not proceed. */
  async guard(action: ProtectedAction, input: { ip: string; account?: string | null; token?: string | null }): Promise<void> {
    const velocity = await this.velocity(action, input.ip, true);
    if (!(await this.risky(action, input.ip, input.account, velocity))) return;

    if (this.deps.verifier) {
      if (!input.token) throw new ChallengeRequiredError();
      const result = await this.deps.verifier.verify(input.token, input.ip);
      if (result === 'pass') return;
      if (result === 'fail') {
        void this.deps.audit.create({
          id: crypto.randomUUID(), userId: null, eventType: AuditEventType.CHALLENGE_FAILED,
          ipAddress: input.ip, userAgent: 'bot-protection', severity: 'warning', metadata: { action },
        });
        throw new ChallengeFailedError();
      }
    }
    // Turnstile unavailable or not configured: stricter limits, never fail open.
    const fallback = await this.deps.rateLimiter.check(`bot-fallback:${action}:${input.ip}`, this.deps.config.fallbackMax, FALLBACK_WINDOW_MS);
    if (!fallback.allowed) throw new RateLimitError('Too many attempts. Please try again later.');
  }

  /** Feeds the risk signals (wrong password, invalid code …). */
  async recordFailure(action: ProtectedAction, ip: string, account?: string | null): Promise<void> {
    await this.deps.cache.incr(`risk:fail:ip:${ip}`, FAILURE_WINDOW_SECONDS).catch(() => undefined);
    if (account) await this.deps.cache.incr(`risk:fail:acct:${accountKey(account)}`, FAILURE_WINDOW_SECONDS).catch(() => undefined);
    void action;
  }

  private async risky(action: ProtectedAction, ip: string, account: string | null | undefined, velocity: number): Promise<boolean> {
    void action;
    if (!(await this.deps.features.isAvailable('elevated_threat'))) return true;
    if (velocity > this.deps.config.velocityThreshold) return true;
    const ipFailures = Number((await this.deps.cache.get(`risk:fail:ip:${ip}`)) ?? 0);
    if (ipFailures >= this.deps.config.ipFailureThreshold) return true;
    if (account) {
      const accountFailures = Number((await this.deps.cache.get(`risk:fail:acct:${accountKey(account)}`)) ?? 0);
      if (accountFailures >= this.deps.config.accountFailureThreshold) return true;
    }
    return false;
  }

  private async velocity(action: ProtectedAction, ip: string, count: boolean): Promise<number> {
    const key = `risk:vel:${action}:${ip}`;
    if (count) return this.deps.cache.incr(key, 60);
    return Number((await this.deps.cache.get(key)) ?? 0);
  }
}
