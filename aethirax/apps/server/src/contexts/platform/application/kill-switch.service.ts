/**
 * Kill switches (§14.5): operational off-switches for risky surfaces.
 *
 * Keys: `social:<provider>`, `password_login`, `signup`,
 * `passkey_registration`, `otp_email`, `account_api`, `client:<client_id>`,
 * `legacy_direct_auth_api`. A switch is ENGAGED when `enabled = true`
 * (the feature is off).
 *
 * Reads are cached in Redis for a few seconds so a toggle takes effect on
 * every replica almost immediately without a database read per request.
 * When the cache is unavailable the database is read directly. Every
 * toggle is audited.
 */
import type { ICacheStore, IAuditLogRepository } from '../../../ports/outbound/index.js';
import type { IKillSwitchRepository, KillSwitchRecord } from '../ports/kill-switch.port.js';
import { AuthError, ValidationError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export const KILL_SWITCH_CACHE_TTL_SECONDS = 5;
const STATIC_KEYS = [
  'password_login', 'signup', 'passkey_registration', 'otp_email', 'account_api', 'legacy_direct_auth_api',
  // §14.1: global elevated-threat switch — engaged, every protected action is challenged.
  'elevated_threat',
] as const;
const KEY_PATTERN = /^(social:[a-z0-9_-]{1,40}|client:[A-Za-z0-9_.:-]{1,128})$/;

export function isValidKillSwitchKey(key: string): boolean {
  return (STATIC_KEYS as readonly string[]).includes(key) || KEY_PATTERN.test(key);
}

export class FeatureDisabledError extends AuthError {
  constructor(message = 'This feature is temporarily unavailable.') {
    super(message, 'FEATURE_DISABLED', 503);
  }
}

export class KillSwitchService {
  constructor(
    private readonly repo: IKillSwitchRepository,
    private readonly cache: ICacheStore,
    private readonly audit: IAuditLogRepository,
  ) {}

  /** True when the switch is engaged (feature OFF). */
  async isEngaged(key: string): Promise<boolean> {
    const cacheKey = `ks:${key}`;
    try {
      const cached = await this.cache.get(cacheKey);
      if (cached !== null) return cached === '1';
    } catch {
      // Cache unavailable: fall through to the database.
    }
    const record = await this.repo.find(key);
    const engaged = record?.enabled ?? false;
    await this.cache.set(cacheKey, engaged ? '1' : '0', KILL_SWITCH_CACHE_TTL_SECONDS).catch(() => undefined);
    return engaged;
  }

  async isAvailable(key: string): Promise<boolean> {
    return !(await this.isEngaged(key));
  }

  /** Throws a clear, non-leaky 503 when the switch is engaged. */
  async assertAvailable(key: string, message?: string): Promise<void> {
    if (await this.isEngaged(key)) throw new FeatureDisabledError(message);
  }

  list(): Promise<KillSwitchRecord[]> {
    return this.repo.list();
  }

  async set(key: string, engaged: boolean, reason: string | null, actor: { id: string | null; ipAddress: string; userAgent: string }): Promise<KillSwitchRecord> {
    if (!isValidKillSwitchKey(key)) throw new ValidationError('Invalid kill switch key', [`unknown key: ${key}`]);
    const record = await this.repo.upsert(key, engaged, reason?.slice(0, 500) ?? null, actor.id);
    await this.cache.del(`ks:${key}`).catch(() => undefined);
    await this.audit.create({
      id: crypto.randomUUID(),
      userId: actor.id,
      eventType: AuditEventType.KILL_SWITCH_CHANGED,
      ipAddress: actor.ipAddress,
      userAgent: actor.userAgent,
      actorType: 'admin',
      severity: 'warning',
      metadata: { key, engaged, reason },
    });
    return record;
  }
}
