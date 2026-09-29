/**
 * Cached per-user account state used on every session validation (HTTP
 * middleware and legacy gRPC ValidateSessionCookie): active flag plus the
 * legacy RBAC role/permissions.
 *
 * Keeps PostgreSQL off the validation hot path (§5): the state is cached in
 * Redis for a short TTL and invalidated whenever it changes through the
 * application (deactivation, role change). Role-definition edits made by
 * administrators can take up to `ttlSeconds` to propagate; revocations are
 * immediate because they also bump the session version.
 */
import type { ICacheStore } from '../../ports/outbound/index.js';
import type { RbacService } from './rbac.service.js';

export interface AccountState {
  isActive: boolean;
  roleName: string;
  permissions: string[];
}

const KEY_PREFIX = 'acct_state:';

export class AccountStateService {
  constructor(
    private readonly cache: ICacheStore,
    private readonly rbac: RbacService,
    private readonly ttlSeconds = 60,
  ) {}

  /** Null when the user does not exist. */
  async get(userId: string): Promise<AccountState | null> {
    const cached = await this.cache.get(`${KEY_PREFIX}${userId}`);
    if (cached) {
      try {
        return JSON.parse(cached) as AccountState;
      } catch {
        // Corrupt entry: fall through and rebuild it.
      }
    }

    const user = await this.rbac.getUser(userId);
    if (!user) return null;
    const resolved = await this.rbac.resolveForUser(userId);
    const state: AccountState = { isActive: user.isActive, roleName: resolved.roleName, permissions: resolved.permissions };
    await this.cache.set(`${KEY_PREFIX}${userId}`, JSON.stringify(state), this.ttlSeconds);
    return state;
  }

  async invalidate(userId: string): Promise<void> {
    await this.cache.del(`${KEY_PREFIX}${userId}`);
  }
}
