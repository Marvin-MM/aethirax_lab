/**
 * Account API use cases (§11.3): what products may show and do on behalf of
 * the signed-in user, across every product.
 *
 * Every operation is scoped to the token's subject; handles and client IDs
 * that do not belong to that user are indistinguishable from unknown ones
 * (404), so the API cannot be used to probe other accounts (BOLA).
 * Sensitive changes (password, e-mail, factors, deletion) are NOT here: the
 * hosted UI owns them (§11.4).
 */
import type { SessionService } from '../../session/application/session.service.js';
import { maskIp } from '../../session/domain/device.js';
import type { IDeviceParser } from '../../session/application/session.service.js';
import type { PasskeyService } from '../../credential/application/passkey.service.js';
import type { ISecondFactorInventory } from '../../credential/ports/second-factor-inventory.port.js';
import type { IRecoveryEmailRepository } from '../../identity/ports/recovery-email.port.js';
import type { IClientRepository, IGrantRepository, GrantRecord } from '../../oidc/ports/oidc.ports.js';
import type { OAuthClient } from '../../oidc/domain/client.js';
import type { GrantRevocationService } from '../../oidc/application/grant-revocation.service.js';
import type { IAccountActivityRepository } from '../ports/account.ports.js';
import type { IAuditLogRepository, IRecoveryCodeRepository, IUserRepository } from '../../../ports/outbound/index.js';
import { AuthError, NotFoundError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

/** Security events a user sees in their activity feed. */
export const USER_ACTIVITY_EVENT_TYPES: readonly string[] = [
  AuditEventType.LOGIN_SUCCESS, AuditEventType.LOGIN_FAILURE, AuditEventType.LOGOUT, AuditEventType.LOGOUT_ALL,
  AuditEventType.PASSWORD_CHANGED, AuditEventType.PASSWORD_RESET_COMPLETED,
  AuditEventType.EMAIL_CHANGE_REQUESTED, AuditEventType.EMAIL_CHANGE_COMPLETED, AuditEventType.EMAIL_CHANGE_REVERTED,
  AuditEventType.MFA_ACTIVATED, AuditEventType.MFA_DISABLED, AuditEventType.PASSKEY_ADDED, AuditEventType.PASSKEY_REMOVED,
  AuditEventType.RECOVERY_CODES_REGENERATED, AuditEventType.RECOVERY_CODE_USED,
  AuditEventType.RECOVERY_EMAIL_CHANGED, AuditEventType.RECOVERY_EMAIL_REMOVED,
  AuditEventType.SESSION_REVOKED, AuditEventType.ALL_SESSIONS_REVOKED, AuditEventType.STEP_UP_COMPLETED,
  AuditEventType.OAUTH_AUTHORIZATION_GRANTED, AuditEventType.OAUTH_GRANT_REVOKED, AuditEventType.OAUTH_LINKED,
  AuditEventType.SECURITY_LOCKDOWN, AuditEventType.REFRESH_TOKEN_REUSE,
  AuditEventType.RECOVERY_REQUEST_STARTED, AuditEventType.RECOVERY_REQUEST_COMPLETED, AuditEventType.RECOVERY_REQUEST_CANCELLED,
  AuditEventType.ACCOUNT_DELETION_SCHEDULED, AuditEventType.ACCOUNT_RESTORED,
];

export interface AccountCaller {
  userId: string;
  /** `sid` of the access token: the SSO session the product signed in with. */
  sid: string | null;
  /** The product calling (its client_id). */
  clientId: string;
  ipAddress: string;
  userAgent: string;
}

function clientSummary(client: OAuthClient | null): { client_id: string; name: string; logo_url: string | null } | null {
  if (!client) return null;
  return { client_id: client.clientId, name: client.branding?.display_name ?? client.name, logo_url: client.branding?.logo_url ?? null };
}

export class AccountApiService {
  constructor(
    private readonly deps: {
      users: IUserRepository;
      sessions: SessionService;
      clients: IClientRepository;
      grants: IGrantRepository;
      revocation: GrantRevocationService;
      passkeys: PasskeyService;
      inventory: ISecondFactorInventory;
      recoveryCodes: IRecoveryCodeRepository;
      recoveryEmails: IRecoveryEmailRepository;
      activity: IAccountActivityRepository;
      device: IDeviceParser;
      audit: IAuditLogRepository;
    },
  ) {}

  async me(userId: string): Promise<Record<string, unknown>> {
    const user = await this.deps.users.findById(userId);
    if (!user) throw new NotFoundError('User');
    return {
      sub: user.id,
      name: `${user.firstName} ${user.lastName}`.trim(),
      email: user.email,
      email_verified: user.emailVerified,
      avatar_url: user.avatarUrl,
      created_at: user.createdAt.toISOString(),
    };
  }

  async sessions(caller: AccountCaller): Promise<Record<string, unknown>[]> {
    const sessions = await this.deps.sessions.list(caller.userId);
    const grants = await this.deps.grants.findActiveBySessions(sessions.map((s) => s.handle));
    const clients = await this.clientsFor(grants);
    return sessions.map((s) => {
      const core = s.state.core;
      const apps = grants
        .filter((g) => g.ssoSessionHandle === s.handle)
        .map((g) => ({ ...clientSummary(clients.get(g.clientInternalId) ?? null), last_used_at: (g.lastUsedAt ?? g.createdAt).toISOString() }));
      return {
        handle: s.handle,
        is_current: s.handle === caller.sid,
        device: core.device.label,
        location: core.location ? [core.location.city, core.location.country].filter(Boolean).join(', ') || null : null,
        ip_address: maskIp(core.ipAddress),
        created_at: s.createdAt.toISOString(),
        last_active_at: s.lastSeenAt.toISOString(),
        class: s.sessionClass,
        acr: s.authentication.acr,
        apps,
      };
    });
  }

  /** Cascades to the grants under the session (back-channel logout via the session hook). */
  async revokeSession(caller: AccountCaller, handle: string): Promise<void> {
    const session = await this.deps.sessions.findByHandle(handle);
    if (!session || session.userId !== caller.userId) throw new NotFoundError('Session');
    await this.deps.sessions.revoke(handle, 'user_revoked');
    this.auditRevocation(caller, AuditEventType.SESSION_REVOKED, { sessionHandle: handle, current: handle === caller.sid });
  }

  async revokeOtherSessions(caller: AccountCaller): Promise<number> {
    const { handles } = await this.deps.sessions.revokeAll(caller.userId, 'user_revoked', caller.sid ? { exceptHandle: caller.sid } : {});
    this.auditRevocation(caller, AuditEventType.ALL_SESSIONS_REVOKED, { revokedCount: handles.length, keptHandle: caller.sid });
    return handles.length;
  }

  async apps(userId: string): Promise<Record<string, unknown>[]> {
    const grants = await this.deps.grants.findActiveByUser(userId);
    const clients = await this.clientsFor(grants);
    const byClient = new Map<string, GrantRecord[]>();
    for (const g of grants) byClient.set(g.clientInternalId, [...(byClient.get(g.clientInternalId) ?? []), g]);
    return [...byClient.entries()].flatMap(([clientInternalId, list]) => {
      const summary = clientSummary(clients.get(clientInternalId) ?? null);
      if (!summary) return [];
      const lastUsed = Math.max(...list.map((g) => (g.lastUsedAt ?? g.createdAt).getTime()));
      return [{
        ...summary,
        first_authorized_at: new Date(Math.min(...list.map((g) => g.createdAt.getTime()))).toISOString(),
        last_used_at: new Date(lastUsed).toISOString(),
        scopes: [...new Set(list.flatMap((g) => g.scopes))].sort(),
      }];
    });
  }

  async revokeApp(caller: AccountCaller, clientId: string): Promise<void> {
    if (clientId === caller.clientId) {
      throw new AuthError('An app cannot revoke itself through the Account API; sign the user out instead.', 'FORBIDDEN', 403);
    }
    const client = await this.deps.clients.findByClientId(clientId);
    if (!client) throw new NotFoundError('App');
    const revoked = await this.deps.revocation.revokeForUser(caller.userId, 'user_revoked_app', client.id);
    if (revoked.length === 0) throw new NotFoundError('App');
    this.auditRevocation(caller, AuditEventType.OAUTH_GRANT_REVOKED, { revokedClientId: clientId, grants: revoked.length });
  }

  /** Overview only: no secrets, no credential IDs. */
  async security(userId: string): Promise<Record<string, unknown>> {
    const user = await this.deps.users.findById(userId);
    if (!user) throw new NotFoundError('User');
    const [counts, passkeys, remaining, recoveryEmail] = await Promise.all([
      this.deps.inventory.count(userId),
      this.deps.passkeys.list(userId),
      this.deps.recoveryCodes.countRemaining(userId),
      this.deps.recoveryEmails.findByUserId(userId),
    ]);
    return {
      totp_enabled: counts.totp > 0,
      passkeys: { count: passkeys.length, names: passkeys.map((p) => p.deviceName) },
      recovery_codes_remaining: remaining,
      recovery_email_set: !!recoveryEmail?.email,
      password_set: user.passwordHash !== null,
      password_changed_at: user.passwordChangedAt?.toISOString() ?? null,
    };
  }

  async activity(userId: string, limit: number, cursor: string | null): Promise<{ items: Record<string, unknown>[]; next_cursor: string | null }> {
    const before = cursor ? decodeCursor(cursor) : null;
    const rows = await this.deps.activity.listForUser(userId, USER_ACTIVITY_EVENT_TYPES, limit + 1, before);
    const page = rows.slice(0, limit);
    const last = page[page.length - 1];
    return {
      items: page.map((e) => ({
        id: e.id,
        type: e.eventType,
        occurred_at: e.createdAt.toISOString(),
        ip_address: maskIp(e.ipAddress),
        device: e.userAgent && !['oidc', 'aethirax', 'system'].includes(e.userAgent) ? this.deps.device.parse(e.userAgent).label : null,
        client_id: e.clientId,
      })),
      next_cursor: rows.length > limit && last ? encodeCursor(last.createdAt, last.id) : null,
    };
  }

  // ---------------------------------------------------------------------------
  private async clientsFor(grants: readonly GrantRecord[]): Promise<Map<string, OAuthClient | null>> {
    const ids = [...new Set(grants.map((g) => g.clientInternalId))];
    const entries = await Promise.all(ids.map(async (id) => [id, await this.deps.clients.findById(id)] as const));
    return new Map(entries);
  }

  private auditRevocation(caller: AccountCaller, eventType: string, metadata: Record<string, unknown>): void {
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: caller.userId,
      eventType: eventType as never,
      ipAddress: caller.ipAddress,
      userAgent: caller.userAgent,
      metadata: { ...metadata, channel: 'account_api', clientId: caller.clientId },
    });
  }
}

function encodeCursor(createdAt: Date, id: string): string {
  return Buffer.from(`${createdAt.toISOString()}|${id}`).toString('base64url');
}

function decodeCursor(cursor: string): { createdAt: Date; id: string } | null {
  try {
    const [iso, id] = Buffer.from(cursor, 'base64url').toString('utf8').split('|');
    const createdAt = new Date(iso ?? '');
    if (!id || Number.isNaN(createdAt.getTime()) || !/^[0-9a-f-]{36}$/i.test(id)) return null;
    return { createdAt, id };
  } catch {
    return null;
  }
}
