/**
 * Token endpoint (§8.5–§8.7): `authorization_code` and `refresh_token`.
 *
 * Authorization code:
 *   - single use (GETDEL); a replayed code revokes the grant it produced;
 *   - bound to client, redirect_uri (exact) and PKCE (S256).
 *
 * Refresh token (the crown jewels):
 *   - rotated on every use under a row lock (`FOR UPDATE`);
 *   - presented again within the grace window (10 s) → the SAME successor
 *     response, replayed from an encrypted cache; nothing new is minted;
 *   - grace window but the successor response is not available (the first
 *     request is still being answered, or failed) → wait up to ~1 s, then
 *     `invalid_grant` WITHOUT revoking (a legitimate race must not kill the
 *     family);
 *   - presented after the grace window → family and grant revoked, critical
 *     audit event, user notified, back-channel logout;
 *   - re-checks the user: active, not scheduled for deletion, no forced
 *     credential reset.
 */
import type { OAuthClient } from '../domain/client.js';
import { verifyPkce } from '../domain/pkce.js';
import { parseScope } from '../domain/scopes.js';
import type {
  GrantRecord,
  IAuthorizationCodeStore,
  IClientRepository,
  IGrantRepository,
  IRefreshGraceCache,
  IRefreshTokenRepository,
} from '../ports/oidc.ports.js';
import { OAuthError } from './client-authenticator.js';
import type { GrantRevocationService } from './grant-revocation.service.js';
import { randomToken, sha256, type TokenContext, type TokenIssuer, type TokenSubject } from './token-issuer.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import type { IAuditLogRepository, IUserRepository } from '../../../ports/outbound/index.js';
import type { User } from '../../../domain/entities/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export interface TokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  scope: string;
  id_token?: string;
  refresh_token?: string;
}

export interface TokenServiceConfig {
  refreshGraceSeconds: number;
  /** How long a redeemed code is remembered for replay detection. */
  redeemedCodeMemorySeconds: number;
  /** Total wait for a concurrent rotation's response inside the grace window. */
  graceWaitMs: number;
}

const invalidGrant = (description = 'The grant is invalid, expired or revoked.'): OAuthError => new OAuthError('invalid_grant', description);

export class TokenService {
  constructor(
    private readonly deps: {
      clients: IClientRepository;
      users: IUserRepository;
      grants: IGrantRepository;
      refreshTokens: IRefreshTokenRepository;
      codes: IAuthorizationCodeStore;
      graceCache: IRefreshGraceCache;
      issuer: TokenIssuer;
      revocation: GrantRevocationService;
      notifier: ISecurityNotifier;
      audit: IAuditLogRepository;
      config: TokenServiceConfig;
    },
  ) {}

  /** Token request for a client the endpoint already authenticated (ClientAuthenticator). */
  async handle(client: OAuthClient, form: URLSearchParams, now: Date = new Date()): Promise<TokenResponse> {
    const grantType = form.get('grant_type');
    if (grantType === 'authorization_code') return this.redeemCode(client, form, now);
    if (grantType === 'refresh_token') return this.refresh(client, form, now);
    throw new OAuthError('unsupported_grant_type', 'Only authorization_code and refresh_token are supported.');
  }

  // ---------------------------------------------------------------------------
  // authorization_code
  // ---------------------------------------------------------------------------
  private async redeemCode(client: OAuthClient, form: URLSearchParams, now: Date): Promise<TokenResponse> {
    const code = form.get('code');
    const redirectUri = form.get('redirect_uri');
    if (!code || !redirectUri) throw new OAuthError('invalid_request', 'code and redirect_uri are required.');
    const codeHash = sha256(code);

    const data = await this.deps.codes.consume(codeHash);
    if (!data) {
      const replayedGrant = await this.deps.codes.redeemedGrant(codeHash);
      if (replayedGrant) {
        // §8.5: reuse of a code revokes every token issued from it.
        const revoked = await this.deps.revocation.revokeGrants([replayedGrant], 'code_replay', now);
        void this.deps.audit.create({
          id: crypto.randomUUID(),
          userId: revoked[0]?.userId ?? null,
          eventType: AuditEventType.OAUTH_CODE_REPLAY,
          ipAddress: 'oidc',
          userAgent: 'oidc',
          actorType: 'system',
          severity: 'warning',
          metadata: { clientId: client.clientId, grantId: replayedGrant },
        });
      }
      throw invalidGrant();
    }

    // The code is burnt either way; every binding must match.
    if (data.clientId !== client.clientId || data.redirectUri !== redirectUri || !verifyPkce(form.get('code_verifier'), data.codeChallenge)) {
      await this.deps.revocation.revokeGrants([data.grantId], 'code_replay', now);
      throw invalidGrant();
    }
    await this.deps.codes.markRedeemed(codeHash, data.grantId, this.deps.config.redeemedCodeMemorySeconds);

    const grant = await this.deps.grants.findById(data.grantId);
    if (!grant || grant.revokedAt) throw invalidGrant();
    const user = await this.activeUser(grant.userId);

    const ctx: TokenContext = {
      grantId: grant.id,
      sid: data.sid,
      acr: data.acr,
      amr: data.amr,
      authTime: new Date(data.authTime),
      scopes: data.scopes,
    };
    const response = await this.mint(client, user, ctx, data.resource, now, data.nonce ? { nonce: data.nonce } : {});
    if (data.scopes.includes('offline_access')) {
      const refresh = randomToken();
      await this.deps.refreshTokens.issue({
        grantId: grant.id,
        tokenHash: sha256(refresh),
        idleExpiresAt: new Date(now.getTime() + Math.min(client.refreshIdleTtlSeconds, client.refreshAbsoluteTtlSeconds) * 1000),
        absoluteExpiresAt: new Date(now.getTime() + client.refreshAbsoluteTtlSeconds * 1000),
      });
      response.refresh_token = refresh;
    }
    await this.deps.grants.touch(grant.id, now);
    this.auditIssued(user.id, client, grant.id, 'authorization_code');
    return response;
  }

  // ---------------------------------------------------------------------------
  // refresh_token
  // ---------------------------------------------------------------------------
  private async refresh(client: OAuthClient, form: URLSearchParams, now: Date): Promise<TokenResponse> {
    const presented = form.get('refresh_token');
    if (!presented) throw new OAuthError('invalid_request', 'refresh_token is required.');
    const tokenHash = sha256(presented);

    // A narrowed scope or resource is validated before anything rotates (a
    // refused request must not cost the client its token). The rotation
    // itself checks the client binding and the user's state.
    if (form.has('scope') || form.has('resource')) {
      const found = await this.deps.refreshTokens.findByHash(tokenHash);
      if (!found || found.grant.clientInternalId !== client.id) throw invalidGrant();
      this.narrow(found.grant, form);
    }

    const successor = randomToken();
    const rotation = await this.deps.refreshTokens.rotate({
      tokenHash,
      successorHash: sha256(successor),
      now,
      graceMs: this.deps.config.refreshGraceSeconds * 1000,
      idleTtlSeconds: client.refreshIdleTtlSeconds,
      clientInternalId: client.id,
    });

    switch (rotation.kind) {
      case 'invalid':
        throw invalidGrant();

      case 'grace': {
        const cached = await this.awaitGraceResponse(tokenHash);
        void this.deps.audit.create({
          id: crypto.randomUUID(),
          userId: rotation.grant.userId,
          eventType: AuditEventType.REFRESH_TOKEN_GRACE_REPLAY,
          ipAddress: 'oidc',
          userAgent: 'oidc',
          actorType: 'system',
          severity: 'info',
          metadata: { clientId: client.clientId, grantId: rotation.grant.id, familyId: rotation.previous.familyId, served: cached !== null },
        });
        if (!cached) throw invalidGrant();
        return JSON.parse(cached) as TokenResponse;
      }

      case 'reuse': {
        await this.deps.revocation.revokeGrants([rotation.grant.id], 'refresh_token_reuse', now);
        const user = await this.activeUser(rotation.grant.userId);
        const eventId = crypto.randomUUID();
        void this.deps.audit.create({
          id: eventId,
          userId: user.id,
          eventType: AuditEventType.REFRESH_TOKEN_REUSE,
          ipAddress: 'oidc',
          userAgent: 'oidc',
          actorType: 'system',
          severity: 'critical',
          metadata: { clientId: client.clientId, grantId: rotation.grant.id, familyId: rotation.previous.familyId },
        });
        await this.deps.notifier.notify({
          type: 'refresh_token_reuse',
          userId: user.id,
          recipients: [user.email],
          occurredAt: now,
          eventId,
          details: { clientName: client.branding?.display_name ?? client.name },
        });
        throw invalidGrant();
      }

      case 'rotated': {
        const grant = rotation.grant;
        const user = await this.activeUser(grant.userId);
        const { scopes, resource } = this.narrow(grant, form);
        const ctx: TokenContext = { grantId: grant.id, sid: grant.ssoSessionHandle, acr: grant.acr, amr: grant.amr, authTime: grant.authTime, scopes };
        // No nonce on refresh (OIDC Core §12.2).
        const response = await this.mint(client, user, ctx, resource, now, {});
        response.refresh_token = successor;
        // Parallel presentations of the same token get exactly this response.
        await this.deps.graceCache.put(tokenHash, JSON.stringify(response), this.deps.config.refreshGraceSeconds);
        // Routine rotations are not audited: oauth_refresh_tokens records every
        // rotation (issued_at / used_at / parent), and reuse and grace replays
        // are audited above. One audit row per rotation would put the hottest
        // endpoint behind the audit hash-chain lock (§14.4).
        return response;
      }
    }
  }

  // ---------------------------------------------------------------------------
  private async mint(client: OAuthClient, user: User, ctx: TokenContext, resource: string | null, now: Date, idOptions: { nonce?: string }): Promise<TokenResponse> {
    const subject = toSubject(user);
    const access = await this.deps.issuer.accessToken(client, subject, ctx, resource, now);
    const response: TokenResponse = { access_token: access.token, token_type: 'Bearer', expires_in: access.expiresIn, scope: ctx.scopes.join(' ') };
    if (ctx.scopes.includes('openid')) {
      response.id_token = await this.deps.issuer.idToken(client, subject, ctx, { ...idOptions, accessToken: access.token }, now);
    }
    return response;
  }

  /** A refresh may narrow the granted scopes and pick one of the granted resources. */
  private narrow(grant: GrantRecord, form: URLSearchParams): { scopes: string[]; resource: string | null } {
    let scopes = grant.scopes;
    const requested = form.get('scope');
    if (requested !== null) {
      const asked = parseScope(requested);
      if (asked.some((s) => !grant.scopes.includes(s))) throw new OAuthError('invalid_scope', 'Requested scope exceeds the grant.');
      scopes = asked;
    }
    const resource = form.get('resource');
    if (resource !== null && !grant.resources.includes(resource)) throw new OAuthError('invalid_target', 'Resource not granted.');
    return { scopes, resource: resource ?? grant.resources[0] ?? null };
  }

  private async activeUser(userId: string): Promise<User> {
    const user = await this.deps.users.findById(userId);
    if (!user || !user.isActive || user.status !== 'active' || user.credentialResetRequired) throw invalidGrant();
    return user;
  }

  private async awaitGraceResponse(tokenHash: string): Promise<string | null> {
    const deadline = Date.now() + this.deps.config.graceWaitMs;
    for (;;) {
      const cached = await this.deps.graceCache.get(tokenHash);
      if (cached || Date.now() >= deadline) return cached;
      await Bun.sleep(50);
    }
  }

  private auditIssued(userId: string, client: OAuthClient, grantId: string, grantType: string): void {
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.OAUTH_TOKEN_ISSUED,
      ipAddress: 'oidc',
      userAgent: 'oidc',
      metadata: { clientId: client.clientId, grantId, grantType },
    });
  }
}

export function toSubject(user: User): TokenSubject {
  return {
    userId: user.id,
    email: user.email,
    emailVerified: user.emailVerified,
    name: `${user.firstName} ${user.lastName}`.trim(),
    givenName: user.firstName.trim(),
    familyName: user.lastName.trim(),
  };
}
