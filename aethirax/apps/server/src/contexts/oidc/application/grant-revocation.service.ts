/**
 * Revoking grants (and the refresh families under them), with OIDC
 * Back-Channel Logout (§8.11, §12.3).
 *
 * Every path that ends a grant goes through here: SSO session revocation
 * (logout, sign-out-everywhere, admin, "this wasn't me"), refresh-token
 * reuse, RP-initiated logout, Account API "revoke app", key compromise.
 *
 * For each revoked grant whose client registered a `backchannel_logout_uri`,
 * a Logout Token (JWT, typ `logout+jwt`, no `nonce`) is signed and enqueued
 * in the transactional outbox; delivery happens asynchronously and a failed
 * delivery never blocks the revocation. The grant update, the logout tokens
 * and the `grant.revoked` events commit in one unit of work (§12.1).
 */
import type { IClientRepository, IGrantRepository, ITokenSigner, RevokedGrant } from '../ports/oidc.ports.js';
import type { IOutboxEventRepository } from '../../events/ports/outbox.port.js';
import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import { encryptWithKeyRing } from '../../../shared/crypto/encryption.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';
import { AuditEventType } from '../../../shared/types/index.js';
import type { IProductEventPublisher } from '../../events/ports/product-events.port.js';
import { immediateUnitOfWork, type IUnitOfWork } from '../../platform/ports/unit-of-work.port.js';

export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
const LOGOUT_TOKEN_TTL_SECONDS = 120;

export type GrantRevocationReason =
  | 'logout'
  | 'rp_logout'
  | 'sso_session_revoked'
  | 'user_revoked_app'
  | 'refresh_token_reuse'
  | 'admin_revoked'
  | 'service_revoked'
  | 'security_lockdown'
  | 'credential_change'
  | 'account_deleted'
  | 'key_compromise'
  | 'code_replay';

export class GrantRevocationService {
  constructor(
    private readonly grants: IGrantRepository,
    private readonly clients: IClientRepository,
    private readonly signer: ITokenSigner,
    private readonly outbox: IOutboxEventRepository,
    private readonly audit: IAuditLogRepository,
    private readonly payloadKey: KeyLike,
    private readonly issuer: string,
    private readonly events?: IProductEventPublisher,
    private readonly uow: IUnitOfWork = immediateUnitOfWork,
  ) {}

  revokeGrants(grantIds: readonly string[], reason: GrantRevocationReason, now: Date = new Date()): Promise<RevokedGrant[]> {
    return this.uow.run(() => this.revokeGrantsInUnitOfWork(grantIds, reason, now));
  }

  private async revokeGrantsInUnitOfWork(grantIds: readonly string[], reason: GrantRevocationReason, now: Date): Promise<RevokedGrant[]> {
    const revoked = await this.grants.revoke(grantIds, reason, now);
    if (revoked.length === 0) return revoked;
    for (const grant of revoked) {
      void this.audit.create({
        id: crypto.randomUUID(),
        userId: grant.userId,
        eventType: AuditEventType.OAUTH_GRANT_REVOKED,
        ipAddress: 'system',
        userAgent: 'aethirax',
        actorType: 'system',
        severity: reason === 'refresh_token_reuse' || reason === 'key_compromise' ? 'critical' : 'info',
        metadata: { grantId: grant.id, reason, sessionHandle: grant.ssoSessionHandle },
      });
    }
    await this.enqueueBackchannelLogout(revoked, now);
    for (const grant of revoked) {
      // §12.2 `grant.revoked`: to the client whose grant ended.
      const client = await this.clients.findById(grant.clientInternalId);
      await this.events?.publish({
        type: 'grant.revoked',
        userId: grant.userId,
        occurredAt: now,
        audience: [grant.clientInternalId],
        data: { client_id: client?.clientId ?? null, sid: grant.ssoSessionHandle, reason },
      });
    }
    return revoked;
  }

  /** Every active grant created under the given SSO sessions (optionally one client). */
  async revokeForSessions(handles: readonly string[], reason: GrantRevocationReason, clientInternalId?: string): Promise<RevokedGrant[]> {
    const active = await this.grants.findActiveBySessions(handles, clientInternalId);
    return this.revokeGrants(active.map((g) => g.id), reason);
  }

  async revokeForUser(userId: string, reason: GrantRevocationReason, clientInternalId?: string): Promise<RevokedGrant[]> {
    const active = await this.grants.findActiveByUser(userId, clientInternalId);
    return this.revokeGrants(active.map((g) => g.id), reason);
  }

  /** Key compromise (§8.9 emergency rotation): every active grant, in batches. */
  async revokeAll(reason: GrantRevocationReason, batchSize = 500): Promise<number> {
    let total = 0;
    for (;;) {
      const batch = await this.grants.findAllActive(batchSize);
      if (batch.length === 0) return total;
      total += (await this.revokeGrants(batch.map((g) => g.id), reason)).length;
    }
  }

  /** One logout token per (client, session) pair. */
  private async enqueueBackchannelLogout(revoked: readonly RevokedGrant[], now: Date): Promise<void> {
    const seen = new Set<string>();
    for (const grant of revoked) {
      const pairKey = `${grant.clientInternalId}:${grant.ssoSessionHandle}`;
      if (seen.has(pairKey)) continue;
      seen.add(pairKey);
      const client = await this.clients.findById(grant.clientInternalId);
      if (!client?.backchannelLogoutUri) continue;

      const jti = crypto.randomUUID();
      const iat = Math.floor(now.getTime() / 1000);
      const logoutToken = await this.signer.sign({
        iss: this.issuer,
        aud: client.clientId,
        iat,
        exp: iat + LOGOUT_TOKEN_TTL_SECONDS,
        jti,
        sub: grant.userId,
        sid: grant.ssoSessionHandle,
        events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
      }, 'logout+jwt', client.idTokenSignedResponseAlg);

      await this.outbox.enqueue({
        kind: 'backchannel_logout',
        eventId: jti,
        idempotencyKey: `bcl:${client.id}:${grant.ssoSessionHandle}:${grant.id}`,
        payload: {
          clientId: client.clientId,
          uri: client.backchannelLogoutUri,
          // The logout token is a credential for the RP: encrypted at rest,
          // redacted after delivery.
          logoutTokenEncrypted: await encryptWithKeyRing(logoutToken, this.payloadKey),
          sid: grant.ssoSessionHandle,
          sub: grant.userId,
        },
      });
    }
  }
}
