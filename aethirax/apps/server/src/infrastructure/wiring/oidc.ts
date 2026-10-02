/**
 * OIDC provider wiring (§8). Kept out of container.ts so the composition
 * root stays readable; manual constructor injection only.
 */
import type Redis from 'ioredis';
import type { Env } from '../config/env.js';
import type { PrismaClientType } from '../../adapters/outbound/persistence/prisma-client.js';
import type { BreakerExec } from '../../adapters/outbound/cache/redis-breaker.js';
import { withBreaker } from '../../adapters/outbound/cache/redis-breaker.js';
import { currentKey, resolveKeyRing, type KeyLike } from '../../shared/crypto/key-ring.js';
import type { IAuditLogRepository, IUserRepository } from '../../ports/outbound/index.js';
import type { SessionRevocationReason, SessionService } from '../../contexts/session/application/session.service.js';
import type { InteractionService } from '../../contexts/oidc/application/interaction.service.js';
import type { SignInFlow } from '../../contexts/oidc/application/sign-in-flow.js';
import type { ISecurityNotifier } from '../../contexts/notification/ports/security-notifier.port.js';
import type { IClientRepository, IGrantRepository } from '../../contexts/oidc/ports/oidc.ports.js';
import { CachingClientRepository } from '../../contexts/oidc/adapters/persistence/caching-client.repository.js';
import {
  PrismaClientRepository,
  PrismaGrantRepository,
  PrismaRefreshTokenRepository,
  PrismaSigningKeyRepository,
} from '../../contexts/oidc/adapters/persistence/prisma-oidc.repositories.js';
import { RedisAccessTokenRegistry, RedisAuthorizationCodeStore, RedisRefreshGraceCache } from '../../contexts/oidc/adapters/persistence/redis-oidc.stores.js';
import { LocalKeyEncryption } from '../../contexts/oidc/adapters/security/local-key-encryption.js';
import { PrismaOutboxEventRepository } from '../../contexts/events/adapters/persistence/prisma-outbox-event.repository.js';
import { SigningKeyService } from '../../contexts/oidc/application/signing-key.service.js';
import { ClientAuthenticator } from '../../contexts/oidc/application/client-authenticator.js';
import { GrantRevocationService, type GrantRevocationReason } from '../../contexts/oidc/application/grant-revocation.service.js';
import { TokenIssuer } from '../../contexts/oidc/application/token-issuer.js';
import { AuthorizationService } from '../../contexts/oidc/application/authorization.service.js';
import { TokenService } from '../../contexts/oidc/application/token.service.js';
import { TokenQueryService } from '../../contexts/oidc/application/token-query.service.js';
import { LogoutService } from '../../contexts/oidc/application/logout.service.js';
import { ClientRegistrationService } from '../../contexts/oidc/application/client-registration.service.js';
import { logger } from '../logger.js';
import { AuditEventType } from '../../shared/types/index.js';
import type { IProductEventPublisher } from '../../contexts/events/ports/product-events.port.js';
import type { IFeatureGate } from '../../contexts/platform/ports/feature-gate.port.js';
import type { IUnitOfWork } from '../../contexts/platform/ports/unit-of-work.port.js';

export interface OidcServices {
  issuer: string;
  clients: IClientRepository;
  grants: IGrantRepository;
  signingKeys: SigningKeyService;
  authenticator: ClientAuthenticator;
  revocation: GrantRevocationService;
  tokenIssuer: TokenIssuer;
  authorization: AuthorizationService;
  tokens: TokenService;
  queries: TokenQueryService;
  logout: LogoutService;
  registration: ClientRegistrationService;
  clientSecretKey: KeyLike;
}

/** How an SSO session revocation is recorded on the grants it cascades to. */
function grantReasonFor(reason: SessionRevocationReason): GrantRevocationReason {
  switch (reason) {
    case 'logout': return 'logout';
    case 'admin_revoked': return 'admin_revoked';
    case 'service_revoked': return 'service_revoked';
    case 'credential_change': return 'credential_change';
    case 'security_lockdown': return 'security_lockdown';
    default: return 'sso_session_revoked';
  }
}

export function wireOidc(params: {
  env: Env;
  prisma: PrismaClientType;
  redis: Redis;
  redisExec: BreakerExec;
  users: IUserRepository;
  audit: IAuditLogRepository;
  notifier: ISecurityNotifier;
  sessions: SessionService;
  interactions: InteractionService;
  signIn: SignInFlow;
  outboxPayloadKey: KeyLike;
  events: IProductEventPublisher;
  allowPrivateOutboundTargets: boolean;
  features: IFeatureGate;
  uow: IUnitOfWork;
}): OidcServices {
  const { env, prisma, redis, redisExec, users, audit, notifier, sessions, interactions, signIn } = params;
  const issuer = env.PUBLIC_ORIGIN;
  const accountApiResource = env.ACCOUNT_API_RESOURCE ?? null;

  // Every token request authenticates its client: registrations are cached briefly (§14.8).
  const clients = new CachingClientRepository(new PrismaClientRepository(prisma));
  const grants = new PrismaGrantRepository(prisma);
  const refreshTokens = new PrismaRefreshTokenRepository(prisma);
  const codes = withBreaker(new RedisAuthorizationCodeStore(redis), redisExec);
  const registry = withBreaker(new RedisAccessTokenRegistry(redis), redisExec);
  const graceCache = withBreaker(new RedisRefreshGraceCache(redis, params.outboxPayloadKey), redisExec);

  const kekRing = resolveKeyRing({
    ringJson: env.SIGNING_KEY_ENCRYPTION_KEY_RING,
    currentSecret: env.SIGNING_KEY_ENCRYPTION_KEY,
    currentKid: env.SIGNING_KEY_ENCRYPTION_KEY_ID,
  });
  const signingKeys = new SigningKeyService(
    new PrismaSigningKeyRepository(prisma),
    new LocalKeyEncryption(kekRing, currentKey(kekRing).kid),
    issuer,
    Math.max(env.ACCESS_TOKEN_DEFAULT_TTL, env.ID_TOKEN_TTL, 3600),
    env.SIGNING_KEY_RETIRE_MARGIN_SECONDS,
  );
  const clientSecretKey = resolveKeyRing({ ringJson: env.CLIENT_SECRET_HMAC_KEY_RING, currentSecret: env.CLIENT_SECRET_HMAC_KEY });
  // Conformance testing only (refused in production by the env schema).
  const relaxedClientIds = env.OIDC_CONFORMANCE_CLIENT_IDS.split(',').map((s) => s.trim()).filter(Boolean);
  const authenticator = new ClientAuthenticator(clients, clientSecretKey, relaxedClientIds);
  const revocation = new GrantRevocationService(grants, clients, signingKeys, new PrismaOutboxEventRepository(prisma), audit, params.outboxPayloadKey, issuer, params.events, params.uow);
  const tokenIssuer = new TokenIssuer(signingKeys, registry, issuer, env.ID_TOKEN_TTL, accountApiResource);

  const authorization = new AuthorizationService({
    clients, users, sessions, interactions, signIn, grants, codes, signer: signingKeys, notifier, audit,
    features: params.features,
    config: {
      issuer,
      accountApiResource,
      relaxedClientIds,
      codeTtlSeconds: env.AUTHORIZATION_CODE_TTL_SECONDS,
      interactionTtlSeconds: env.INTERACTION_TTL_SECONDS,
      interactionUrl: (state) => `${env.PUBLIC_ORIGIN}/login?interaction=${encodeURIComponent(state.id)}`,
    },
  });
  signIn.setAuthorizationCompletion({
    complete: (state, handle) => authorization.completeInteraction(state, handle),
    errorRedirect: (state, error, description) => authorization.errorRedirectFor(state, error, description),
  });

  const tokens = new TokenService({
    clients, users, grants, refreshTokens, codes, graceCache, issuer: tokenIssuer, revocation, notifier, audit,
    config: {
      refreshGraceSeconds: env.REFRESH_GRACE_SECONDS,
      redeemedCodeMemorySeconds: 3600,
      graceWaitMs: 1000,
    },
  });
  const queries = new TokenQueryService({ signer: signingKeys, registry, grants, refreshTokens, users, issuer: tokenIssuer });
  const logout = new LogoutService({
    clients, signer: signingKeys, sessions, interactions, revocation, audit,
    config: { publicOrigin: env.PUBLIC_ORIGIN, interactionTtlSeconds: env.INTERACTION_TTL_SECONDS },
  });

  // §8.7: revoking an SSO session revokes every grant created under it
  // (RP-initiated logout chooses its own scope, see LogoutService).
  sessions.setHooks({
    onSessionsRevoked: async (userId, handles, reason) => {
      // The sessions already ended in Redis (which no database transaction
      // can include). Everything that follows from it — `session.revoked`
      // events (§12.2, audience: every client with a grant for the user),
      // the grant cascade and its back-channel logout tokens — commits as
      // one unit of work.
      try {
        await params.uow.run(async () => {
          for (const handle of handles) {
            await params.events.publish({ type: 'session.revoked', userId, occurredAt: new Date(), data: { sid: handle, reason } });
          }
          if (reason !== 'rp_logout') await revocation.revokeForSessions(handles, grantReasonFor(reason));
        });
      } catch (err) {
        // The sessions are already gone; the grants must not silently survive.
        logger.error({ err, userId, handles, reason }, '[OIDC] grant cascade after session revocation failed');
        void audit.create({
          id: crypto.randomUUID(),
          userId,
          eventType: AuditEventType.OAUTH_GRANT_REVOKED,
          ipAddress: 'system',
          userAgent: 'aethirax',
          actorType: 'system',
          severity: 'critical',
          metadata: { cascadeFailed: true, handles, reason },
        });
      }
    },
  });

  const registration = new ClientRegistrationService(clients, clientSecretKey, { allowPrivateOutboundTargets: params.allowPrivateOutboundTargets });

  return { issuer, clients, grants, signingKeys, authenticator, revocation, tokenIssuer, authorization, tokens, queries, logout, registration, clientSecretKey };
}
