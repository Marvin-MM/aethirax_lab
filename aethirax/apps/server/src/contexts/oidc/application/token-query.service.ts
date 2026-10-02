/**
 * Userinfo, introspection (RFC 7662) and revocation (RFC 7009) — §8.6, §8.8.
 *
 * Every access-token check goes further than the signature: the `jti`
 * denylist, the grant behind the token (revoked grants kill their access
 * tokens immediately) and the user's status. Products use introspection for
 * high-risk operations where a 15-minute token window is unacceptable.
 *
 * Introspection reveals details only to the client the token was issued to,
 * or to the client whose audience the token targets; anyone else gets
 * `{ active: false }`.
 */
import type { OAuthClient } from '../domain/client.js';
import { defaultAudience } from '../domain/client.js';
import type { IAccessTokenRegistry, IGrantRepository, IRefreshTokenRepository, ITokenSigner } from '../ports/oidc.ports.js';
import { OAuthError } from './client-authenticator.js';
import { sha256, type TokenIssuer } from './token-issuer.js';
import { toSubject } from './token.service.js';
import type { IUserRepository } from '../../../ports/outbound/index.js';
import type { User } from '../../../domain/entities/index.js';

type Claims = Record<string, unknown>;

export class BearerError extends OAuthError {
  constructor(description = 'The access token is invalid.') {
    super('invalid_token', description, 401, { 'WWW-Authenticate': `Bearer error="invalid_token", error_description="${description}"` });
  }
}

export class TokenQueryService {
  constructor(
    private readonly deps: {
      signer: ITokenSigner;
      registry: IAccessTokenRegistry;
      grants: IGrantRepository;
      refreshTokens: IRefreshTokenRepository;
      users: IUserRepository;
      issuer: TokenIssuer;
    },
  ) {}

  /** Verifies an access token end to end; null when it is not (or no longer) valid. */
  async verifyAccessToken(token: string): Promise<{ claims: Claims; user: User } | null> {
    let claims: Claims;
    try {
      claims = await this.deps.signer.verify(token, { typ: 'at+jwt', clockToleranceSeconds: 0, algorithms: ['ES256'] });
    } catch {
      return null;
    }
    const jti = typeof claims['jti'] === 'string' ? claims['jti'] : null;
    if (!jti || (await this.deps.registry.isDenied(jti))) return null;
    const grantId = await this.deps.registry.grantOf(jti);
    const grant = grantId ? await this.deps.grants.findById(grantId) : null;
    if (!grant || grant.revokedAt) return null;
    const user = await this.deps.users.findById(String(claims['sub']));
    if (!user || !user.isActive || user.status !== 'active' || user.id !== grant.userId) return null;
    return { claims, user };
  }

  async userinfo(authorization: string | null): Promise<Claims> {
    const token = authorization?.startsWith('Bearer ') ? authorization.slice(7).trim() : null;
    if (!token) {
      throw new OAuthError('invalid_request', 'Bearer token required.', 401, { 'WWW-Authenticate': 'Bearer' });
    }
    const verified = await this.verifyAccessToken(token);
    if (!verified) throw new BearerError();
    const scopes = String(verified.claims['scope'] ?? '').split(' ').filter(Boolean);
    if (!scopes.includes('openid')) {
      throw new OAuthError('insufficient_scope', 'The openid scope is required.', 403, { 'WWW-Authenticate': 'Bearer error="insufficient_scope", scope="openid"' });
    }
    return { sub: verified.user.id, ...this.deps.issuer.profileClaims(toSubject(verified.user), scopes) };
  }

  async introspect(client: OAuthClient, token: string | null, hint: string | null, now: Date = new Date()): Promise<Claims> {
    if (!token) throw new OAuthError('invalid_request', 'token is required.');
    const inactive = { active: false };

    if (hint !== 'refresh_token') {
      const verified = await this.verifyAccessToken(token);
      if (verified) {
        const { claims } = verified;
        const owner = claims['client_id'] === client.clientId || claims['aud'] === defaultAudience(client);
        if (!owner) return inactive;
        return {
          active: true,
          token_type: 'Bearer',
          iss: claims['iss'],
          sub: claims['sub'],
          aud: claims['aud'],
          client_id: claims['client_id'],
          scope: claims['scope'],
          exp: claims['exp'],
          iat: claims['iat'],
          jti: claims['jti'],
          sid: claims['sid'],
          acr: claims['acr'],
          amr: claims['amr'],
          auth_time: claims['auth_time'],
        };
      }
    }

    const found = await this.deps.refreshTokens.findByHash(sha256(token));
    if (!found || found.grant.clientInternalId !== client.id) return inactive;
    const { token: rt, grant } = found;
    if (rt.revokedAt || rt.usedAt || grant.revokedAt || rt.idleExpiresAt <= now || rt.absoluteExpiresAt <= now) return inactive;
    const user = await this.deps.users.findById(grant.userId);
    if (!user || !user.isActive || user.status !== 'active' || user.credentialResetRequired) return inactive;
    return {
      active: true,
      token_type: 'refresh_token',
      client_id: client.clientId,
      sub: grant.userId,
      scope: grant.scopes.join(' '),
      exp: Math.floor(Math.min(rt.idleExpiresAt.getTime(), rt.absoluteExpiresAt.getTime()) / 1000),
      iat: Math.floor(rt.issuedAt.getTime() / 1000),
      sid: grant.ssoSessionHandle,
    };
  }

  /**
   * RFC 7009: always succeeds from the caller's point of view (unknown or
   * foreign tokens are ignored). A refresh token revokes its family; an
   * access token is denylisted until it expires.
   */
  async revoke(client: OAuthClient, token: string | null, hint: string | null, now: Date = new Date()): Promise<void> {
    if (!token) throw new OAuthError('invalid_request', 'token is required.');

    if (hint !== 'access_token') {
      const found = await this.deps.refreshTokens.findByHash(sha256(token));
      if (found) {
        if (found.grant.clientInternalId === client.id) await this.deps.refreshTokens.revokeFamily(found.token.familyId, now);
        return;
      }
    }

    let claims: Claims;
    try {
      claims = await this.deps.signer.verify(token, { typ: 'at+jwt' });
    } catch {
      return;
    }
    if (claims['client_id'] !== client.clientId || typeof claims['jti'] !== 'string') return;
    const remaining = Number(claims['exp']) - Math.floor(now.getTime() / 1000);
    if (remaining > 0) await this.deps.registry.deny(claims['jti'], remaining + 60);
  }
}
