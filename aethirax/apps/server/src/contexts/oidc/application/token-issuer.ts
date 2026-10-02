/**
 * Token issuance (§8.6).
 *
 * Access tokens: JWT per RFC 9068 (`typ: at+jwt`), ES256, claims iss, sub,
 * aud (ONE audience: the client's product audience or the requested
 * resource, e.g. the Account API), client_id, exp, iat, jti, scope, sid, acr,
 * amr, auth_time. No tenant claim (D7).
 *
 * ID tokens: iss, sub, aud (client_id), exp, iat, auth_time, nonce, acr,
 * amr, sid, plus email/email_verified (email scope) and name, given_name,
 * family_name (profile scope). Signed with the client's
 * `id_token_signed_response_alg` (ES256 by default; RS256 available).
 *
 * `sub` is the stable user UUID, identical across every first-party product.
 */
import { createHash, randomBytes } from 'node:crypto';
import type { OAuthClient } from '../domain/client.js';
import { defaultAudience } from '../domain/client.js';
import { isAccountApiScope } from '../domain/scopes.js';
import type { IAccessTokenRegistry, ITokenSigner } from '../ports/oidc.ports.js';
import type { Acr, AmrValue } from '../../credential/domain/assurance.js';

export interface TokenSubject {
  userId: string;
  email: string;
  emailVerified: boolean;
  name: string;
  givenName: string;
  familyName: string;
}

export interface TokenContext {
  grantId: string;
  sid: string;
  acr: Acr;
  amr: AmrValue[];
  authTime: Date;
  scopes: string[];
}

export function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

/** at_hash/c_hash (OIDC Core 3.3.2.11): left half of SHA-256, base64url. */
function halfHash(value: string): string {
  const digest = createHash('sha256').update(value, 'ascii').digest();
  return digest.subarray(0, digest.length / 2).toString('base64url');
}

export class TokenIssuer {
  constructor(
    private readonly signer: ITokenSigner,
    private readonly registry: IAccessTokenRegistry,
    private readonly issuer: string,
    private readonly idTokenTtlSeconds: number,
    private readonly accountApiResource: string | null,
  ) {}

  /** Scopes carried by an access token for a given audience (Account API scopes only for the Account API). */
  scopesForAudience(scopes: readonly string[], audience: string): string[] {
    const accountApi = this.accountApiResource !== null && audience === this.accountApiResource;
    return scopes.filter((s) => (accountApi ? isAccountApiScope(s) || s === 'openid' : !isAccountApiScope(s)));
  }

  async accessToken(client: OAuthClient, subject: TokenSubject, ctx: TokenContext, resource: string | null, now: Date): Promise<{ token: string; expiresIn: number; scope: string; audience: string }> {
    const audience = resource ?? defaultAudience(client);
    const expiresIn = Math.max(300, client.accessTokenTtlSeconds);
    const iat = Math.floor(now.getTime() / 1000);
    const jti = crypto.randomUUID();
    const scope = this.scopesForAudience(ctx.scopes, audience).join(' ');
    const token = await this.signer.sign({
      iss: this.issuer,
      sub: subject.userId,
      aud: audience,
      client_id: client.clientId,
      iat,
      exp: iat + expiresIn,
      jti,
      scope,
      sid: ctx.sid,
      acr: ctx.acr,
      amr: ctx.amr,
      auth_time: Math.floor(ctx.authTime.getTime() / 1000),
    }, 'at+jwt');
    await this.registry.register(jti, ctx.grantId, expiresIn + 60);
    return { token, expiresIn, scope, audience };
  }

  async idToken(client: OAuthClient, subject: TokenSubject, ctx: TokenContext, options: { nonce?: string; accessToken?: string; code?: string }, now: Date): Promise<string> {
    const iat = Math.floor(now.getTime() / 1000);
    const claims: Record<string, unknown> = {
      iss: this.issuer,
      sub: subject.userId,
      aud: client.clientId,
      iat,
      exp: iat + this.idTokenTtlSeconds,
      auth_time: Math.floor(ctx.authTime.getTime() / 1000),
      acr: ctx.acr,
      amr: ctx.amr,
      sid: ctx.sid,
    };
    if (options.nonce) claims['nonce'] = options.nonce;
    if (options.accessToken) claims['at_hash'] = halfHash(options.accessToken);
    if (options.code) claims['c_hash'] = halfHash(options.code);
    Object.assign(claims, this.profileClaims(subject, ctx.scopes));
    return this.signer.sign(claims, 'JWT', client.idTokenSignedResponseAlg);
  }

  /** Claims released for the granted scopes (ID token and userinfo). */
  profileClaims(subject: TokenSubject, scopes: readonly string[]): Record<string, unknown> {
    const claims: Record<string, unknown> = {};
    if (scopes.includes('email')) {
      claims['email'] = subject.email;
      claims['email_verified'] = subject.emailVerified;
    }
    if (scopes.includes('profile')) {
      claims['name'] = subject.name;
      if (subject.givenName) claims['given_name'] = subject.givenName;
      if (subject.familyName) claims['family_name'] = subject.familyName;
    }
    return claims;
  }
}
