/**
 * Client registration (§8.3). Clients are admin-registered only: this
 * service backs the dev seed script now and the Admin API (Phase 10).
 *
 * - client_id: random, public. client_secret: 256-bit, returned ONCE, stored
 *   only as a keyed HMAC (kid recorded for key rotation).
 * - Redirect URIs are validated at registration (https for web clients;
 *   claimed https, loopback or reverse-domain private-use schemes for native).
 * - Lifetimes default by client type (§8.7): confidential web 7 d / 30 d,
 *   native 30 d / 90 d. Access tokens: 15 min default, 5 min minimum.
 */
import { randomBytes } from 'node:crypto';
import { clientBrandingSchema, validateRedirectUriForRegistration, type ClientBranding, type OAuthClient, type OAuthClientType } from '../domain/client.js';
import { SUPPORTED_SCOPES } from '../domain/scopes.js';
import { DEFAULT_ID_TOKEN_ALG, type SigningAlg } from '../domain/signing-alg.js';
import type { ClientPatch, IClientRepository } from '../ports/oidc.ports.js';
import { hashClientSecret } from './client-authenticator.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';
import { NotFoundError, ValidationError } from '../../../shared/errors/index.js';
import { validateOutboundUrl } from '../../events/domain/ip-ranges.js';

const DAY = 24 * 60 * 60;
const LIFETIME_DEFAULTS: Record<OAuthClientType, { idle: number; absolute: number }> = {
  confidential_web: { idle: 7 * DAY, absolute: 30 * DAY },
  native: { idle: 30 * DAY, absolute: 90 * DAY },
};

export interface RegisterClientInput {
  name: string;
  type: OAuthClientType;
  redirectUris: string[];
  postLogoutRedirectUris?: string[];
  returnUrls?: string[];
  allowedScopes?: string[];
  allowedResources?: string[];
  accessTokenAudience?: string | null;
  accessTokenTtlSeconds?: number;
  refreshIdleTtlSeconds?: number;
  refreshAbsoluteTtlSeconds?: number;
  defaultAcr?: string | null;
  backchannelLogoutUri?: string | null;
  /** JWS algorithm for ID and logout tokens (default ES256). */
  idTokenSignedResponseAlg?: SigningAlg;
  branding?: Partial<ClientBranding> | null;
  /** Fixed client_id (dev seeds only); random otherwise. */
  clientId?: string;
  /** Dev only: allow http://localhost redirect URIs for web clients. */
  allowInsecureLocalhost?: boolean;
}

export class ClientRegistrationService {
  constructor(
    private readonly clients: IClientRepository,
    private readonly secretKey: KeyLike,
    private readonly options: { allowPrivateOutboundTargets: boolean } = { allowPrivateOutboundTargets: false },
  ) {}

  async register(input: RegisterClientInput): Promise<{ client: OAuthClient; clientSecret: string | null }> {
    const errors: string[] = [];
    const uriCheck = (uri: string): void => {
      const insecureLocal = input.allowInsecureLocalhost === true && /^http:\/\/localhost(:\d+)?\//.test(uri);
      const problem = insecureLocal ? null : validateRedirectUriForRegistration(input.type, uri);
      if (problem) errors.push(`${uri}: ${problem}`);
    };
    if (input.redirectUris.length === 0) errors.push('at least one redirect URI is required');
    input.redirectUris.forEach(uriCheck);
    (input.postLogoutRedirectUris ?? []).forEach(uriCheck);
    const scopes = input.allowedScopes ?? ['openid', 'profile', 'email', 'offline_access'];
    const unknownScopes = scopes.filter((s) => !SUPPORTED_SCOPES.includes(s));
    if (unknownScopes.length) errors.push(`unsupported scopes: ${unknownScopes.join(' ')}`);
    if (input.backchannelLogoutUri) {
      // §12.4: validated at registration, re-resolved at send time.
      const problem = validateOutboundUrl(input.backchannelLogoutUri, { allowPrivate: this.options.allowPrivateOutboundTargets || input.allowInsecureLocalhost === true });
      if (problem) errors.push(`backchannel_logout_uri ${problem}`);
    }
    const accessTtl = input.accessTokenTtlSeconds ?? 900;
    if (accessTtl < 300) errors.push('access token TTL must be at least 5 minutes');
    let branding: ClientBranding | null = null;
    if (input.branding) {
      const parsed = clientBrandingSchema.safeParse({ display_name: input.name, ...input.branding });
      if (parsed.success) branding = parsed.data;
      else errors.push(...parsed.error.issues.map((i) => `branding: ${i.message}`));
    }
    if (errors.length) throw new ValidationError('Invalid client registration', errors);

    const defaults = LIFETIME_DEFAULTS[input.type];
    const client = await this.clients.create({
      clientId: input.clientId ?? `cl_${randomBytes(16).toString('base64url')}`,
      name: input.name,
      type: input.type,
      tokenEndpointAuthMethod: input.type === 'native' ? 'none' : 'client_secret_basic',
      idTokenSignedResponseAlg: input.idTokenSignedResponseAlg ?? DEFAULT_ID_TOKEN_ALG,
      allowedScopes: scopes,
      allowedResources: input.allowedResources ?? [],
      accessTokenAudience: input.accessTokenAudience ?? null,
      accessTokenTtlSeconds: accessTtl,
      refreshIdleTtlSeconds: input.refreshIdleTtlSeconds ?? defaults.idle,
      refreshAbsoluteTtlSeconds: input.refreshAbsoluteTtlSeconds ?? defaults.absolute,
      requireAuthTime: false,
      defaultAcr: input.defaultAcr ?? null,
      backchannelLogoutUri: input.backchannelLogoutUri ?? null,
      backchannelLogoutSessionRequired: true,
      requireDpop: false,
      branding,
      redirectUris: input.redirectUris,
      postLogoutRedirectUris: input.postLogoutRedirectUris ?? [],
      returnUrls: input.returnUrls ?? [],
    });

    if (client.tokenEndpointAuthMethod === 'none') return { client, clientSecret: null };
    const clientSecret = randomBytes(32).toString('base64url');
    const { kid, hash } = hashClientSecret(clientSecret, this.secretKey);
    await this.clients.addSecret(client.id, { secretHash: hash, kid, expiresAt: null });
    return { client, clientSecret };
  }

  /** Admin API update (§14.6): same validation as registration for every field present. */
  async update(clientId: string, patch: ClientPatch): Promise<OAuthClient> {
    const client = await this.clients.findByClientId(clientId);
    if (!client) throw new NotFoundError('Client');
    const errors: string[] = [];
    const uriCheck = (uri: string): void => {
      const problem = validateRedirectUriForRegistration(client.type, uri);
      if (problem) errors.push(`${uri}: ${problem}`);
    };
    if (patch.redirectUris) {
      if (patch.redirectUris.length === 0) errors.push('at least one redirect URI is required');
      patch.redirectUris.forEach(uriCheck);
    }
    patch.postLogoutRedirectUris?.forEach(uriCheck);
    patch.returnUrls?.forEach((uri) => {
      if (!uri.startsWith('https://')) errors.push(`${uri}: return URLs must use https`);
    });
    const unknownScopes = (patch.allowedScopes ?? []).filter((s) => !SUPPORTED_SCOPES.includes(s));
    if (unknownScopes.length) errors.push(`unsupported scopes: ${unknownScopes.join(' ')}`);
    if (patch.backchannelLogoutUri) {
      const problem = validateOutboundUrl(patch.backchannelLogoutUri, { allowPrivate: this.options.allowPrivateOutboundTargets });
      if (problem) errors.push(`backchannel_logout_uri ${problem}`);
    }
    if (patch.accessTokenTtlSeconds !== undefined && patch.accessTokenTtlSeconds < 300) errors.push('access token TTL must be at least 5 minutes');
    let branding = patch.branding;
    if (patch.branding) {
      const parsed = clientBrandingSchema.safeParse({ ...patch.branding, display_name: patch.branding.display_name || patch.name || client.name });
      if (parsed.success) branding = parsed.data;
      else errors.push(...parsed.error.issues.map((i) => `branding: ${i.message}`));
    }
    if (errors.length) throw new ValidationError('Invalid client update', errors);
    return this.clients.update(client.id, { ...patch, ...(branding !== undefined && { branding }) });
  }

  /**
   * Secret rotation: a new secret is returned once; the previous one keeps
   * working (at most two active) so the product can roll over without
   * downtime; any older secret expires now.
   */
  async rotateSecret(clientId: string): Promise<{ client: OAuthClient; clientSecret: string }> {
    const client = await this.clients.findByClientId(clientId);
    if (!client) throw new NotFoundError('Client');
    if (client.tokenEndpointAuthMethod === 'none') throw new ValidationError('Public clients have no secret', ['public client']);
    const [previous] = await this.clients.activeSecrets(client.id, new Date());
    const clientSecret = randomBytes(32).toString('base64url');
    const { kid, hash } = hashClientSecret(clientSecret, this.secretKey);
    const newId = await this.clients.addSecret(client.id, { secretHash: hash, kid, expiresAt: null });
    await this.clients.expireSecretsExcept(client.id, [newId, ...(previous ? [previous.id] : [])], new Date());
    return { client, clientSecret };
  }

  async setStatus(clientId: string, status: 'active' | 'disabled'): Promise<OAuthClient> {
    const client = await this.clients.findByClientId(clientId);
    if (!client) throw new NotFoundError('Client');
    await this.clients.setStatus(client.id, status);
    return { ...client, status };
  }
}
