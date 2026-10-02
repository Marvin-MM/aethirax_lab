/**
 * Registered OAuth clients (§8.3). Admin-registered only.
 *
 * Redirect URIs: EXACT string match. The only exception is native loopback
 * redirects (RFC 8252 §7.3): `http://127.0.0.1` / `http://[::1]` may use any
 * port. Private-use URI schemes are accepted only in reverse-domain form.
 */
import { z } from 'zod';
import type { SigningAlg } from './signing-alg.js';

export type OAuthClientType = 'confidential_web' | 'native';

export interface OAuthClient {
  id: string;
  clientId: string;
  name: string;
  type: OAuthClientType;
  status: 'active' | 'disabled';
  tokenEndpointAuthMethod: 'client_secret_basic' | 'none';
  /** JWS algorithm of this client's ID and logout tokens (OIDC Registration `id_token_signed_response_alg`). */
  idTokenSignedResponseAlg: SigningAlg;
  allowedScopes: string[];
  allowedResources: string[];
  accessTokenAudience: string | null;
  accessTokenTtlSeconds: number;
  refreshIdleTtlSeconds: number;
  refreshAbsoluteTtlSeconds: number;
  requireAuthTime: boolean;
  defaultAcr: string | null;
  backchannelLogoutUri: string | null;
  backchannelLogoutSessionRequired: boolean;
  requireDpop: boolean;
  branding: ClientBranding | null;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  returnUrls: string[];
}

/** Validated branding: plain values only, never CSS. */
export const clientBrandingSchema = z.object({
  display_name: z.string().trim().min(1).max(80),
  logo_url: z.string().url().startsWith('https://').max(2048).nullable().default(null),
  primary_color: z.string().regex(/^#[0-9a-fA-F]{6}$/).nullable().default(null),
  accent_color: z.string().regex(/^#[0-9a-fA-F]{6}$/).nullable().default(null),
}).strict();
export type ClientBranding = z.infer<typeof clientBrandingSchema>;

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);

function isLoopback(url: URL): boolean {
  return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
}

/** True when `requested` may be used as a redirect URI for `client`. */
export function redirectUriAllowed(client: OAuthClient, requested: string): boolean {
  if (client.redirectUris.includes(requested)) return true;
  if (client.type !== 'native') return false;
  let req: URL;
  try {
    req = new URL(requested);
  } catch {
    return false;
  }
  if (!isLoopback(req)) return false;
  // RFC 8252 §7.3: the port may vary; everything else must match exactly.
  return client.redirectUris.some((registered) => {
    try {
      const reg = new URL(registered);
      return isLoopback(reg) && reg.hostname === req.hostname && reg.pathname === req.pathname && reg.search === req.search && req.hash === '';
    } catch {
      return false;
    }
  });
}

/** Registration-time validation of a redirect URI (§8.3, RFC 8252). */
export function validateRedirectUriForRegistration(type: OAuthClientType, uri: string): string | null {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return 'redirect URI must be an absolute URI';
  }
  if (url.hash) return 'redirect URI must not contain a fragment';
  if (type === 'confidential_web') {
    return url.protocol === 'https:' ? null : 'web clients must use https redirect URIs';
  }
  if (url.protocol === 'https:') return null; // claimed HTTPS redirect (preferred)
  if (isLoopback(url)) return null; // loopback (RFC 8252 §7.3)
  const scheme = url.protocol.slice(0, -1);
  // Private-use scheme: reverse-domain form, e.g. com.example.app
  return /^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+$/.test(scheme) ? null : 'private-use URI schemes must be in reverse-domain form';
}

/** The `aud` for access tokens issued without a resource indicator. */
export function defaultAudience(client: OAuthClient): string {
  return client.accessTokenAudience ?? client.clientId;
}
