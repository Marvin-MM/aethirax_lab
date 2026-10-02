/**
 * Client authentication at /oauth/token, /oauth/introspect and /oauth/revoke
 * (§8.8, RFC 6749 §2.3).
 *
 * - Confidential clients: `client_secret_basic`. The presented secret is
 *   HMAC-hashed with the client-secret key (by kid) and compared in constant
 *   time against up to two active secrets (rotation). `client_secret_post` is
 *   rejected, except for the OpenID conformance clients listed in
 *   OIDC_CONFORMANCE_CLIENT_IDS (refused in production), and never together
 *   with Basic credentials.
 * - Native (public) clients: `none` — client_id in the body, no secret.
 * - `private_key_jwt` is phase 2; the method field stays extensible.
 */
import { createHmac } from 'node:crypto';
import type { OAuthClient } from '../domain/client.js';
import type { IClientRepository } from '../ports/oidc.ports.js';
import { constantTimeEquals } from '../../../shared/crypto/hash.js';
import { activeVerificationKeys, currentKey, findVerificationKey, type KeyLike } from '../../../shared/crypto/key-ring.js';

export class OAuthError extends Error {
  constructor(
    readonly error: string,
    readonly description: string,
    readonly status = 400,
    readonly headers: Record<string, string> = {},
  ) {
    super(description);
  }
}

export function invalidClient(description = 'Client authentication failed.'): OAuthError {
  return new OAuthError('invalid_client', description, 401, { 'WWW-Authenticate': 'Basic realm="aethirax", charset="UTF-8"' });
}

/** Keyed hash of a client secret: { kid, hash }. Used at creation and verification. */
export function hashClientSecret(secret: string, key: KeyLike): { kid: string; hash: string } {
  const selected = typeof key === 'string' ? { kid: 'v1', secret: key } : currentKey(key);
  return { kid: selected.kid, hash: createHmac('sha256', selected.secret).update(secret, 'utf8').digest('hex') };
}

function verifyClientSecret(secret: string, stored: { kid: string; secretHash: string }, key: KeyLike): boolean {
  const candidates = findVerificationKey(key, stored.kid);
  const keys = candidates.length > 0 ? candidates : activeVerificationKeys(key);
  return keys.some((k) => constantTimeEquals(createHmac('sha256', k.secret).update(secret, 'utf8').digest('hex'), stored.secretHash));
}

function parseBasic(header: string | null): { clientId: string; secret: string } | null {
  if (!header?.startsWith('Basic ')) return null;
  let decoded: string;
  try {
    decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8');
  } catch {
    return null;
  }
  const idx = decoded.indexOf(':');
  if (idx <= 0) return null;
  try {
    // RFC 6749 §2.3.1: both parts are application/x-www-form-urlencoded.
    return {
      clientId: decodeURIComponent(decoded.slice(0, idx).replace(/\+/g, ' ')),
      secret: decodeURIComponent(decoded.slice(idx + 1).replace(/\+/g, ' ')),
    };
  } catch {
    return null;
  }
}

export class ClientAuthenticator {
  constructor(
    private readonly clients: IClientRepository,
    private readonly secretKey: KeyLike,
    /** OIDC_CONFORMANCE_CLIENT_IDS: these clients may also use client_secret_post (never in production). */
    private readonly relaxedClientIds: readonly string[] = [],
  ) {}

  async authenticate(authorization: string | null, form: URLSearchParams, now: Date = new Date()): Promise<OAuthClient> {
    if (form.has('client_assertion')) throw invalidClient('Unsupported client authentication method.');
    const basic = parseBasic(authorization);
    if (authorization && !basic) throw invalidClient();
    // client_secret_post is refused, except for conformance-test clients.
    const postedSecret = form.get('client_secret');
    if (postedSecret !== null && (basic || !this.relaxedClientIds.includes(form.get('client_id') ?? ''))) {
      throw invalidClient('Unsupported client authentication method.');
    }

    const clientId = basic?.clientId ?? form.get('client_id');
    if (!clientId) throw invalidClient();
    if (basic && form.get('client_id') && form.get('client_id') !== basic.clientId) throw invalidClient();

    const client = await this.clients.findByClientId(clientId);
    if (!client || client.status !== 'active') throw invalidClient();

    if (client.tokenEndpointAuthMethod === 'none') {
      if (basic || postedSecret !== null) throw invalidClient('This client must not authenticate with a secret.');
      return client;
    }

    const presented = basic?.secret ?? postedSecret;
    if (presented === null) throw invalidClient('client_secret_basic authentication is required.');
    const secrets = await this.clients.activeSecrets(client.id, now);
    // Verify against every active secret so timing does not reveal which matched.
    let ok = false;
    for (const stored of secrets) {
      if (verifyClientSecret(presented, stored, this.secretKey)) ok = true;
    }
    if (!ok) throw invalidClient();
    return client;
  }
}
