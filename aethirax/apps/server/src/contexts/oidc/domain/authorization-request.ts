/**
 * Authorization request validation (§8.4; OIDC Core 3.1.2; RFC 6749 4.1,
 * RFC 7636, RFC 8707, RFC 9207).
 *
 * Order matters for safety:
 *   1. client_id and redirect_uri are validated FIRST. If either is invalid
 *      the user sees an error page — Aethirax NEVER redirects to an
 *      unvalidated URI.
 *   2. Only then are errors returned to the (registered) redirect URI.
 */
import type { OAuthClient } from './client.js';
import { redirectUriAllowed } from './client.js';
import { isValidCodeChallenge } from './pkce.js';
import { isAccountApiScope, parseScope, SUPPORTED_SCOPES } from './scopes.js';
import { ACR_AAL1, ACR_AAL2, isSupportedAcr, type Acr } from '../../credential/domain/assurance.js';

export interface AuthorizationRequest {
  clientId: string;
  redirectUri: string;
  scopes: string[];
  state: string;
  /** Always present except for conformance-test clients (`relaxed`). */
  nonce: string | null;
  /** Always present except for conformance-test clients (`relaxed`). */
  codeChallenge: string | null;
  prompt: { none: boolean; login: boolean };
  maxAge: number | null;
  loginHint: string | null;
  /** Requested acr values we support, in preference order. */
  acrValues: Acr[];
  uiLocales: string | null;
  idTokenHint: string | null;
  resource: string | null;
}

/** Errors shown on an Aethirax error page (never redirected). */
export interface AuthorizationPageError {
  kind: 'page';
  error: 'invalid_client' | 'invalid_redirect_uri' | 'invalid_request';
  description: string;
}

/** Errors returned to the client's registered redirect URI. */
export interface AuthorizationRedirectError {
  kind: 'redirect';
  redirectUri: string;
  state: string | null;
  error: string;
  description: string;
}

export type AuthorizationValidation =
  | { ok: true; request: AuthorizationRequest; client: OAuthClient }
  | { ok: false; failure: AuthorizationPageError | AuthorizationRedirectError };

const MAX_PARAM_LENGTH = 2048;

export function validateAuthorizationRequest(
  params: URLSearchParams,
  client: OAuthClient | null,
  config: {
    accountApiResource: string | null;
    /**
     * Conformance-test clients only (OIDC_CONFORMANCE_CLIENT_IDS, never in
     * production): nonce and PKCE become optional, as in OIDC Core.
     */
    relaxedClientIds?: readonly string[];
  },
): AuthorizationValidation {
  const get = (name: string): string | null => {
    const value = params.get(name);
    return value !== null && value.length > 0 ? value : null;
  };
  for (const [name, value] of params) {
    if (value.length > MAX_PARAM_LENGTH) {
      return page('invalid_request', `The ${name} parameter is too long.`);
    }
  }
  // RFC 6749 §3.1: request parameters must not be included more than once.
  for (const name of ['client_id', 'redirect_uri']) {
    if (params.getAll(name).length > 1) return page('invalid_request', `The ${name} parameter is repeated.`);
  }

  // ---- 1. Client and redirect URI (never redirect on failure) ----
  if (!get('client_id') || !client || client.status !== 'active') {
    return page('invalid_client', 'Unknown or disabled client.');
  }
  const redirectUri = get('redirect_uri');
  if (!redirectUri || !redirectUriAllowed(client, redirectUri)) {
    return page('invalid_redirect_uri', 'The redirect_uri is not registered for this client.');
  }

  // ---- 2. Everything else is reported to the registered redirect URI ----
  const state = get('state');
  const fail = (error: string, description: string): AuthorizationValidation => ({
    ok: false,
    failure: { kind: 'redirect', redirectUri, state, error, description },
  });

  if (get('request')) return fail('request_not_supported', 'Request objects are not supported.');
  if (get('request_uri')) return fail('request_uri_not_supported', 'request_uri is not supported.');
  if (get('response_type') !== 'code') return fail('unsupported_response_type', 'Only response_type=code is supported.');
  const responseMode = get('response_mode');
  if (responseMode && responseMode !== 'query') return fail('invalid_request', 'Only response_mode=query is supported.');

  const requested = parseScope(get('scope'));
  if (!requested.includes('openid')) return fail('invalid_scope', 'The openid scope is required.');
  // OIDC Core §3.1.2.1: scope values that are not understood (or not allowed
  // for this client) are ignored; the token response states what was granted.
  const scopes = requested.filter((s) => SUPPORTED_SCOPES.includes(s) && client.allowedScopes.includes(s));

  const relaxed = config.relaxedClientIds?.includes(client.clientId) ?? false;
  if (!state) return fail('invalid_request', 'The state parameter is required.');
  const nonce = get('nonce');
  if (!nonce && !relaxed) return fail('invalid_request', 'The nonce parameter is required.');

  const codeChallenge = get('code_challenge');
  const method = get('code_challenge_method');
  if (!codeChallenge && !relaxed) return fail('invalid_request', 'PKCE is required (code_challenge).');
  if (codeChallenge) {
    if (method !== 'S256') return fail('invalid_request', 'Only code_challenge_method=S256 is supported.');
    if (!isValidCodeChallenge(codeChallenge)) return fail('invalid_request', 'Malformed code_challenge.');
  } else if (method) {
    return fail('invalid_request', 'code_challenge_method without code_challenge.');
  }

  const promptValues = parseScope(get('prompt'));
  const allowedPrompts = new Set(['none', 'login', 'consent']);
  if (promptValues.some((p) => !allowedPrompts.has(p))) return fail('invalid_request', 'Unsupported prompt value.');
  if (promptValues.includes('none') && promptValues.length > 1) return fail('invalid_request', 'prompt=none cannot be combined with other values.');

  const maxAgeRaw = get('max_age');
  let maxAge: number | null = null;
  if (maxAgeRaw !== null) {
    if (!/^\d{1,9}$/.test(maxAgeRaw)) return fail('invalid_request', 'max_age must be a non-negative integer.');
    maxAge = Number(maxAgeRaw);
  }

  // Unsupported acr values are ignored (acr_values is a voluntary request).
  const acrValues = parseScope(get('acr_values')).filter(isSupportedAcr);

  // Resource indicators (RFC 8707): exactly one audience per token.
  const resources = params.getAll('resource').filter(Boolean);
  const resource = get('resource');
  if (resources.length > 1 || (resource && resource.includes(' '))) return fail('invalid_target', 'Only one resource may be requested.');
  if (resource && !client.allowedResources.includes(resource)) return fail('invalid_target', 'The requested resource is not allowed for this client.');
  const wantsAccountApi = scopes.some(isAccountApiScope);
  if (wantsAccountApi && (!config.accountApiResource || resource !== config.accountApiResource)) {
    return fail('invalid_scope', 'Account API scopes require resource=<Account API identifier>.');
  }
  if (resource && resource === config.accountApiResource && !wantsAccountApi) {
    return fail('invalid_scope', 'The Account API resource requires Account API scopes.');
  }

  return {
    ok: true,
    client,
    request: {
      clientId: client.clientId,
      redirectUri,
      scopes,
      state,
      nonce,
      codeChallenge,
      prompt: { none: promptValues.includes('none'), login: promptValues.includes('login') },
      maxAge,
      loginHint: get('login_hint'),
      acrValues,
      uiLocales: get('ui_locales'),
      idTokenHint: get('id_token_hint'),
      resource,
    },
  };
}

/**
 * AAL2 is required when the client's default says so, or when AAL2 is the
 * only acceptable value requested (`acr_values=aal1 aal2` accepts AAL1).
 */
export function requiresAal2(request: AuthorizationRequest, client: OAuthClient): boolean {
  if (request.acrValues.length > 0) return !request.acrValues.includes(ACR_AAL1);
  return client.defaultAcr === ACR_AAL2;
}

function page(error: AuthorizationPageError['error'], description: string): AuthorizationValidation {
  return { ok: false, failure: { kind: 'page', error, description } };
}
