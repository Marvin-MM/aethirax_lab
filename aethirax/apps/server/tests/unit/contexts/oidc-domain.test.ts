import { describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { verifyPkce, isValidCodeChallenge } from '../../../src/contexts/oidc/domain/pkce.js';
import { redirectUriAllowed, validateRedirectUriForRegistration, type OAuthClient } from '../../../src/contexts/oidc/domain/client.js';
import { requiresAal2, validateAuthorizationRequest } from '../../../src/contexts/oidc/domain/authorization-request.js';
import { hashClientSecret } from '../../../src/contexts/oidc/application/client-authenticator.js';

const client = (overrides: Partial<OAuthClient> = {}): OAuthClient => ({
  id: 'internal-1',
  clientId: 'web-1',
  name: 'Web',
  type: 'confidential_web',
  status: 'active',
  tokenEndpointAuthMethod: 'client_secret_basic',
  idTokenSignedResponseAlg: 'ES256',
  allowedScopes: ['openid', 'profile', 'email', 'offline_access', 'account:profile.read'],
  allowedResources: ['https://account.example.test/api'],
  accessTokenAudience: null,
  accessTokenTtlSeconds: 900,
  refreshIdleTtlSeconds: 604800,
  refreshAbsoluteTtlSeconds: 2592000,
  requireAuthTime: false,
  defaultAcr: null,
  backchannelLogoutUri: null,
  backchannelLogoutSessionRequired: true,
  requireDpop: false,
  branding: null,
  redirectUris: ['https://app.example.test/callback'],
  postLogoutRedirectUris: [],
  returnUrls: [],
  ...overrides,
});

const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const challenge = createHash('sha256').update(verifier).digest('base64url');

function params(overrides: Record<string, string | null> = {}): URLSearchParams {
  const base: Record<string, string | null> = {
    response_type: 'code',
    client_id: 'web-1',
    redirect_uri: 'https://app.example.test/callback',
    scope: 'openid email',
    state: 's',
    nonce: 'n',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    ...overrides,
  };
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(base)) if (v !== null) p.set(k, v);
  return p;
}

const config = { accountApiResource: 'https://account.example.test/api' };

describe('PKCE (S256 only)', () => {
  test('RFC 7636 appendix B vector verifies', () => {
    expect(challenge).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    expect(verifyPkce(verifier, challenge)).toBe(true);
  });
  test('no challenge at authorization (conformance clients): a verifier must not appear either', () => {
    expect(verifyPkce(null, null)).toBe(true);
    expect(verifyPkce(verifier, null)).toBe(false);
  });
  test('wrong, short or missing verifiers fail', () => {
    expect(verifyPkce(`${verifier}x`, challenge)).toBe(false);
    expect(verifyPkce('short', challenge)).toBe(false);
    expect(verifyPkce(null, challenge)).toBe(false);
    expect(isValidCodeChallenge('abc')).toBe(false);
  });
});

describe('redirect URIs (§8.3)', () => {
  test('web clients: exact string match only', () => {
    const c = client();
    expect(redirectUriAllowed(c, 'https://app.example.test/callback')).toBe(true);
    expect(redirectUriAllowed(c, 'https://app.example.test/callback/')).toBe(false);
    expect(redirectUriAllowed(c, 'https://app.example.test/callback?x=1')).toBe(false);
    expect(redirectUriAllowed(c, 'https://APP.example.test/callback')).toBe(false);
  });
  test('native clients: loopback port may vary, nothing else', () => {
    const c = client({ type: 'native', redirectUris: ['http://127.0.0.1/cb', 'http://[::1]/cb'] });
    expect(redirectUriAllowed(c, 'http://127.0.0.1:61000/cb')).toBe(true);
    expect(redirectUriAllowed(c, 'http://[::1]:61000/cb')).toBe(true);
    expect(redirectUriAllowed(c, 'http://127.0.0.1:61000/other')).toBe(false);
    expect(redirectUriAllowed(c, 'http://localhost:61000/cb')).toBe(false);
  });
  test('registration rules', () => {
    expect(validateRedirectUriForRegistration('confidential_web', 'http://app.example.test/cb')).not.toBeNull();
    expect(validateRedirectUriForRegistration('confidential_web', 'https://app.example.test/cb#x')).not.toBeNull();
    expect(validateRedirectUriForRegistration('native', 'com.example.app:/cb')).toBeNull();
    expect(validateRedirectUriForRegistration('native', 'myapp:/cb')).not.toBeNull();
    expect(validateRedirectUriForRegistration('native', 'http://127.0.0.1/cb')).toBeNull();
  });
});

describe('authorization request validation (§8.4)', () => {
  test('a valid request passes', () => {
    const result = validateAuthorizationRequest(params(), client(), config);
    expect(result.ok).toBe(true);
  });
  test('unknown client and bad redirect_uri render a page (never redirect)', () => {
    const noClient = validateAuthorizationRequest(params(), null, config);
    expect(!noClient.ok && noClient.failure.kind).toBe('page');
    const badRedirect = validateAuthorizationRequest(params({ redirect_uri: 'https://evil.example.test/' }), client(), config);
    expect(!badRedirect.ok && badRedirect.failure.kind).toBe('page');
    const disabled = validateAuthorizationRequest(params(), client({ status: 'disabled' }), config);
    expect(!disabled.ok && disabled.failure.kind).toBe('page');
  });
  test.each([
    ['missing state', { state: null }, 'invalid_request'],
    ['missing nonce', { nonce: null }, 'invalid_request'],
    ['plain PKCE', { code_challenge_method: 'plain' }, 'invalid_request'],
    ['missing PKCE', { code_challenge: null }, 'invalid_request'],
    ['implicit flow', { response_type: 'token' }, 'unsupported_response_type'],
    ['form_post', { response_mode: 'form_post' }, 'invalid_request'],
    ['no openid', { scope: 'email' }, 'invalid_scope'],
    ['request object', { request: 'eyJ' }, 'request_not_supported'],
    ['bad prompt', { prompt: 'select_account' }, 'invalid_request'],
    ['account scope without resource', { scope: 'openid account:profile.read' }, 'invalid_scope'],
    ['unknown resource', { resource: 'https://other.example.test' }, 'invalid_target'],
  ] as const)('%s → redirect error %s', (_name, overrides, error) => {
    const result = validateAuthorizationRequest(params(overrides as Record<string, string | null>), client(), config);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.failure.kind).toBe('redirect');
      expect(result.failure.error).toBe(error);
    }
  });
  test('unsupported or disallowed scope values are ignored (OIDC Core §3.1.2.1)', () => {
    const result = validateAuthorizationRequest(params({ scope: 'openid admin address' }), client(), config);
    expect(result.ok && result.request.scopes).toEqual(['openid']);
  });
  test('nonce and PKCE are optional only for conformance-test clients', () => {
    const relaxed = { ...config, relaxedClientIds: [client().clientId] };
    const noNonce = validateAuthorizationRequest(params({ nonce: null, code_challenge: null, code_challenge_method: null }), client(), relaxed);
    expect(noNonce.ok).toBe(true);
    if (noNonce.ok) {
      expect(noNonce.request.nonce).toBeNull();
      expect(noNonce.request.codeChallenge).toBeNull();
    }
    // Malformed PKCE is still refused for them; everyone else keeps the strict profile.
    expect(validateAuthorizationRequest(params({ code_challenge_method: 'plain' }), client(), relaxed).ok).toBe(false);
    expect(validateAuthorizationRequest(params({ nonce: null }), client(), { ...config, relaxedClientIds: ['someone-else'] }).ok).toBe(false);
  });
  test('Account API scopes require the Account API resource', () => {
    const ok = validateAuthorizationRequest(params({ scope: 'openid account:profile.read', resource: config.accountApiResource }), client(), config);
    expect(ok.ok).toBe(true);
  });
});

describe('AAL2 requirement (§8.10)', () => {
  const base = (acrValues: string) => {
    const r = validateAuthorizationRequest(params({ acr_values: acrValues }), client(), config);
    if (!r.ok) throw new Error('invalid');
    return r.request;
  };
  test('aal2 alone requires AAL2; aal1 listed accepts AAL1', () => {
    expect(requiresAal2(base('urn:aethirax:acr:aal2'), client())).toBe(true);
    expect(requiresAal2(base('urn:aethirax:acr:aal1 urn:aethirax:acr:aal2'), client())).toBe(false);
  });
  test("the client's default acr applies when none is requested", () => {
    const r = validateAuthorizationRequest(params(), client(), config);
    if (!r.ok) throw new Error('invalid');
    expect(requiresAal2(r.request, client({ defaultAcr: 'urn:aethirax:acr:aal2' }))).toBe(true);
    expect(requiresAal2(r.request, client())).toBe(false);
  });
});

describe('client secrets', () => {
  test('stored as a keyed HMAC with the key id', () => {
    const ring = { currentKid: 'k2', keys: { k2: { secret: 'x'.repeat(32), notAfter: null } } };
    const { kid, hash } = hashClientSecret('s3cret', ring);
    expect(kid).toBe('k2');
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toContain('s3cret');
  });
});
