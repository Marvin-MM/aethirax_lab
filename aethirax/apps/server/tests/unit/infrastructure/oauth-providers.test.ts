/**
 * Priority 12: GitHub must always resolve the verified PRIMARY email from
 * /user/emails — never trust the user profile's own `email` field, which
 * can be set to an address that is neither primary nor verified.
 */
import { describe, test, expect, afterEach } from 'bun:test';
import { GitHubOAuthProvider } from '../../../src/adapters/outbound/oauth/oauth-providers.js';

const originalFetch = global.fetch;

function mockFetchSequence(responses: Array<{ ok: boolean; json: () => unknown }>) {
  let call = 0;
  global.fetch = (async () => {
    const r = responses[call++]!;
    return { ok: r.ok, json: async () => r.json(), text: async () => JSON.stringify(r.json()) } as Response;
  }) as unknown as typeof fetch;
}

describe('GitHubOAuthProvider.getUserProfile (Priority 12)', () => {
  afterEach(() => {
    global.fetch = originalFetch;
  });

  test('uses the verified primary email from /user/emails, ignoring the unverified profile email field', async () => {
    mockFetchSequence([
      { ok: true, json: () => ({ id: 42, login: 'octocat', name: 'Oc Tocat', avatar_url: null, email: 'unverified-public@example.com' }) },
      { ok: true, json: () => ([
        { email: 'unverified-public@example.com', primary: false, verified: false },
        { email: 'verified-primary@example.com', primary: true, verified: true },
      ]) },
    ]);

    const provider = new GitHubOAuthProvider({ clientId: 'id', clientSecret: 'secret', redirectUri: 'https://app/cb' });
    const profile = await provider.getUserProfile('token');

    expect(profile.email).toBe('verified-primary@example.com');
    expect(profile.emailVerified).toBe(true);
  });

  test('rejects when no email is both primary and verified', async () => {
    mockFetchSequence([
      { ok: true, json: () => ({ id: 42, login: 'octocat', name: 'Oc Tocat', avatar_url: null, email: null }) },
      { ok: true, json: () => ([{ email: 'a@example.com', primary: true, verified: false }]) },
    ]);

    const provider = new GitHubOAuthProvider({ clientId: 'id', clientSecret: 'secret', redirectUri: 'https://app/cb' });
    await expect(provider.getUserProfile('token')).rejects.toThrow(/verified primary email/i);
  });
});

describe('social provider authorization requests (Phase 1)', () => {
  test('GitHub sends a PKCE S256 challenge', async () => {
    const provider = new GitHubOAuthProvider({ clientId: 'id', clientSecret: 'secret', redirectUri: 'https://app/cb' });
    const params = await provider.generateAuthorizationParams();
    const url = new URL(params.authUrl);
    expect(url.searchParams.get('code_challenge')).toBe(params.codeChallenge);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  });

  test('Google does not request offline access or forced consent, and always sends a nonce', async () => {
    const { GoogleOAuthProvider } = await import('../../../src/adapters/outbound/oauth/oauth-providers.js');
    const provider = new GoogleOAuthProvider({ clientId: 'id', clientSecret: 'secret', redirectUri: 'https://app/cb' });
    const params = await provider.generateAuthorizationParams();
    const url = new URL(params.authUrl);
    expect(url.searchParams.get('access_type')).toBeNull();
    expect(url.searchParams.get('prompt')).toBeNull();
    expect(url.searchParams.get('nonce')).toBe(params.nonce!);
  });
});
