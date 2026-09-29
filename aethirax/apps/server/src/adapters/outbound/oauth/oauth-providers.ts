/**
 * Manual OAuth 2.0 + PKCE implementation for Google and GitHub.
 * No Passport.js or heavy abstraction — direct fetch with proper PKCE.
 */
import type { IOAuthProvider, OAuthTokens, OAuthUserProfile, OAuthAuthorizationParams } from '../../../ports/outbound/index.js';
import type { OAuthProvider } from '../../../shared/types/index.js';
import { AuthError } from '../../../shared/errors/index.js';
import { createRemoteJWKSet, jwtVerify } from 'jose';

// ---------------------------------------------------------------------------
// PKCE Utilities
// ---------------------------------------------------------------------------

async function generateCodeVerifier(): Promise<string> {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

async function generateCodeChallenge(verifier: string): Promise<string> {
  const encoded = new TextEncoder().encode(verifier);
  const hash = await crypto.subtle.digest('SHA-256', encoded);
  let binary = '';
  for (const byte of new Uint8Array(hash)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function generateState(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

// Reuse the same random-token generator for the OIDC nonce — it has the
// same entropy/encoding requirements as `state`.
const generateNonce = generateState;

// ---------------------------------------------------------------------------
// Google OAuth Provider
// ---------------------------------------------------------------------------

interface GoogleConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

interface GoogleTokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
  token_type: string;
  id_token?: string;
}

// JWKS fetched once per process and cached by jose internally (with its own
// cooldown to avoid refetching on every call) — this is the "respecting
// cache headers" requirement in practice for a remote JWK set.
const GOOGLE_JWKS = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));

export class GoogleOAuthProvider implements IOAuthProvider {
  readonly providerName: OAuthProvider = 'google';

  private static readonly AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
  private static readonly TOKEN_URL = 'https://oauth2.googleapis.com/token';
  private static readonly SCOPES = ['openid', 'email', 'profile'];

  constructor(private readonly config: GoogleConfig) {}

  async generateAuthorizationParams(): Promise<OAuthAuthorizationParams> {
    const codeVerifier = await generateCodeVerifier();
    const codeChallenge = await generateCodeChallenge(codeVerifier);
    const state = generateState();
    const nonce = generateNonce();

    const params = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      response_type: 'code',
      scope: GoogleOAuthProvider.SCOPES.join(' '),
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      // No access_type=offline / prompt=consent: provider tokens are used
      // once during the callback and never stored, so a refresh token would
      // only be an unnecessary liability.
    });

    const authUrl = `${GoogleOAuthProvider.AUTH_URL}?${params.toString()}`;
    return { codeVerifier, codeChallenge, state, authUrl, nonce };
  }

  async exchangeCode(code: string, codeVerifier: string, expectedNonce?: string): Promise<OAuthTokens> {
    const response = await fetch(GoogleOAuthProvider.TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: this.config.clientId,
        client_secret: this.config.clientSecret,
        redirect_uri: this.config.redirectUri,
        grant_type: 'authorization_code',
        code,
        code_verifier: codeVerifier,
      }).toString(),
    });

    if (!response.ok) {
      await response.body?.cancel();
      throw new AuthError(`Google token exchange failed (HTTP ${response.status}).`, 'OAUTH_PROVIDER_ERROR', 502);
    }

    const data = (await response.json()) as GoogleTokenResponse;

    if (!data.id_token) {
      throw new AuthError('Google did not return an ID token.', 'OAUTH_PROVIDER_ERROR', 502);
    }

    const verifiedIdTokenProfile = await this.verifyIdToken(data.id_token, expectedNonce);

    return {
      accessToken: data.access_token,
      refreshToken: data.refresh_token ?? null,
      expiresAt: data.expires_in
        ? new Date(Date.now() + data.expires_in * 1000)
        : null,
      verifiedIdTokenProfile,
    };
  }

  /**
   * Fully verifies the ID token: signature against Google's JWKS, issuer,
   * audience (our client ID), expiry, and the nonce we sent at authorize
   * time. `sub` (not email) is the stable identity. Email is only treated
   * as verified when the token's own `email_verified` claim is true.
   */
  private async verifyIdToken(idToken: string, expectedNonce?: string): Promise<OAuthUserProfile> {
    let payload;
    try {
      const result = await jwtVerify(idToken, GOOGLE_JWKS, {
        issuer: ['https://accounts.google.com', 'accounts.google.com'],
        audience: this.config.clientId,
      });
      payload = result.payload;
    } catch (err) {
      throw new AuthError(`Google ID token verification failed: ${(err as Error).message}`, 'OAUTH_PROVIDER_ERROR', 401);
    }

    // The nonce is mandatory: authorize always stores one, so a missing
    // expected nonce means the state record was not produced by this flow.
    if (!expectedNonce || payload['nonce'] !== expectedNonce) {
      throw new AuthError('Google ID token nonce mismatch.', 'OAUTH_PROVIDER_ERROR', 401);
    }

    const sub = payload.sub;
    const email = payload['email'] as string | undefined;
    if (!sub || !email) {
      throw new AuthError('Google ID token is missing required claims.', 'OAUTH_PROVIDER_ERROR', 401);
    }

    return {
      providerUserId: sub,
      email,
      emailVerified: payload['email_verified'] === true,
      firstName: (payload['given_name'] as string | undefined) ?? '',
      lastName: (payload['family_name'] as string | undefined) ?? '',
      avatarUrl: (payload['picture'] as string | undefined) ?? null,
    };
  }

  async getUserProfile(): Promise<OAuthUserProfile> {
    // Not used for Google — exchangeCode() already returns
    // verifiedIdTokenProfile from the signed ID token, which is more
    // trustworthy than an unsigned userinfo endpoint response.
    throw new AuthError('Google profile comes from the verified ID token, not this method.', 'OAUTH_PROVIDER_ERROR', 500, false);
  }
}

// ---------------------------------------------------------------------------
// GitHub OAuth Provider
// ---------------------------------------------------------------------------

interface GitHubConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

interface GitHubTokenResponse {
  access_token: string;
  token_type: string;
  scope: string;
}

interface GitHubUserInfo {
  id: number;
  login: string;
  name: string | null;
  avatar_url: string | null;
  email: string | null;
}

interface GitHubEmail {
  email: string;
  primary: boolean;
  verified: boolean;
}

export class GitHubOAuthProvider implements IOAuthProvider {
  readonly providerName: OAuthProvider = 'github';

  private static readonly AUTH_URL = 'https://github.com/login/oauth/authorize';
  private static readonly TOKEN_URL = 'https://github.com/login/oauth/access_token';
  private static readonly USER_URL = 'https://api.github.com/user';
  private static readonly EMAIL_URL = 'https://api.github.com/user/emails';
  private static readonly SCOPES = ['user:email', 'read:user'];

  constructor(private readonly config: GitHubConfig) {}

  async generateAuthorizationParams(): Promise<OAuthAuthorizationParams> {
    // PKCE (S256) protects the authorization code in transit; GitHub OAuth
    // apps verify code_verifier at the token endpoint.
    const codeVerifier = await generateCodeVerifier();
    const codeChallenge = await generateCodeChallenge(codeVerifier);
    const state = generateState();

    const params = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      scope: GitHubOAuthProvider.SCOPES.join(' '),
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });

    const authUrl = `${GitHubOAuthProvider.AUTH_URL}?${params.toString()}`;
    return { codeVerifier, codeChallenge, state, authUrl };
  }

  async exchangeCode(code: string, codeVerifier: string): Promise<OAuthTokens> {
    const response = await fetch(GitHubOAuthProvider.TOKEN_URL, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        client_id: this.config.clientId,
        client_secret: this.config.clientSecret,
        redirect_uri: this.config.redirectUri,
        code,
        code_verifier: codeVerifier,
      }).toString(),
    });

    if (!response.ok) {
      await response.body?.cancel();
      throw new AuthError(`GitHub token exchange failed (HTTP ${response.status}).`, 'OAUTH_PROVIDER_ERROR', 502);
    }

    const data = (await response.json()) as GitHubTokenResponse;

    if (!data.access_token) {
      throw new AuthError('GitHub did not return an access token', 'OAUTH_PROVIDER_ERROR', 502);
    }

    return {
      accessToken: data.access_token,
      refreshToken: null, // GitHub doesn't return refresh tokens for OAuth apps
      expiresAt: null,
    };
  }

  async getUserProfile(accessToken: string): Promise<OAuthUserProfile> {
    const [userResponse, emailsResponse] = await Promise.all([
      fetch(GitHubOAuthProvider.USER_URL, {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: 'application/vnd.github.v3+json',
        },
      }),
      fetch(GitHubOAuthProvider.EMAIL_URL, {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: 'application/vnd.github.v3+json',
        },
      }),
    ]);

    if (!userResponse.ok) {
      throw new AuthError('Failed to fetch GitHub user profile', 'OAUTH_PROVIDER_ERROR', 502);
    }

    const userData = (await userResponse.json()) as GitHubUserInfo;

    // Priority 12: ALWAYS resolve the verified primary email from
    // /user/emails — userData.email (the user profile's public email
    // field) may be set to an email that is neither primary nor verified,
    // so it must never be trusted directly.
    if (!emailsResponse.ok) {
      throw new AuthError('Failed to fetch GitHub account emails.', 'OAUTH_PROVIDER_ERROR', 502);
    }
    const emails = (await emailsResponse.json()) as GitHubEmail[];
    const primaryEmail = emails.find((e) => e.primary && e.verified);

    if (!primaryEmail) {
      throw new AuthError(
        'Could not retrieve a verified primary email from your GitHub account. Please ensure your GitHub account has a verified primary email.',
        'OAUTH_PROVIDER_ERROR',
        400,
      );
    }

    const nameParts = (userData.name ?? '').split(' ');
    const firstName = nameParts[0] ?? userData.login;
    const lastName = nameParts.slice(1).join(' ') || '';

    return {
      providerUserId: userData.id.toString(),
      email: primaryEmail.email,
      emailVerified: true,
      firstName,
      lastName,
      avatarUrl: userData.avatar_url,
    };
  }
}

// ---------------------------------------------------------------------------
// OAuth Provider Factory
// ---------------------------------------------------------------------------

export function createOAuthProviderFactory(
  google: GoogleConfig,
  github: GitHubConfig,
): (provider: OAuthProvider) => IOAuthProvider {
  const providers: Record<OAuthProvider, IOAuthProvider> = {
    google: new GoogleOAuthProvider(google),
    github: new GitHubOAuthProvider(github),
  };

  return (provider: OAuthProvider): IOAuthProvider => {
    const p = providers[provider];
    if (!p) {
      throw new AuthError(`Unsupported OAuth provider: ${provider}`, 'OAUTH_PROVIDER_UNSUPPORTED', 400);
    }
    return p;
  };
}
