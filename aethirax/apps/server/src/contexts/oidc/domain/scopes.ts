/**
 * Scopes (§8.6, §11.3). `offline_access` is required to receive a refresh
 * token. Account API scopes are only usable with the Account API resource.
 */
export const OIDC_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const;

export const ACCOUNT_API_SCOPES = [
  'account:profile.read',
  'account:sessions.read',
  'account:sessions.revoke',
  'account:apps.read',
  'account:apps.revoke',
  'account:security.read',
  'account:activity.read',
] as const;

export type AccountApiScope = (typeof ACCOUNT_API_SCOPES)[number];

export const SUPPORTED_SCOPES: readonly string[] = [...OIDC_SCOPES, ...ACCOUNT_API_SCOPES];

export function parseScope(value: string | null | undefined): string[] {
  return [...new Set((value ?? '').split(' ').map((s) => s.trim()).filter(Boolean))];
}

export function isAccountApiScope(scope: string): scope is AccountApiScope {
  return (ACCOUNT_API_SCOPES as readonly string[]).includes(scope);
}
