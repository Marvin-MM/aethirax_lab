/**
 * Plain-language names for OAuth scopes on the Connected apps page. Scope
 * values contain ":" and ".", which i18next treats as separators, so they
 * map to locale keys here. Unknown scopes are shown as they are.
 */
const SCOPE_KEYS: Record<string, string> = {
  openid: 'openid',
  profile: 'profile',
  email: 'email',
  offline_access: 'offlineAccess',
  'account:profile.read': 'accountProfileRead',
  'account:sessions.read': 'accountSessionsRead',
  'account:sessions.revoke': 'accountSessionsRevoke',
  'account:apps.read': 'accountAppsRead',
  'account:apps.revoke': 'accountAppsRevoke',
  'account:security.read': 'accountSecurityRead',
  'account:activity.read': 'accountActivityRead',
};

export function scopeLabelKey(scope: string): string | null {
  const key = SCOPE_KEYS[scope];
  return key ? `scopes.${key}` : null;
}
