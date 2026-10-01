/**
 * Legacy direct-auth HTTP API (decision D12).
 *
 * - Every response under the legacy prefix carries RFC 9745 `Deprecation`
 *   and a `Link` to the migration guide; usage is metered per route.
 * - The direct-login endpoints (signup, password login, MFA completion,
 *   social login start/callback) sit behind LEGACY_DIRECT_AUTH_API_ENABLED.
 *   When the flag is off they answer 410 Gone with a clear, non-leaky error;
 *   session-management endpoints keep working for already signed-in users.
 */
import Elysia from 'elysia';
import { recordLegacyUsage } from '../../../../infrastructure/observability/legacy-usage.js';

/** Unix time of the deprecation (2026-10-01T00:00:00Z). */
const DEPRECATED_AT = 1_790_812_800;

const DIRECT_LOGIN_ROUTES: RegExp[] = [
  /^\/api\/v1\/auth\/signup$/,
  /^\/api\/v1\/auth\/login$/,
  /^\/api\/v1\/auth\/mfa\/verify$/,
  /^\/api\/v1\/auth\/oauth\/mfa\/verify$/,
  /^\/api\/v1\/auth\/oauth\/[^/]+\/authorize$/,
  /^\/api\/v1\/auth\/oauth\/[^/]+\/callback$/,
];

export function isLegacyDirectLoginPath(path: string): boolean {
  return DIRECT_LOGIN_ROUTES.some((pattern) => pattern.test(path));
}

/**
 * The provider callback URL is shared with hosted sign-in (§6.6): a callback
 * from a browser holding a hosted interaction cookie belongs to the hosted
 * flow, not the legacy API. The callback use case still refuses legacy flow
 * types while the legacy API is off, so the cookie cannot reopen them.
 */
function isHostedSocialCallback(path: string, cookieHeader: string | null, interactionCookieName: string | undefined): boolean {
  if (!interactionCookieName || !cookieHeader || !/^\/api\/v1\/auth\/oauth\/[^/]+\/callback$/.test(path)) return false;
  return cookieHeader.split(';').some((part) => part.trim().startsWith(`${interactionCookieName}=`));
}

export function createLegacyApiPlugin(params: {
  enabled: boolean;
  migrationGuideUrl: string;
  /** Hosted interaction cookie name (shared provider callback URL). */
  interactionCookieName?: string;
  /** Kill switches (§14.5): `legacy_direct_auth_api`, `social:<provider>`. */
  isEngaged?: (key: string) => Promise<boolean>;
}) {
  return new Elysia({ name: 'legacy-api' })
    .onRequest(async ({ request, set }) => {
      const path = new URL(request.url).pathname;
      if (!path.startsWith('/api/v1/')) return undefined;
      if (isHostedSocialCallback(path, request.headers.get('cookie'), params.interactionCookieName)) return undefined;
      set.headers['Deprecation'] = `@${DEPRECATED_AT}`;
      set.headers['Link'] = `<${params.migrationGuideUrl}>; rel="deprecation"; type="text/html"`;
      // Route templates keep the metric's cardinality bounded.
      recordLegacyUsage('http', `${request.method} ${path.replace(/\/[0-9a-f-]{36}(?=\/|$)/g, '/:id').replace(/\/ses_[A-Za-z0-9_-]+/g, '/:handle')}`);
      if (!params.enabled && isLegacyDirectLoginPath(path)) {
        set.status = 410;
        return {
          success: false,
          error: { code: 'FEATURE_DISABLED', message: 'This sign-in API has been retired. Use the Aethirax OpenID Connect flow.' },
        };
      }
      if (params.isEngaged && isLegacyDirectLoginPath(path)) {
        const provider = /^\/api\/v1\/auth\/oauth\/([^/]+)\/(authorize|callback)$/.exec(path)?.[1];
        if (await params.isEngaged('legacy_direct_auth_api') || (provider && await params.isEngaged(`social:${provider}`))) {
          set.status = 503;
          return { success: false, error: { code: 'FEATURE_DISABLED', message: 'This sign-in method is temporarily unavailable.' } };
        }
      }
      return undefined;
    });
}
