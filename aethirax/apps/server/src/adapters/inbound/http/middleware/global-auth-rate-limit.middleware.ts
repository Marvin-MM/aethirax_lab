/**
 * Defense-in-depth global limiter for browser auth routes.
 *
 * Ingress/API-gateway throttling remains the primary production layer, but
 * this app-level guard makes `/api/v1/auth/*` resilient in lower environments
 * and during ingress misconfiguration. It uses the same failsafe limiter as
 * endpoint-specific auth throttles, so Redis limiter outages fall back to the
 * stricter per-instance in-memory limiter instead of failing open.
 */
import Elysia from 'elysia';
import type { IRateLimiter } from '../../../../ports/outbound/index.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';

interface GlobalAuthRateLimitParams {
  rateLimiter: IRateLimiter;
  max: number;
  windowMs: number;
  isTrustedProxy: (ip: string) => boolean;
  pathPrefix?: string;
}

export function createGlobalAuthRateLimitPlugin(params: GlobalAuthRateLimitParams) {
  const pathPrefix = params.pathPrefix ?? '/api/v1/auth';

  return new Elysia({ name: 'global-auth-rate-limit' }).onBeforeHandle({ as: 'global' }, async (ctx) => {
    const { request, set, server } = ctx as {
      request: Request;
      set: { status?: number; headers: Record<string, string> };
      server: Parameters<typeof resolveClientIp>[0]['server'];
    };

    if (request.method.toUpperCase() === 'OPTIONS') return undefined;

    const path = new URL(request.url).pathname;
    if (!path.startsWith(pathPrefix)) return undefined;

    const clientIp = resolveClientIp({
      request,
      server,
      isTrustedProxy: params.isTrustedProxy,
    });
    const result = await params.rateLimiter.check(
      `global:auth:${clientIp}`,
      params.max,
      params.windowMs,
    );

    if (!result.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = Math.max(
        1,
        Math.ceil((result.resetAt.getTime() - Date.now()) / 1000),
      ).toString();
      return {
        success: false,
        error: {
          code: 'RATE_LIMIT_EXCEEDED',
          message: 'Too many auth requests. Please try again later.',
        },
      };
    }

    return undefined;
  });
}
