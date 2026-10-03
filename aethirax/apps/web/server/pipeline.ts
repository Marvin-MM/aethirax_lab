/**
 * The request pipeline shared by the production server (server.ts) and the
 * development server (dev.ts), so development runs the same checks and
 * headers as production:
 *
 * - `/healthz`; only GET, HEAD and POST.
 * - Actions (POST) must come from this origin (Origin, or Sec-Fetch-Site)
 *   — defence in depth; the server's Interaction API checks CSRF itself.
 * - A fresh load context per request: CSP nonce, client IP (X-Forwarded-For
 *   only from trusted proxies), request id.
 * - The request is rebuilt on PUBLIC_ORIGIN before React Router sees it, so
 *   its action Origin check holds behind a TLS-terminating proxy.
 * - Every response gets the §17.4 security headers; pages are never cached.
 */
import { randomBytes } from 'node:crypto';
import type { AppLoadContext } from 'react-router';
import type { WebConfig } from '../app/lib/config.server';
import type { WebLoadContext } from '../app/lib/load-context';
import { asPublicRequest, clientIp, trustedProxies } from '../app/lib/net.server';
import { securityHeaders } from '../app/lib/security-headers.server';

export type RouterHandler = (request: Request, context: AppLoadContext) => Promise<Response>;

export interface PipelineOptions {
  config: WebConfig;
  /** React Router's request handler (production build, or the Vite dev build). */
  handle: RouterHandler;
  /** Vite dev server: allow its HMR websocket; no upgrade-insecure-requests. */
  development: boolean;
}

const REQUEST_ID = /^[A-Za-z0-9_-]{8,128}$/;

export function createPipeline(options: PipelineOptions): (request: Request, peerIp: string | null) => Promise<Response> {
  const { config: cfg, handle, development } = options;
  const proxies = trustedProxies(cfg.TRUSTED_PROXY_CIDRS);
  const hsts = cfg.publicOrigin.startsWith('https:');

  const sameOrigin = (request: Request): boolean => {
    const origin = request.headers.get('origin');
    if (origin) return origin === cfg.publicOrigin;
    return request.headers.get('sec-fetch-site') === 'same-origin';
  };

  return async (request, peerIp) => {
    const url = new URL(request.url);
    if (url.pathname === '/healthz') return new Response('ok', { headers: { 'Cache-Control': 'no-store' } });
    if (request.method !== 'GET' && request.method !== 'HEAD' && request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD, POST' } });
    }
    if (request.method === 'POST' && !sameOrigin(request)) {
      return new Response('Forbidden', { status: 403, headers: { 'Cache-Control': 'no-store' } });
    }

    const requestId = request.headers.get('x-request-id') ?? '';
    const context: WebLoadContext = {
      nonce: randomBytes(18).toString('base64'),
      clientIp: clientIp(peerIp, request.headers.get('x-forwarded-for'), proxies),
      requestId: REQUEST_ID.test(requestId) ? requestId : crypto.randomUUID(),
      allowTurnstile: { value: false },
      leaving: { value: null },
    };
    let response: Response;
    try {
      response = await handle(asPublicRequest(request, cfg.publicOrigin), context as unknown as AppLoadContext);
    } catch (err) {
      console.error('[web] request failed', err instanceof Error ? err.message : err);
      response = new Response('Internal Server Error', { status: 500 });
    }
    const headers = new Headers(response.headers);
    securityHeaders(headers, { nonce: context.nonce, turnstile: context.allowTurnstile.value, logoOrigins: cfg.logoOrigins, development, hsts });
    // Sign-in and account pages are personal: never cached anywhere.
    if (!headers.has('Cache-Control') || /\.data$/.test(url.pathname)) headers.set('Cache-Control', 'no-store');
    headers.set('X-Request-Id', context.requestId);
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  };
}
