/**
 * Production server for the hosted UI on Bun (ADR 0006).
 *
 * - Serves the built client assets, then hands everything else to React
 *   Router's request handler.
 * - Every HTML response gets the security headers of §17.4, with a fresh CSP
 *   nonce per request; the Turnstile origins are allowed only on responses
 *   whose page renders the challenge.
 * - Actions (POST) must come from this origin (Origin, or Sec-Fetch-Site)
 *   — defence in depth; the server's Interaction API checks CSRF itself.
 * - The client IP forwarded to the server honours X-Forwarded-For only from
 *   trusted proxies.
 */
import { randomBytes } from 'node:crypto';
import { resolve, sep } from 'node:path';
import { createRequestHandler, type AppLoadContext, type ServerBuild } from 'react-router';
import { config } from './app/lib/config.server';
import type { WebLoadContext } from './app/lib/load-context';
import { asPublicRequest, clientIp, trustedProxies } from './app/lib/net.server';
import { securityHeaders } from './app/lib/security-headers.server';

const cfg = config();
const build = (await import(resolve(import.meta.dir, 'build/server/index.js'))) as ServerBuild;
const handle = createRequestHandler(build, 'production');
const proxies = trustedProxies(cfg.TRUSTED_PROXY_CIDRS);
const clientDir = resolve(import.meta.dir, 'build/client');
const hsts = cfg.publicOrigin.startsWith('https:');

const STATIC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

async function staticFile(pathname: string): Promise<Response | null> {
  if (pathname === '/' || pathname.endsWith('/')) return null;
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  const path = resolve(clientDir, `.${decoded}`);
  if (!path.startsWith(clientDir + sep)) return null;
  const file = Bun.file(path);
  if (!(await file.exists())) return null;
  const immutable = decoded.startsWith('/assets/');
  return new Response(file, {
    headers: { ...STATIC_HEADERS, 'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'public, max-age=3600' },
  });
}

function sameOrigin(request: Request): boolean {
  const origin = request.headers.get('origin');
  if (origin) return origin === cfg.publicOrigin;
  return request.headers.get('sec-fetch-site') === 'same-origin';
}

const server = Bun.serve({
  port: cfg.PORT,
  hostname: '0.0.0.0',
  maxRequestBodySize: 256 * 1024,
  async fetch(request, srv) {
    const url = new URL(request.url);
    if (url.pathname === '/healthz') return new Response('ok', { headers: { 'Cache-Control': 'no-store' } });
    if (request.method !== 'GET' && request.method !== 'HEAD' && request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD, POST' } });
    }
    if (request.method !== 'POST') {
      const asset = await staticFile(url.pathname);
      if (asset) return asset;
    } else if (!sameOrigin(request)) {
      return new Response('Forbidden', { status: 403, headers: { 'Cache-Control': 'no-store' } });
    }

    const context: WebLoadContext = {
      nonce: randomBytes(18).toString('base64'),
      clientIp: clientIp(srv.requestIP(request)?.address ?? null, request.headers.get('x-forwarded-for'), proxies),
      requestId: /^[A-Za-z0-9_-]{8,128}$/.test(request.headers.get('x-request-id') ?? '') ? request.headers.get('x-request-id')! : crypto.randomUUID(),
      allowTurnstile: { value: false },
      leaving: { value: null },
    };
    const publicRequest = asPublicRequest(request, cfg.publicOrigin);
    let response: Response;
    try {
      response = await handle(publicRequest, context as unknown as AppLoadContext);
    } catch (err) {
      console.error('[web] request failed', err instanceof Error ? err.message : err);
      response = new Response('Internal Server Error', { status: 500 });
    }
    const headers = new Headers(response.headers);
    securityHeaders(headers, { nonce: context.nonce, turnstile: context.allowTurnstile.value, logoOrigins: cfg.logoOrigins, development: false, hsts });
    // Sign-in and account pages are personal: never cached anywhere.
    if (!headers.has('Cache-Control') || /\.data$/.test(url.pathname)) headers.set('Cache-Control', 'no-store');
    headers.set('X-Request-Id', context.requestId);
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  },
});

console.log(`[web] listening on :${server.port} for ${cfg.publicOrigin}`);
