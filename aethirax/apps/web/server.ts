/**
 * Production server for the hosted UI on Bun (ADR 0006).
 *
 * Serves the built client assets, then hands everything else to the shared
 * request pipeline (server/pipeline.ts): same-origin actions, per-request
 * CSP nonce, trusted-proxy client IP and the §17.4 security headers. The
 * development server (dev.ts) runs the same pipeline over Vite.
 */
import { resolve, sep } from 'node:path';
import { createRequestHandler, type ServerBuild } from 'react-router';
import { config } from './app/lib/config.server';
import { createPipeline } from './server/pipeline';

const cfg = config();
const build = (await import(resolve(import.meta.dir, 'build/server/index.js'))) as ServerBuild;
const pipeline = createPipeline({ config: cfg, handle: createRequestHandler(build, 'production'), development: false });
const clientDir = resolve(import.meta.dir, 'build/client');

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

const server = Bun.serve({
  port: cfg.PORT,
  hostname: '0.0.0.0',
  maxRequestBodySize: 256 * 1024,
  async fetch(request, srv) {
    if (request.method === 'GET' || request.method === 'HEAD') {
      const asset = await staticFile(new URL(request.url).pathname);
      if (asset) return asset;
    }
    return pipeline(request, srv.requestIP(request)?.address ?? null);
  },
});

console.log(`[web] listening on :${server.port} for ${cfg.publicOrigin}`);
