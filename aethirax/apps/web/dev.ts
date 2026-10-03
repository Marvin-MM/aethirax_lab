/**
 * Development server: `bun run dev` (from apps/web).
 *
 * React Router's custom-server pattern: Vite runs in middleware mode (module
 * serving, HMR) and every page request goes through the same pipeline as
 * production (server/pipeline.ts): per-request CSP nonce with Trusted Types,
 * same-origin actions, trusted-proxy client IP, security headers. Problems
 * with the CSP therefore show up in development, not first in production.
 *
 * Like the reverse proxy in production (infra/proxy/Caddyfile), this server
 * is the one origin the browser sees (PUBLIC_ORIGIN): the server's public
 * paths are forwarded to the backend (DEV_SERVER_UPSTREAM, default
 * http://127.0.0.1:5000) and everything else is the hosted UI.
 *
 * Configuration comes from the environment; Bun loads apps/web/.env (see
 * .env.example). Development only — never run this in production.
 */
import { createServer as createHttpServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import { createReadableStreamFromReadable, writeReadableStreamToWritable } from '@react-router/node';
import { createRequestHandler, type ServerBuild } from 'react-router';
import { createServer as createViteServer, isRunnableDevEnvironment } from 'vite';
import { config } from './app/lib/config.server';
import { createPipeline } from './server/pipeline';

if (process.env['NODE_ENV'] === 'production') throw new Error('[web] dev.ts is the development server; use server.ts in production');

const cfg = config();
const upstream = new URL(process.env['DEV_SERVER_UPSTREAM'] ?? 'http://127.0.0.1:5000');
if (upstream.protocol !== 'http:') throw new Error('[web] DEV_SERVER_UPSTREAM must be an http:// URL (the backend public listener)');
const publicProtocol = new URL(cfg.publicOrigin).protocol.slice(0, -1);

/** Paths the reverse proxy routes to the backend (infra/proxy/Caddyfile). */
const SERVER_PATH = /^\/(?:oauth\/|\.well-known\/|jwks\.json$|api\/)/;
const HEALTH_PATH = /^\/health(?:\/|$)/;
/** Headers only the web app may set, on its private connection to the Interaction API. */
const INTERNAL_HEADERS = ['x-aethirax-client-ip', 'x-aethirax-user-agent'];
const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te', 'trailer']);
const MAX_BODY_BYTES = 256 * 1024;

const httpServer = createHttpServer();
const vite = await createViteServer({
  server: {
    middlewareMode: true,
    ws: { server: httpServer },
    watch: {
      // Bun 1.3's fs.watch never delivers chokidar's change events, so edits
      // would not reach HMR or SSR; polling works on every runtime.
      usePolling: typeof Bun !== 'undefined',
      interval: 250,
      ignored: ['**/build/**', '**/test-results/**', '**/playwright-report/**', '**/e2e/.stack/**'],
    },
  },
  appType: 'custom',
});

const pipeline = createPipeline({
  config: cfg,
  development: true,
  handle: async (request, context) => {
    // Vite Environment API (future.v8_viteEnvironmentApi): the SSR build runs in Vite's module runner.
    const ssr = vite.environments['ssr'];
    if (!ssr || !isRunnableDevEnvironment(ssr)) throw new Error('[web] the Vite SSR environment is not runnable');
    const build = (await ssr.runner.import('virtual:react-router/server-build')) as ServerBuild;
    return createRequestHandler(build, 'development')(request, context);
  },
});

/** Forwards a server path to the backend, as Caddy does: client-sent forwarding headers are replaced. */
function proxyToServer(req: IncomingMessage, res: ServerResponse): void {
  const headers = { ...req.headers };
  for (const name of [...INTERNAL_HEADERS, ...HOP_BY_HOP]) delete headers[name];
  headers['x-forwarded-for'] = req.socket.remoteAddress ?? '';
  headers['x-forwarded-proto'] = publicProtocol;
  headers['x-forwarded-host'] = req.headers.host ?? '';
  const upstreamReq = httpRequest(
    { hostname: upstream.hostname, port: upstream.port || 80, method: req.method, path: req.url, headers },
    (upstreamRes) => {
      for (const [name, value] of Object.entries(upstreamRes.headers)) {
        if (value !== undefined && !HOP_BY_HOP.has(name)) res.setHeader(name, value);
      }
      res.statusCode = upstreamRes.statusCode ?? 502;
      upstreamRes.pipe(res);
    },
  );
  upstreamReq.on('error', (err) => {
    console.error(`[web] backend unreachable at ${upstream.origin}: ${err.message}`);
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(`Bad Gateway: the Aethirax server is not reachable at ${upstream.origin}. Start it with \`bun run dev\` in apps/server.\n`);
    } else {
      res.destroy();
    }
  });
  req.pipe(upstreamReq);
}

function toRequest(req: IncomingMessage, res: ServerResponse): Request {
  const url = new URL(req.url ?? '/', `${publicProtocol}://${req.headers.host ?? 'localhost'}`);
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) for (const v of value) headers.append(name, v);
    else if (value !== undefined) headers.set(name, value);
  }
  const controller = new AbortController();
  res.on('close', () => controller.abort());
  const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
  return new Request(url, {
    method: req.method,
    headers,
    signal: controller.signal,
    ...(hasBody && { body: createReadableStreamFromReadable(req), duplex: 'half' }),
  } as RequestInit);
}

async function render(req: IncomingMessage, res: ServerResponse): Promise<void> {
  if (Number(req.headers['content-length'] ?? 0) > MAX_BODY_BYTES) {
    res.writeHead(413, { 'Cache-Control': 'no-store' });
    res.end();
    return;
  }
  const response = await pipeline(toRequest(req, res), req.socket.remoteAddress ?? null);
  res.statusCode = response.status;
  res.statusMessage = response.statusText;
  for (const [name, value] of response.headers) {
    if (name !== 'set-cookie') res.setHeader(name, value);
  }
  const cookies = response.headers.getSetCookie();
  if (cookies.length > 0) res.setHeader('set-cookie', cookies);
  if (response.body && req.method !== 'HEAD') await writeReadableStreamToWritable(response.body, res);
  else res.end();
}

httpServer.on('request', (req: IncomingMessage, res: ServerResponse) => {
  const path = (req.url ?? '/').split('?')[0]!;
  if (SERVER_PATH.test(path)) return proxyToServer(req, res);
  // The backend's health endpoints are for the orchestrator, not the browser.
  if (HEALTH_PATH.test(path)) {
    res.writeHead(404, { 'Cache-Control': 'no-store' });
    res.end();
    return;
  }
  vite.middlewares(req, res, () => {
    render(req, res).catch((err: unknown) => {
      if (err instanceof Error) vite.ssrFixStacktrace(err);
      console.error('[web] dev render failed', err);
      if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Internal Server Error');
    });
  });
});

httpServer.listen(cfg.PORT, 'localhost', () => {
  console.log(`[web] development server on ${cfg.publicOrigin} (pages: Vite + the production pipeline; ${SERVER_PATH.source} → ${upstream.origin})`);
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    void vite.close().finally(() => httpServer.close(() => process.exit(0)));
  });
}
