import { describe, expect, test } from 'vitest';
import type { AppLoadContext } from 'react-router';
import type { WebConfig } from '../app/lib/config.server';
import type { WebLoadContext } from '../app/lib/load-context';
import { createPipeline } from '../server/pipeline';

const cfg = {
  NODE_ENV: 'test',
  PORT: 3000,
  PUBLIC_ORIGIN: 'https://id.example.test',
  SERVER_INTERNAL_URL: 'http://127.0.0.1:5001',
  INTERNAL_API_SECRET: 'x'.repeat(40),
  DEFAULT_LOCALE: 'en',
  LOGO_ORIGINS: '',
  TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
  publicOrigin: 'https://id.example.test',
  logoOrigins: [],
} satisfies WebConfig;

function pipeline(development = false) {
  const seen: { request?: Request; context?: WebLoadContext } = {};
  const run = createPipeline({
    config: cfg,
    development,
    handle: async (request: Request, context: AppLoadContext) => {
      seen.request = request;
      seen.context = context as unknown as WebLoadContext;
      return new Response('<html></html>', { headers: { 'Content-Type': 'text/html' } });
    },
  });
  return { run, seen };
}

describe('shared request pipeline (production and development servers)', () => {
  test('pages get the security headers, no caching and a request id', async () => {
    const { run, seen } = pipeline();
    const res = await run(new Request('http://web:3000/login'), '127.0.0.1');
    expect(res.status).toBe(200);
    const csp = res.headers.get('content-security-policy')!;
    expect(csp).toContain(`'nonce-${seen.context!.nonce}'`);
    expect(csp).toContain("require-trusted-types-for 'script'");
    expect(csp).toContain('upgrade-insecure-requests');
    expect(csp).not.toContain('ws:');
    expect(res.headers.get('strict-transport-security')).toContain('max-age=');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-request-id')).toBe(seen.context!.requestId);
  });

  test('each request gets a fresh nonce', async () => {
    const { run, seen } = pipeline();
    await run(new Request('http://web:3000/login'), null);
    const first = seen.context!.nonce;
    await run(new Request('http://web:3000/login'), null);
    expect(seen.context!.nonce).not.toBe(first);
    expect(first).toMatch(/^[A-Za-z0-9+/]{24}$/);
  });

  test('React Router sees the public URL; the client IP honours only trusted proxies', async () => {
    const { run, seen } = pipeline();
    await run(new Request('http://web:3000/login?interaction=ix_1', { headers: { 'x-forwarded-for': '198.51.100.7' } }), '127.0.0.1');
    expect(seen.request!.url).toBe('https://id.example.test/login?interaction=ix_1');
    expect(seen.context!.clientIp).toBe('198.51.100.7');
    await run(new Request('http://web:3000/login', { headers: { 'x-forwarded-for': '198.51.100.7' } }), '203.0.113.9');
    expect(seen.context!.clientIp).toBe('203.0.113.9');
  });

  test('a cross-origin POST is refused before React Router runs', async () => {
    const { run, seen } = pipeline();
    const res = await run(new Request('http://web:3000/login', { method: 'POST', headers: { origin: 'https://evil.example.test' }, body: 'a=1' }), null);
    expect(res.status).toBe(403);
    expect(seen.request).toBeUndefined();
    const ok = await run(new Request('http://web:3000/login', { method: 'POST', headers: { origin: 'https://id.example.test' }, body: 'a=1' }), null);
    expect(ok.status).toBe(200);
  });

  test('other methods are refused; /healthz answers directly', async () => {
    const { run } = pipeline();
    const put = await run(new Request('http://web:3000/login', { method: 'PUT' }), null);
    expect(put.status).toBe(405);
    expect(put.headers.get('allow')).toBe('GET, HEAD, POST');
    expect(await (await run(new Request('http://web:3000/healthz'), null)).text()).toBe('ok');
  });

  test('development allows the HMR websocket and drops upgrade-insecure-requests', async () => {
    const { run } = pipeline(true);
    const csp = (await run(new Request('http://web:3000/login'), null)).headers.get('content-security-policy')!;
    expect(csp).toContain('connect-src \'self\' ws: wss:');
    expect(csp).not.toContain('upgrade-insecure-requests');
  });
});
