/**
 * End-to-end stack (Phase 13), started by Playwright's webServer:
 *
 *   proxy  http://localhost:8080  (Caddy, infra/proxy/Caddyfile)
 *     ├─ server  :5100 public, :5101 Interaction API (private), :50151 gRPC
 *     └─ web     :3100
 *   mock client  http://localhost:4100   (a product using Aethirax)
 *   mail sink    http://127.0.0.1:4200   (stands in for the Resend API)
 *
 * Isolation: database `aethirax_e2e` (reset on every start), Redis db 14,
 * and the dummy secrets of apps/server/.env.test. No process reads a
 * developer `.env` (`--no-env-file`).
 */
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import type { Subprocess } from 'bun';

const root = resolve(import.meta.dir, '../../..');
const stackDir = resolve(import.meta.dir, '.stack');
mkdirSync(stackDir, { recursive: true });

export const E2E = {
  origin: 'http://localhost:8080',
  mockOrigin: 'http://localhost:4100',
  mailSink: 'http://127.0.0.1:4200',
  stateFile: resolve(stackDir, 'state.json'),
};

function parseEnvFile(path: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/.exec(line);
    if (!m) continue;
    out[m[1]!] = m[2]!.replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
  }
  return out;
}

function writeEnv(name: string, values: Record<string, string>): string {
  const path = resolve(stackDir, name);
  writeFileSync(path, Object.entries(values).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join('\n') + '\n', { mode: 0o600 });
  return path;
}

// Connection details only (host/credentials) from the developer's environment.
const dev = existsSync(resolve(root, 'apps/server/.env')) ? parseEnvFile(resolve(root, 'apps/server/.env')) : {};
const databaseUrl = new URL(process.env['E2E_DATABASE_URL'] ?? dev['DATABASE_URL'] ?? 'postgresql://postgres:postgres@localhost:5432/postgres');
databaseUrl.pathname = '/aethirax_e2e';
const redisUrl = new URL(process.env['E2E_REDIS_URL'] ?? dev['REDIS_URL'] ?? 'redis://localhost:6379');
redisUrl.pathname = '/14';

const test = parseEnvFile(resolve(root, 'apps/server/.env.test'));
const serverEnv: Record<string, string> = {
  ...test,
  NODE_ENV: 'development',
  LOG_LEVEL: 'info',
  DATABASE_URL: databaseUrl.toString(),
  REDIS_URL: redisUrl.toString(),
  PORT: '5100',
  INTERNAL_API_PORT: '5101',
  GRPC_PORT: '50151',
  PUBLIC_ORIGIN: E2E.origin,
  ACCOUNT_API_RESOURCE: `${E2E.origin}/api/account/v1`,
  CORS_ORIGINS: E2E.origin,
  TRUSTED_PROXY_CIDRS: '127.0.0.1/32,::1/128',
  RESEND_API_URL: E2E.mailSink,
  GOOGLE_REDIRECT_URI: `${E2E.origin}/api/v1/auth/oauth/google/callback`,
  GITHUB_REDIRECT_URI: `${E2E.origin}/api/v1/auth/oauth/github/callback`,
  WEBHOOK_ALLOW_PRIVATE_TARGETS: 'true',
  TURNSTILE_SECRET_KEY: '',
  E2E_STATE_FILE: E2E.stateFile,
  MOCK_CLIENT_ORIGIN: E2E.mockOrigin,
};
delete serverEnv['TURNSTILE_SECRET_KEY'];
const serverEnvFile = writeEnv('server.env', serverEnv);
const webEnvFile = writeEnv('web.env', {
  NODE_ENV: 'production',
  PORT: '3100',
  PUBLIC_ORIGIN: E2E.origin,
  SERVER_INTERNAL_URL: 'http://127.0.0.1:5101',
  INTERNAL_API_SECRET: test['INTERNAL_API_SECRET'] ?? '',
  TRUSTED_PROXY_CIDRS: '127.0.0.1/32,::1/128',
});
const mockEnvFile = writeEnv('mock.env', {
  MOCK_CLIENT_PORT: '4100',
  MAIL_SINK_PORT: '4200',
  MOCK_CLIENT_ORIGIN: E2E.mockOrigin,
  E2E_STATE_FILE: E2E.stateFile,
  RESEND_API_KEY: test['RESEND_API_KEY'] ?? '',
});

const children: Subprocess[] = [];
let proxyStarted = false;

function run(name: string, cmd: string[], cwd: string, envFile: string): Subprocess {
  const log = Bun.file(resolve(stackDir, `${name}.log`));
  const child = Bun.spawn(['bun', '--no-env-file', `--env-file=${envFile}`, ...cmd], { cwd, stdout: log, stderr: log, env: { PATH: process.env['PATH'] ?? '', HOME: process.env['HOME'] ?? '' } });
  children.push(child);
  return child;
}

async function waitFor(url: string, name: string, timeoutMs = 60_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      if ((await fetch(url)).status < 500) return;
    } catch {
      // not up yet
    }
    await Bun.sleep(250);
  }
  throw new Error(`[e2e] ${name} did not start (see e2e/.stack/${name}.log)`);
}

async function shutdown(code = 0): Promise<never> {
  for (const child of children) child.kill();
  if (proxyStarted) Bun.spawnSync(['docker', 'stop', 'aethirax-e2e-proxy'], { stdout: 'ignore', stderr: 'ignore' });
  process.exit(code);
}
process.on('SIGINT', () => void shutdown());
process.on('SIGTERM', () => void shutdown());
process.on('SIGHUP', () => void shutdown());
process.on('exit', () => {
  for (const child of children) child.kill();
  if (proxyStarted) Bun.spawnSync(['docker', 'stop', 'aethirax-e2e-proxy'], { stdout: 'ignore', stderr: 'ignore' });
});

try {
  // 1. Web build (production bundle, the artefact under test).
  const build = Bun.spawnSync(['bunx', '--bun', 'react-router', 'build'], { cwd: resolve(root, 'apps/web'), stdout: 'ignore', stderr: 'pipe' });
  if (build.exitCode !== 0) throw new Error(`[e2e] web build failed: ${build.stderr.toString().slice(0, 500)}`);

  // 2. Database, Redis, fixtures.
  const prepare = Bun.spawnSync(['bun', '--no-env-file', `--env-file=${serverEnvFile}`, 'scripts/prepare-e2e.ts'], { cwd: resolve(root, 'apps/server'), stdout: 'pipe', stderr: 'pipe', env: { PATH: process.env['PATH'] ?? '', HOME: process.env['HOME'] ?? '' } });
  if (prepare.exitCode !== 0) throw new Error(`[e2e] prepare failed: ${prepare.stderr.toString().slice(0, 1500)}`);

  // 3. Processes.
  run('mock', ['src/main.ts'], resolve(root, 'apps/mock-client'), mockEnvFile);
  run('server', ['src/main.ts'], resolve(root, 'apps/server'), serverEnvFile);
  run('web', ['server.ts'], resolve(root, 'apps/web'), webEnvFile);
  await Promise.all([
    waitFor('http://127.0.0.1:4100/healthz', 'mock'),
    waitFor('http://127.0.0.1:5100/health/live', 'server'),
    waitFor('http://127.0.0.1:3100/healthz', 'web'),
  ]);

  // 4. Proxy (Caddy, pinned image) on the host network.
  Bun.spawnSync(['docker', 'rm', '-f', 'aethirax-e2e-proxy'], { stdout: 'ignore', stderr: 'ignore' });
  const proxy = Bun.spawnSync([
    'docker', 'run', '-d', '--rm', '--name', 'aethirax-e2e-proxy', '--network', 'host',
    '-v', `${resolve(root, 'infra/proxy/Caddyfile')}:/etc/caddy/Caddyfile:ro`,
    '-e', 'SITE_ADDRESS=:8080', '-e', 'SERVER_UPSTREAM=127.0.0.1:5100', '-e', 'WEB_UPSTREAM=127.0.0.1:3100',
    'caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d',
  ], { stdout: 'pipe', stderr: 'pipe' });
  if (proxy.exitCode !== 0) throw new Error(`[e2e] proxy failed: ${proxy.stderr.toString()}`);
  proxyStarted = true;
  await waitFor(`${E2E.origin}/healthz`, 'proxy');
  console.log('[e2e] stack ready');
  // Keep running until Playwright stops us.
  await new Promise(() => undefined);
} catch (err) {
  console.error(err instanceof Error ? err.message : err);
  await shutdown(1);
}
