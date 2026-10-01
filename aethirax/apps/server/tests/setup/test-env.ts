/**
 * Test preload (bunfig.toml → [test].preload). Runs before any test file is
 * imported, so it runs before env.ts validates configuration.
 *
 * Integration tests must never touch a developer's real database or Redis.
 * This preload forces:
 *   - DATABASE_URL → TEST_DATABASE_URL, or the developer's DATABASE_URL with
 *     the database name replaced by `aethirax_test`;
 *   - REDIS_URL    → TEST_REDIS_URL, or the developer's REDIS_URL on logical
 *     database 15.
 * It then refuses to continue unless the database name ends in `_test` and
 * the Redis database index is 15, so a misconfiguration fails loudly instead
 * of wiping real data.
 */
import { mkdirSync } from 'node:fs';
import { resolveTestDatabaseUrl, resolveTestRedisUrl } from './test-targets.js';

process.env['NODE_ENV'] = 'test';
process.env['DATABASE_URL'] = resolveTestDatabaseUrl(process.env);
process.env['REDIS_URL'] = resolveTestRedisUrl(process.env);

// Backend Quality Gate (§16): every log line goes to a file, and every raw
// secret the tests see is registered, so scripts/scan-logs.ts can prove no
// secret was ever logged.
const artifacts = new URL('../../test-artifacts/', import.meta.url).pathname;
process.env['LOG_CAPTURE_FILE'] ??= `${artifacts}logs.ndjson`;
process.env['AETHIRAX_SECRET_REGISTRY'] ??= `${artifacts}secrets.ndjson`;
// Most verbose level, so the scan covers everything the code can log.
process.env['LOG_LEVEL'] ??= 'debug';
mkdirSync(artifacts, { recursive: true });

// Tests that call the server with fetch directly (token endpoint, Account
// API) are covered too: secrets in local JSON responses are registered.
const originalFetch = globalThis.fetch;
globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
  const response = await originalFetch(input, init);
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  if (/^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(url) && (response.headers.get('content-type') ?? '').includes('json')) {
    const { registerSecretsIn } = await import('../helpers/secret-registry.js');
    response.clone().json().then(registerSecretsIn, () => undefined);
  }
  return response;
}) as typeof fetch;
