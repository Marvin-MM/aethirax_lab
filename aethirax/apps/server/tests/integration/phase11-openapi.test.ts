/**
 * Phase 11 — the OpenAPI documents in docs/openapi must describe exactly the
 * public HTTP surface the server registers (no undocumented route, no
 * documented route that does not exist).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { join } from 'node:path';
import { validateEnv } from '../../src/infrastructure/config/env.js';
import { initRedis, disconnectRedis } from '../../src/adapters/outbound/cache/redis-client.js';
import { createContainer } from '../../src/infrastructure/container.js';
import { createHttpServer } from '../../src/server.js';

const OPENAPI_DIR = join(import.meta.dir, '../../../../docs/openapi');
const SPECS = ['oidc.yaml', 'account-api.yaml', 'admin-api.yaml', 'legacy.yaml'];
const METHODS = ['get', 'post', 'put', 'patch', 'delete'];

interface OpenApiDoc {
  openapi: string;
  servers: { url: string }[];
  paths: Record<string, Record<string, { deprecated?: boolean }>>;
}

async function documentedOperations(): Promise<{ ops: Set<string>; docs: Record<string, OpenApiDoc> }> {
  const ops = new Set<string>();
  const docs: Record<string, OpenApiDoc> = {};
  for (const file of SPECS) {
    const doc = Bun.YAML.parse(await Bun.file(join(OPENAPI_DIR, file)).text()) as OpenApiDoc;
    docs[file] = doc;
    const base = new URL(doc.servers[0]!.url).pathname.replace(/\/$/, '');
    for (const [path, item] of Object.entries(doc.paths)) {
      for (const method of Object.keys(item).filter((m) => METHODS.includes(m))) {
        ops.add(`${method.toUpperCase()} ${base}${path.replace(/\{([^}]+)\}/g, ':$1')}`);
      }
    }
  }
  return { ops, docs };
}

let registered: Set<string>;

beforeAll(async () => {
  const env = validateEnv();
  const container = await createContainer(env, initRedis(env.REDIS_URL), {});
  const app = createHttpServer(env, container);
  registered = new Set(
    app.routes.filter((r) => METHODS.includes(r.method.toLowerCase())).map((r) => `${r.method} ${r.path}`),
  );
});

afterAll(async () => {
  await disconnectRedis();
});

describe('OpenAPI documents', () => {
  test('are OpenAPI 3.1', async () => {
    const { docs } = await documentedOperations();
    for (const doc of Object.values(docs)) expect(doc.openapi).toBe('3.1.0');
  });

  test('document every registered public route', async () => {
    const { ops } = await documentedOperations();
    expect([...registered].filter((r) => !ops.has(r)).sort()).toEqual([]);
  });

  test('document no route the server does not register', async () => {
    const { ops } = await documentedOperations();
    expect([...ops].filter((o) => !registered.has(o)).sort()).toEqual([]);
  });

  test('mark every legacy /api/v1 operation deprecated', async () => {
    const { docs } = await documentedOperations();
    const legacy = docs['legacy.yaml']!;
    for (const [path, item] of Object.entries(legacy.paths)) {
      if (!path.startsWith('/api/v1/') || path === '/api/v1/webhooks/resend') continue;
      for (const method of Object.keys(item).filter((m) => METHODS.includes(m))) {
        expect({ op: `${method} ${path}`, deprecated: item[method]!.deprecated === true }).toEqual({ op: `${method} ${path}`, deprecated: true });
      }
    }
  });
});
