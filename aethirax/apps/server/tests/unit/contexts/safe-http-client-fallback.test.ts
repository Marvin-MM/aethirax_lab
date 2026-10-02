import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { SafeHttpClient } from '../../../src/contexts/events/adapters/http/safe-http-client.js';

let server: ReturnType<typeof Bun.serve>;
let hits = 0;

beforeAll(() => {
  // IPv4 only: nothing listens on ::1 at this port.
  server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => { hits++; return new Response(null, { status: 204 }); } });
});

afterAll(async () => {
  await server.stop(true);
});

describe('SafeHttpClient address fallback', () => {
  test('a refused connection on the first vetted address moves on to the next one, once', async () => {
    const client = new SafeHttpClient({
      allowPrivateTargets: true,
      timeoutMs: 2_000,
      resolve: async () => [{ address: '::1', family: 6 }, { address: '127.0.0.1', family: 4 }],
    });
    const res = await client.post(`http://receiver.test:${server.port}/hook`, 'x=1', { 'Content-Type': 'application/x-www-form-urlencoded' });
    expect(res.status).toBe(204);
    expect(hits).toBe(1);
  });

  test('blocked addresses are still refused before any connection', async () => {
    const client = new SafeHttpClient({ allowPrivateTargets: false, timeoutMs: 2_000, resolve: async () => [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }] });
    await expect(client.post('https://receiver.test/hook', 'x', {})).rejects.toThrow();
  });
});
