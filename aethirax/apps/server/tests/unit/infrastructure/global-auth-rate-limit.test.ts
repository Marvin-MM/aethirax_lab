import { describe, it, expect } from 'bun:test';
import Elysia from 'elysia';
import { createGlobalAuthRateLimitPlugin } from '../../../src/adapters/inbound/http/middleware/global-auth-rate-limit.middleware.js';
import { FailsafeRateLimiter } from '../../../src/adapters/outbound/cache/failsafe-rate-limiter.js';
import { InMemoryRateLimiter } from '../../../src/adapters/outbound/cache/in-memory-rate-limiter.js';
import { createMockRateLimiter } from '../../helpers/mocks.js';

describe('Global auth rate limit middleware', () => {
  it('returns 429 for auth routes after the global limit', async () => {
    const limiter = createMockRateLimiter({
      check: async () => ({ allowed: false, remaining: 0, resetAt: new Date(Date.now() + 60000) }),
    });
    const app = new Elysia()
      .use(createGlobalAuthRateLimitPlugin({
        rateLimiter: limiter,
        max: 1,
        windowMs: 60000,
        isTrustedProxy: () => false,
      }))
      .post('/api/v1/auth/login', () => ({ ok: true }));

    const response = await app.handle(new Request('http://localhost/api/v1/auth/login', { method: 'POST' }));
    const body = await response.json() as { error: { code: string } };

    expect(response.status).toBe(429);
    expect(body.error.code).toBe('RATE_LIMIT_EXCEEDED');
  });

  it('does not limit OPTIONS or health routes', async () => {
    const checkedKeys: string[] = [];
    const limiter = createMockRateLimiter({
      check: async (key) => {
        checkedKeys.push(key);
        return { allowed: false, remaining: 0, resetAt: new Date(Date.now() + 60000) };
      },
    });
    const app = new Elysia()
      .use(createGlobalAuthRateLimitPlugin({
        rateLimiter: limiter,
        max: 1,
        windowMs: 60000,
        isTrustedProxy: () => false,
      }))
      .options('/api/v1/auth/login', () => ({ ok: true }))
      .get('/health/ready', () => ({ ok: true }));

    const options = await app.handle(new Request('http://localhost/api/v1/auth/login', { method: 'OPTIONS' }));
    const health = await app.handle(new Request('http://localhost/health/ready'));

    expect(options.status).toBe(200);
    expect(health.status).toBe(200);
    expect(checkedKeys).toEqual([]);
  });

  it('uses the stricter in-memory fallback when Redis limiting is unavailable', async () => {
    const limiter = new FailsafeRateLimiter(
      createMockRateLimiter({
        check: async () => ({ allowed: true, remaining: 99, resetAt: new Date(Date.now() + 60000) }),
      }),
      new InMemoryRateLimiter(),
      () => true,
    );
    const app = new Elysia()
      .use(createGlobalAuthRateLimitPlugin({
        rateLimiter: limiter,
        max: 2,
        windowMs: 60000,
        isTrustedProxy: () => false,
      }))
      .post('/api/v1/auth/login', () => ({ ok: true }));

    const first = await app.handle(new Request('http://localhost/api/v1/auth/login', { method: 'POST' }));
    const second = await app.handle(new Request('http://localhost/api/v1/auth/login', { method: 'POST' }));

    expect(first.status).toBe(200);
    expect(second.status).toBe(429);
  });
});
