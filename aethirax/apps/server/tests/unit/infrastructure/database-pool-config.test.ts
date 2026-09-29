import { describe, expect, it } from 'bun:test';
import { buildDatabasePoolConfig } from '../../../src/adapters/outbound/persistence/prisma-client.js';

describe('auth database pool configuration', () => {
  it('uses the bounded auth defaults and ignores legacy URL pool sizing', () => {
    const config = buildDatabasePoolConfig(
      'postgresql://user:pass@localhost:5432/auth?schema=public&connection_limit=40&pool_timeout=2',
      {},
    );

    expect(config.max).toBe(3);
    expect(config.idleTimeoutMillis).toBe(60_000);
    expect(config.connectionTimeoutMillis).toBe(5_000);
    expect(config.maxLifetimeSeconds).toBe(1_800);
    expect(config.connectionString).not.toContain('connection_limit');
    expect(config.connectionString).not.toContain('pool_timeout');
  });

  it('honours explicit DB_POOL settings', () => {
    const config = buildDatabasePoolConfig('postgresql://user:pass@localhost:5432/auth', {
      DB_POOL_MAX: '7',
      DB_POOL_IDLE_TIMEOUT_MS: '90000',
      DB_POOL_CONNECTION_TIMEOUT_MS: '8000',
      DB_POOL_MAX_LIFETIME_SECONDS: '2400',
    });

    expect(config.max).toBe(7);
    expect(config.idleTimeoutMillis).toBe(90_000);
    expect(config.connectionTimeoutMillis).toBe(8_000);
    expect(config.maxLifetimeSeconds).toBe(2_400);
  });

  // Prisma's driver-adapter path sends JS Dates as naive UTC wall-clock
  // strings, which the server then interprets in its own TimeZone. Without
  // this every app-written timestamp is offset from server time by the host's
  // UTC offset, so the email outbox's `available_at <= NOW()` and its
  // stale-lock reclaim both misfire — a security email can be re-sent.
  it('pins every session to UTC so app timestamps agree with server time', () => {
    for (const environment of [{}, { DB_POOL_MAX: '7' }, { TZ: 'Africa/Kampala' }]) {
      const config = buildDatabasePoolConfig('postgresql://user:pass@localhost:5432/auth', environment);
      expect(config.options).toBe('-c timezone=UTC');
    }
  });
});
