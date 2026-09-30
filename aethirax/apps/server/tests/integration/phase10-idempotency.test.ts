/**
 * Phase 10 — Idempotency-Key (§14.3) against real PostgreSQL.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, uniqueEmail, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

describe('Idempotency-Key (§14.3)', () => {
  test('same key + same body replays without a second side effect; a different body is 409', async () => {
    const { email } = await h.createVerifiedUser('idem-reset');
    const key = `reset-${crypto.randomUUID()}`;
    const jar = await h.newBrowser();
    const send = (body: Record<string, unknown>) => h.http('POST', '/api/v1/auth/password-reset/request', { jar, body, headers: { 'idempotency-key': key } });
    const before = await getPrismaClient().outboxEvent.count({ where: { to_address: email, template: 'password_reset_otp' } });

    const first = await send({ email });
    const second = await send({ email });
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    expect(second.body).toEqual(first.body);
    // Reset e-mails are enqueued off the request path (timing-safe); give it a moment.
    await Bun.sleep(300);
    expect(await getPrismaClient().outboxEvent.count({ where: { to_address: email, template: 'password_reset_otp' } })).toBe(before + 1);

    const conflict = await send({ email: uniqueEmail('someone-else') });
    // Different address → different scope: not a conflict, a fresh request.
    expect(conflict.status).toBe(200);
    const sameScopeDifferentBody = await send({ email: email.toUpperCase() });
    expect(sameScopeDifferentBody.status).toBe(409);
    expect((sameScopeDifferentBody.body as { error: { code: string } }).error.code).toBe('IDEMPOTENCY_KEY_REUSED');
  });

  test('without the header nothing changes; malformed keys are rejected', async () => {
    const { email } = await h.createVerifiedUser('idem-none');
    const jar = await h.newBrowser();
    expect((await h.http('POST', '/api/v1/auth/password-reset/request', { jar, body: { email } })).status).toBe(200);
    const bad = await h.http('POST', '/api/v1/auth/password-reset/request', { jar, body: { email }, headers: { 'idempotency-key': 'x' } });
    expect(bad.status).toBe(400);
  });

  test('records expire and are purged', async () => {
    await getPrismaClient().idempotencyKey.create({ data: { scope: 'test:purge', key: 'expired-key-1', request_hash: 'h', expires_at: new Date(Date.now() - 1000) } });
    expect(await h.container.idempotencyStore.purgeExpired()).toBeGreaterThanOrEqual(1);
    expect(await getPrismaClient().idempotencyKey.count({ where: { scope: 'test:purge' } })).toBe(0);
  });
});
