/**
 * Phase 1 baseline fixes, verified against real PostgreSQL and Redis.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, uniqueEmail, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { PrismaEmailOutboxRepository } from '../../src/adapters/outbound/persistence/prisma-email-outbox.repository.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

describe('NFKC password normalisation at verify time', () => {
  test('a password stored from a compatibility form logs in when typed in either form', async () => {
    // Full-width digits/letters normalise (NFKC) to ASCII.
    const fullWidth = 'ｐａｓｓｐｈｒａｓｅ　ｗｉｔｈ　ｆｕｌｌｗｉｄｔｈ　４２';
    const ascii = fullWidth.normalize('NFKC');
    expect(ascii).not.toBe(fullWidth);

    const jar = await h.newBrowser();
    const email = uniqueEmail('nfkc');
    const signup = await h.http('POST', '/api/v1/auth/signup', { jar, body: { email, password: fullWidth, first_name: 'N', last_name: 'F' } });
    expect(signup.status).toBe(201);

    for (const typed of [fullWidth, ascii]) {
      const login = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email, password: typed } });
      expect(login.status).toBe(200);
    }
  });
});

describe('email outbox lease ownership and terminal redaction', () => {
  test('a worker whose lease was reclaimed cannot overwrite the new owner\'s outcome', async () => {
    const prisma = getPrismaClient();
    const repo = new PrismaEmailOutboxRepository(prisma);
    const to = uniqueEmail('lease');
    await repo.enqueue({ toAddress: to, template: 'generic', payload: { subject: 's', html: '<p>h</p>', text: 't' } });

    const [first] = (await repo.claimBatch(50)).filter((r) => r.toAddress === to);
    expect(first?.leaseId).toBeString();

    // Simulate the stale-lease reclaim: the row looks abandoned for >10 min.
    await prisma.emailOutbox.update({ where: { id: first!.id }, data: { locked_at: new Date(Date.now() - 11 * 60_000) } });
    const [second] = (await repo.claimBatch(50)).filter((r) => r.toAddress === to);
    expect(second?.id).toBe(first!.id);
    expect(second?.leaseId).not.toBe(first!.leaseId);

    // The original worker finishes late: its write must be rejected.
    expect(await repo.markSent(first!.id, first!.leaseId!, {}, 'late-provider-id')).toBe(false);
    expect(await repo.markSent(second!.id, second!.leaseId!, {}, 'owner-provider-id')).toBe(true);
    const row = await prisma.emailOutbox.findUniqueOrThrow({ where: { id: first!.id } });
    expect(row.provider_message_id).toBe('owner-provider-id');
  });

  test('a permanently failed row has its sensitive payload redacted', async () => {
    const prisma = getPrismaClient();
    const repo = new PrismaEmailOutboxRepository(prisma);
    const to = uniqueEmail('redact');
    await repo.enqueue({ toAddress: to, template: 'verification_otp', payload: { otpEncrypted: { encrypted: true, kid: 'v1', ciphertext: 'secret-ciphertext' }, ipAddress: '127.0.0.1' } });
    const [row] = (await repo.claimBatch(50)).filter((r) => r.toAddress === to);
    await repo.markFailedOrRetry(row!.id, row!.leaseId!, 'provider rejected', null, { otpEncrypted: '[REDACTED]', ipAddress: '127.0.0.1' });
    const stored = await prisma.emailOutbox.findUniqueOrThrow({ where: { id: row!.id } });
    expect(stored.status).toBe('failed');
    expect(JSON.stringify(stored.payload)).not.toContain('secret-ciphertext');
  });
});

describe('deactivation revokes sessions through the Redis session version', () => {
  test('after an admin deactivates a user, the old cookie is invalid for legacy gRPC too', async () => {
    const { jar, userId } = await h.createVerifiedUser('deact');
    const cookie = jar.get(h.env.COOKIE_NAME)!;
    const before = await h.grpcCall<{ valid: boolean }>('ValidateSessionCookie', { signed_cookie_value: cookie });
    expect(before.valid).toBe(true);

    await h.container.rbacService.setUserActive(userId, false);

    const after = await h.grpcCall<{ valid: boolean; error_code: string }>('ValidateSessionCookie', { signed_cookie_value: cookie });
    expect(after.valid).toBe(false);
    const profile = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect(profile.status).toBe(401);
  });
});
