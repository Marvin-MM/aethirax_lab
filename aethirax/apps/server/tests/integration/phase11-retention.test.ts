/**
 * Phase 11 — data retention rules (docs/operations.md) against real PostgreSQL.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { RETENTION_DAYS, runRetention } from '../../src/infrastructure/jobs/retention.job.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const daysAgo = (days: number): Date => new Date(Date.now() - days * DAY_MS);

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

describe('Data retention job', () => {
  test('terminal outbox rows and delivery records past their window are purged; live rows stay', async () => {
    const prisma = getPrismaClient();
    const old = daysAgo(RETENTION_DAYS.outboxEvents + 1);
    const make = (status: 'sent' | 'dead_letter' | 'pending', created_at: Date) =>
      prisma.outboxEvent.create({
        // Scheduled in the future so no worker claims the rows mid-test.
        data: { kind: 'webhook', payload: {}, status, created_at, available_at: new Date(Date.now() + DAY_MS), template: 'retention_test' },
      });

    const oldSent = await make('sent', old);
    const oldDead = await make('dead_letter', old);
    const oldPending = await make('pending', old);
    const freshSent = await make('sent', new Date());
    const oldDelivery = await prisma.webhookDelivery.create({
      data: { outbox_event_id: oldDead.id, kind: 'webhook', attempt: 1, status: 'dead_letter', created_at: daysAgo(RETENTION_DAYS.webhookDeliveries + 1) },
    });
    const freshDelivery = await prisma.webhookDelivery.create({
      data: { outbox_event_id: freshSent.id, kind: 'webhook', attempt: 1, status: 'succeeded' },
    });

    const counts = await runRetention(prisma);
    expect(counts.outboxEvents).toBeGreaterThanOrEqual(2);

    const remaining = await prisma.outboxEvent.findMany({ where: { template: 'retention_test' }, select: { id: true } });
    const ids = remaining.map((r) => r.id);
    expect(ids).not.toContain(oldSent.id);
    expect(ids).not.toContain(oldDead.id);
    // Unsent rows are never purged, however old.
    expect(ids).toContain(oldPending.id);
    expect(ids).toContain(freshSent.id);

    expect(await prisma.webhookDelivery.findUnique({ where: { id: oldDelivery.id } })).toBeNull();
    expect(await prisma.webhookDelivery.findUnique({ where: { id: freshDelivery.id } })).not.toBeNull();
  });

  test('known devices not seen within the window are forgotten', async () => {
    const prisma = getPrismaClient();
    const { userId } = await h.createVerifiedUser('retention-devices');
    await prisma.userKnownDevice.createMany({
      data: [
        { user_id: userId, device_hash: 'a'.repeat(64), last_seen_at: daysAgo(RETENTION_DAYS.knownDevices + 1) },
        { user_id: userId, device_hash: 'b'.repeat(64), last_seen_at: new Date() },
      ],
    });

    await runRetention(prisma);

    const left = await prisma.userKnownDevice.findMany({ where: { user_id: userId, device_hash: { in: ['a'.repeat(64), 'b'.repeat(64)] } } });
    expect(left.map((d) => d.device_hash)).toEqual(['b'.repeat(64)]);
  });

  test('the audit trail is never touched', async () => {
    const prisma = getPrismaClient();
    const before = await prisma.auditLog.count();
    await runRetention(prisma, new Date(Date.now() + 10 * 365 * DAY_MS));
    expect(await prisma.auditLog.count()).toBe(before);
  });
});
