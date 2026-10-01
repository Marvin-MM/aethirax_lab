/**
 * §12.1 — a change and the outbox rows it causes commit together, or not at
 * all (gap report R20).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { AuditEventType } from '../../src/shared/types/index.js';
import type { ProductEvent } from '../../src/contexts/events/ports/product-events.port.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

const auditCount = (userId: string, eventType: string): Promise<number> =>
  getPrismaClient().auditLog.count({ where: { user_id: userId, event_type: eventType } });

describe('unit of work', () => {
  test('a failure rolls back every repository write made inside it, and its audit rows', async () => {
    const { userId } = await h.createVerifiedUser('uow-rollback');
    const { uow, userRepo, auditRepo } = h.container;

    await expect(uow.run(async () => {
      await userRepo.update(userId, { firstName: 'Changed' });
      await auditRepo.create({ id: crypto.randomUUID(), userId, eventType: AuditEventType.PROFILE_UPDATED, ipAddress: '203.0.113.1', userAgent: 'test' });
      throw new Error('boom');
    })).rejects.toThrow('boom');

    expect((await userRepo.findById(userId))!.firstName).not.toBe('Changed');
    expect(await auditCount(userId, AuditEventType.PROFILE_UPDATED)).toBe(0);
  });

  test('a commit applies the writes; audit rows are written after the commit; nested runs join', async () => {
    const { userId } = await h.createVerifiedUser('uow-commit');
    const { uow, userRepo, auditRepo } = h.container;

    await uow.run(async () => {
      expect(uow.isActive()).toBe(true);
      await userRepo.update(userId, { firstName: 'Outer' });
      await uow.run(async () => {
        await userRepo.update(userId, { lastName: 'Inner' });
      });
      await auditRepo.create({ id: crypto.randomUUID(), userId, eventType: AuditEventType.PROFILE_UPDATED, ipAddress: '203.0.113.1', userAgent: 'test' });
      // Not yet visible outside the transaction.
      expect(await auditCount(userId, AuditEventType.PROFILE_UPDATED)).toBe(0);
    });
    expect(uow.isActive()).toBe(false);

    const user = await userRepo.findById(userId);
    expect(user!.firstName).toBe('Outer');
    expect(user!.lastName).toBe('Inner');
    expect(await auditCount(userId, AuditEventType.PROFILE_UPDATED)).toBe(1);
  });

  test('a lockdown whose product event cannot be written changes nothing in the database', async () => {
    const { userId } = await h.createVerifiedUser('uow-lockdown');
    const publisher = h.container.events.publisher;
    const original = publisher.publish.bind(publisher);
    publisher.publish = async (event: ProductEvent) => {
      if (event.type === 'user.security_lockdown') throw new Error('outbox unavailable');
      return original(event);
    };
    try {
      await expect(h.container.lifecycle.lockdown.lockdown(userId, 'security_report', { ipAddress: '203.0.113.1', userAgent: 'test' }))
        .rejects.toThrow('outbox unavailable');
    } finally {
      publisher.publish = original;
    }

    expect((await h.container.userRepo.findById(userId))!.credentialResetRequired).toBe(false);
    expect(await auditCount(userId, AuditEventType.SECURITY_LOCKDOWN)).toBe(0);

    // With the outbox healthy, the same lockdown applies in full.
    await h.container.lifecycle.lockdown.lockdown(userId, 'security_report', { ipAddress: '203.0.113.1', userAgent: 'test' });
    expect((await h.container.userRepo.findById(userId))!.credentialResetRequired).toBe(true);
    expect(await auditCount(userId, AuditEventType.SECURITY_LOCKDOWN)).toBe(1);
  });
});
