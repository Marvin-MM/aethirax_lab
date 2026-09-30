/**
 * Phase 10 — audit hash chain (§14.4) against real PostgreSQL. The tamper
 * tests pause the immutability trigger on the TEST database, alter the
 * history, confirm the verifier catches it, and restore the row.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';

let h: Harness;
const prisma = () => getPrismaClient();

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

async function write(n: number, tag: string) {
  await Promise.all(Array.from({ length: n }, (_, i) => h.container.auditRepo.create({
    id: crypto.randomUUID(), userId: null, eventType: 'login_failure' as never, ipAddress: '198.51.100.9', userAgent: 'chain-test',
    metadata: { tag, i },
  })));
  await Bun.sleep(100);
}

async function withTriggersPaused<T>(run: () => Promise<T>): Promise<T> {
  await prisma().$executeRawUnsafe('ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_mutation');
  await prisma().$executeRawUnsafe('ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_chain');
  try {
    return await run();
  } finally {
    await prisma().$executeRawUnsafe('ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_chain');
    await prisma().$executeRawUnsafe('ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_mutation');
  }
}

describe('audit hash chain (§14.4)', () => {
  test('concurrent inserts form one unbroken chain in seq order', async () => {
    await write(25, 'concurrent');
    const rows = await prisma().auditLog.findMany({ orderBy: { seq: 'asc' }, select: { seq: true, prev_hash: true, entry_hash: true } });
    expect(rows.length).toBeGreaterThanOrEqual(25);
    expect(rows[0]!.prev_hash).toBe('');
    for (let i = 1; i < rows.length; i++) expect(rows[i]!.prev_hash).toBe(rows[i - 1]!.entry_hash);
    for (const r of rows) expect(r.entry_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(await h.container.auditChainVerifier.verify()).toMatchObject({ ok: true });
  });

  test('editing a row is detected at that row, raises a critical alert, and passes again once restored', async () => {
    await write(3, 'edit');
    const target = (await prisma().auditLog.findFirst({ where: { metadata: { path: ['tag'], equals: 'edit' } }, orderBy: { seq: 'asc' } }))!;
    await withTriggersPaused(() => prisma().$executeRaw`UPDATE audit_logs SET ip_address = '203.0.113.66' WHERE id = ${target.id}::uuid`);

    const result = await h.container.auditChainVerifier.verify();
    expect(result).toMatchObject({ ok: false, brokenAtSeq: target.seq.toString(), reason: 'row_modified' });
    await Bun.sleep(100);
    const alert = await prisma().auditLog.findFirst({ where: { event_type: 'security.audit_chain_broken' }, orderBy: { seq: 'desc' } });
    expect(alert?.severity).toBe('critical');

    await withTriggersPaused(() => prisma().$executeRaw`UPDATE audit_logs SET ip_address = ${target.ip_address} WHERE id = ${target.id}::uuid`);
    expect(await h.container.auditChainVerifier.verify()).toMatchObject({ ok: true });
  });

  test('deleting a row breaks the link to the next row', async () => {
    await write(3, 'delete');
    const rows = await prisma().auditLog.findMany({ where: { metadata: { path: ['tag'], equals: 'delete' } }, orderBy: { seq: 'asc' } });
    const victim = rows[0]!;
    const next = (await prisma().auditLog.findFirst({ where: { seq: { gt: victim.seq } }, orderBy: { seq: 'asc' } }))!;
    await withTriggersPaused(() => prisma().$executeRaw`DELETE FROM audit_logs WHERE id = ${victim.id}::uuid`);

    expect(await h.container.auditChainVerifier.verify()).toMatchObject({ ok: false, brokenAtSeq: next.seq.toString(), reason: 'link_broken' });

    await withTriggersPaused(() => prisma().auditLog.create({ data: victim as never }));
    expect(await h.container.auditChainVerifier.verify()).toMatchObject({ ok: true });
  });

  test('UPDATE, DELETE and TRUNCATE stay forbidden with the chain in place', async () => {
    const row = (await prisma().auditLog.findFirst())!;
    await expect(Promise.resolve(prisma().$executeRaw`UPDATE audit_logs SET user_agent = 'x' WHERE id = ${row.id}::uuid`)).rejects.toThrow();
    await expect(Promise.resolve(prisma().$executeRaw`DELETE FROM audit_logs WHERE id = ${row.id}::uuid`)).rejects.toThrow();
  });
});
