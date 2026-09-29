/**
 * Integration tests: Priority 3 audit integrity.
 *
 * Requires the real test Postgres with migrations applied
 * (`bun run test:integration` prepares it).
 *
 * PrismaPromise is a lazy thenable, not a Promise, so raw queries are wrapped
 * in Promise.resolve() for `expect(...).rejects`.
 */
import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import { getPrismaClient, disconnectPrisma } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { PrismaAuditLogRepository } from '../../src/adapters/outbound/persistence/prisma-audit-log.repository.js';
import { PrismaAuditSubjectMapRepository } from '../../src/adapters/outbound/persistence/prisma-audit-subject-map.repository.js';
import { PrismaUserRepository } from '../../src/adapters/outbound/persistence/prisma-user.repository.js';

let prisma: ReturnType<typeof getPrismaClient>;
let auditRepo: PrismaAuditLogRepository;
let subjectMapRepo: PrismaAuditSubjectMapRepository;
let userId: string;

beforeAll(async () => {
  prisma = getPrismaClient();
  auditRepo = new PrismaAuditLogRepository(prisma);
  subjectMapRepo = new PrismaAuditSubjectMapRepository(prisma);

  const userRepo = new PrismaUserRepository(prisma);
  const user = await userRepo.create({
    id: crypto.randomUUID(),
    email: `audit-immutability-${Date.now()}@test.com`,
    passwordHash: 'hashed:irrelevant',
    firstName: 'Audit',
    lastName: 'Test',
  });
  userId = user.id;
});

afterAll(async () => {
  await disconnectPrisma();
});

describe('audit_logs immutability (Priority 3)', () => {
  it('rejects UPDATE at the database layer', async () => {
    const log = await auditRepo.create({
      id: crypto.randomUUID(),
      userId,
      eventType: 'login_success' as never,
      ipAddress: '203.0.113.1',
      userAgent: 'test-agent',
    });

    await expect(
      Promise.resolve(prisma.$executeRawUnsafe(`UPDATE audit_logs SET ip_address = '0.0.0.0' WHERE id = $1`, log.id)),
    ).rejects.toThrow(/append-only/);
  });

  it('rejects DELETE at the database layer', async () => {
    const log = await auditRepo.create({
      id: crypto.randomUUID(),
      userId,
      eventType: 'login_success' as never,
      ipAddress: '203.0.113.1',
      userAgent: 'test-agent',
    });

    await expect(
      Promise.resolve(prisma.$executeRawUnsafe(`DELETE FROM audit_logs WHERE id = $1`, log.id)),
    ).rejects.toThrow(/append-only/);
  });

  it('rejects TRUNCATE at the database layer', async () => {
    await expect(
      Promise.resolve(prisma.$executeRawUnsafe('TRUNCATE audit_logs')),
    ).rejects.toThrow(/append-only/);
    const count = await prisma.auditLog.count();
    expect(count).toBeGreaterThan(0);
  });

  it('pseudonymizing the subject map leaves audit_logs rows untouched', async () => {
    const log = await auditRepo.create({
      id: crypto.randomUUID(),
      userId,
      eventType: 'login_success' as never,
      ipAddress: '203.0.113.1',
      userAgent: 'test-agent',
    });

    await subjectMapRepo.upsert(userId, 'pre-deletion@example.com', '203.0.113.1');
    await subjectMapRepo.pseudonymize(userId);

    const subject = await subjectMapRepo.findByUserId(userId);
    expect(subject?.displayIdentifier).toBeNull();
    expect(subject?.pseudonymizedAt).not.toBeNull();

    const stillThere = await prisma.auditLog.findUnique({ where: { id: log.id } });
    expect(stillThere).not.toBeNull();
    expect(stillThere?.ip_address).toBe('203.0.113.1');
  });
});
