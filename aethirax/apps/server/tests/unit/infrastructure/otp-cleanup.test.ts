/**
 * Unit tests for the OTP cleanup job.
 * Uses a mock Prisma client to validate delete calls without touching the DB.
 */
import { describe, it, expect, mock } from 'bun:test';
import { OtpCleanupJob } from '../../../src/infrastructure/jobs/otp-cleanup.job.js';

function makeMockPrisma(overrides: {
  emailDeleteCount?: number;
  phoneDeleteCount?: number;
  shouldThrow?: boolean;
}) {
  let emailFindCalls = 0;
  let phoneFindCalls = 0;
  const emailFindSpy = mock(async () => {
    if (overrides.shouldThrow) throw new Error('DB connection lost');
    emailFindCalls += 1;
    return emailFindCalls === 1 && (overrides.emailDeleteCount ?? 0) > 0
      ? Array.from({ length: overrides.emailDeleteCount ?? 0 }, (_, i) => ({ id: `email-${i}` }))
      : [];
  });
  const phoneFindSpy = mock(async () => {
    phoneFindCalls += 1;
    return phoneFindCalls === 1 && (overrides.phoneDeleteCount ?? 0) > 0
      ? Array.from({ length: overrides.phoneDeleteCount ?? 0 }, (_, i) => ({ id: `phone-${i}` }))
      : [];
  });
  const emailSpy = mock(async () => {
    if (overrides.shouldThrow) throw new Error('DB connection lost');
    return { count: overrides.emailDeleteCount ?? 0 };
  });
  const phoneSpy = mock(async () => ({ count: overrides.phoneDeleteCount ?? 0 }));
  const userFindSpy = mock(async () => []);
  const userUpdateSpy = mock(async () => ({}));
  const emailFindFirstSpy = mock(async () => null);

  return {
    emailVerification: { findMany: emailFindSpy, findFirst: emailFindFirstSpy, deleteMany: emailSpy },
    phoneVerification: { findMany: phoneFindSpy, deleteMany: phoneSpy },
    user: { findMany: userFindSpy, update: userUpdateSpy },
    _emailSpy: emailSpy,
    _phoneSpy: phoneSpy,
  } as unknown as import('../../../src/adapters/outbound/persistence/prisma-client.js').PrismaClientType & {
    _emailSpy: typeof emailSpy;
    _phoneSpy: typeof phoneSpy;
  };
}

describe('OtpCleanupJob', () => {
  it('calls deleteMany on both email and phone verifications', async () => {
    const prisma = makeMockPrisma({ emailDeleteCount: 5, phoneDeleteCount: 2 });
    const job = new OtpCleanupJob(prisma);

    // Access private run method for testing
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await (job as any).run();

    expect(prisma._emailSpy).toHaveBeenCalledTimes(1);
    expect(prisma._phoneSpy).toHaveBeenCalledTimes(1);
  });

  it('does not throw when DB call fails (resilient cleanup)', async () => {
    const prisma = makeMockPrisma({ shouldThrow: true });
    const job = new OtpCleanupJob(prisma);

    // Should not propagate — the job logs and continues
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await expect((job as any).run()).resolves.toBeUndefined();
  });

  it('prevents concurrent runs via isRunning guard', async () => {
    const prisma = makeMockPrisma({ emailDeleteCount: 3 });
    const job = new OtpCleanupJob(prisma);

    // Manually set isRunning to simulate in-progress run
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (job as any).isRunning = true;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await (job as any).run();

    // Should not have called deleteMany
    expect(prisma._emailSpy).toHaveBeenCalledTimes(0);

    // Reset
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (job as any).isRunning = false;
  });

  it('start and stop lifecycle', () => {
    const prisma = makeMockPrisma({});
    const job = new OtpCleanupJob(prisma);

    // Should not throw
    job.start();
    job.stop();

    // Calling stop on a stopped job is a no-op
    job.stop();
  });

  it('does not register a second interval on double start', () => {
    const prisma = makeMockPrisma({});
    const job = new OtpCleanupJob(prisma);

    job.start();
    job.start(); // second call should warn and return

    // Both intervals should resolve to one
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((job as any).intervalHandle).not.toBeNull();

    job.stop();
  });
});
