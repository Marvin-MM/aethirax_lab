/**
 * OTP cleanup job.
 * Runs on a configurable interval and deletes expired OTP records from the
 * database so the verifications table stays lean.
 *
 * Deletion is safe — any reference to an expired OTP during verification
 * will already be rejected by the use case before this job would run.
 */
import type { PrismaClientType } from '../../adapters/outbound/persistence/prisma-client.js';
import { withDbRetry } from '../../adapters/outbound/persistence/db-retry.js';
import { logger } from '../logger.js';
import { OTP_CLEANUP_INTERVAL_MS, OTP_CLEANUP_OLDER_THAN_HOURS } from '../../shared/constants.js';

export class OtpCleanupJob {
  private intervalHandle: ReturnType<typeof setInterval> | null = null;
  private isRunning = false;

  constructor(private readonly prisma: PrismaClientType) {}

  /**
   * Starts the periodic cleanup job.
   * Safe to call multiple times — only one interval will be registered.
   */
  start(): void {
    if (this.intervalHandle !== null) {
      logger.warn('[OtpCleanupJob] Already running — skipping start()');
      return;
    }

    logger.info(
      { intervalMs: OTP_CLEANUP_INTERVAL_MS, olderThanHours: OTP_CLEANUP_OLDER_THAN_HOURS },
      '[OtpCleanupJob] Starting periodic OTP cleanup job',
    );

    // Run once immediately, then on interval
    void this.run();
    this.intervalHandle = setInterval(() => void this.run(), OTP_CLEANUP_INTERVAL_MS);

    // Prevent the interval from keeping the process alive on shutdown
    if (typeof this.intervalHandle === 'object' && 'unref' in this.intervalHandle) {
      // Bun/Node timers have unref() to prevent keeping the process alive
      (this.intervalHandle as { unref(): void }).unref();
    }
  }

  /**
   * Stops the job and prevents the next scheduled run.
   */
  stop(): void {
    if (this.intervalHandle !== null) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = null;
      logger.info('[OtpCleanupJob] Stopped');
    }
  }

  /**
   * Execute a single cleanup pass. Idempotent — safe to call concurrently
   * (the isRunning guard prevents overlap).
   */
  private async run(): Promise<void> {
    if (this.isRunning) return;
    this.isRunning = true;

    try {
      const cutoff = new Date();
      cutoff.setHours(cutoff.getHours() - OTP_CLEANUP_OLDER_THAN_HOURS);

      let emailCount = 0;
      while (true) {
        const batch = await withDbRetry(() => this.prisma.emailVerification.findMany({
          where: { created_at: { lt: cutoff } },
          select: { id: true },
          take: 5000,
        }), { retries: 5, baseDelayMs: 1000, label: 'otp-cleanup email findMany' });
        if (batch.length === 0) break;

        const res = await withDbRetry(() => this.prisma.emailVerification.deleteMany({
          where: { id: { in: batch.map(b => b.id) } },
        }), { retries: 5, baseDelayMs: 1000, label: 'otp-cleanup email deleteMany' });
        emailCount += res.count;
      }

      // Also clean phone verifications
      let phoneCount = 0;
      while (true) {
        const batch = await withDbRetry(() => this.prisma.phoneVerification.findMany({
          where: { created_at: { lt: cutoff } },
          select: { id: true },
          take: 5000,
        }), { retries: 5, baseDelayMs: 1000, label: 'otp-cleanup phone findMany' });
        if (batch.length === 0) break;

        const res = await withDbRetry(() => this.prisma.phoneVerification.deleteMany({
          where: { id: { in: batch.map(b => b.id) } },
        }), { retries: 5, baseDelayMs: 1000, label: 'otp-cleanup phone deleteMany' });
        phoneCount += res.count;
      }

      const total = emailCount + phoneCount;
      if (total > 0) {
        logger.info(
          { emailCount, phoneCount, cutoff },
          '[OtpCleanupJob] Deleted expired OTP records in batches',
        );
      } else {
        logger.debug({ cutoff }, '[OtpCleanupJob] No expired OTP records to delete');
      }

      await this.clearAbandonedPendingEmails();
    } catch (err) {
      logger.error({ err }, '[OtpCleanupJob] Cleanup run failed');
    } finally {
      this.isRunning = false;
    }
  }

  /**
   * Priority 10: if a user's pending_email verification expired without
   * being used or superseded by a newer attempt, the change was abandoned
   * — clear pending_email so the active `email` (already untouched
   * throughout) is the only address shown going forward.
   */
  private async clearAbandonedPendingEmails(): Promise<void> {
    const usersWithPending = await withDbRetry(
      () => this.prisma.user.findMany({ where: { pending_email: { not: null } }, select: { id: true } }),
      { retries: 5, baseDelayMs: 1000, label: 'otp-cleanup pending-email findMany' },
    );

    let clearedCount = 0;
    for (const u of usersWithPending) {
      const activeVerification = await withDbRetry(
        () => this.prisma.emailVerification.findFirst({
          where: {
            user_id: u.id,
            type: 'email_change',
            used_at: null,
            superseded_at: null,
            expires_at: { gt: new Date() },
          },
        }),
        { retries: 5, baseDelayMs: 1000, label: 'otp-cleanup pending-email findFirst' },
      );

      if (!activeVerification) {
        await withDbRetry(
          () => this.prisma.user.update({ where: { id: u.id }, data: { pending_email: null } }),
          { retries: 5, baseDelayMs: 1000, label: 'otp-cleanup pending-email clear' },
        );
        clearedCount += 1;
      }
    }

    if (clearedCount > 0) {
      logger.info({ clearedCount }, '[OtpCleanupJob] Cleared abandoned pending_email changes');
    }
  }
}
