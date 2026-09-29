/**
 * Audit subject map IP retention job.
 *
 * audit_logs.ip_address is part of the immutable security audit trail (the
 * IP an event happened from is itself security-relevant history) and the
 * DB-level trigger added in migration 20260619100000_p3_audit_integrity
 * rejects UPDATE/DELETE on that table outright — so it is never retroactively
 * masked. Privacy-safe retention instead applies to audit_subject_map's
 * ip_last_seen column, which exists purely for live display/lookup and is
 * the one part of the audit model that is allowed to mutate.
 *
 * Runs on a configurable interval and truncates ip_last_seen for subject map
 * rows older than AUDIT_IP_RETENTION_DAYS.
 */
import type { PrismaClientType } from '../../adapters/outbound/persistence/prisma-client.js';
import { withDbRetry } from '../../adapters/outbound/persistence/db-retry.js';
import { logger } from '../logger.js';

const AUDIT_IP_MASK_INTERVAL_MS = 24 * 60 * 60 * 1000; // daily

export class AuditIpMaskJob {
  private intervalHandle: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly prisma: PrismaClientType,
    private readonly retentionDays: number,
  ) {}

  start(): void {
    if (this.intervalHandle !== null) {
      logger.warn('[AuditIpMaskJob] Already running — skipping start()');
      return;
    }

    logger.info(
      { intervalMs: AUDIT_IP_MASK_INTERVAL_MS, retentionDays: this.retentionDays },
      '[AuditIpMaskJob] Starting periodic audit_subject_map IP retention job',
    );

    void this.run();
    this.intervalHandle = setInterval(() => void this.run(), AUDIT_IP_MASK_INTERVAL_MS);

    if (typeof this.intervalHandle === 'object' && 'unref' in this.intervalHandle) {
      (this.intervalHandle as { unref(): void }).unref();
    }
  }

  stop(): void {
    if (this.intervalHandle !== null) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = null;
      logger.info('[AuditIpMaskJob] Stopped');
    }
  }

  private async run(): Promise<void> {
    const cutoff = new Date(Date.now() - this.retentionDays * 24 * 60 * 60 * 1000);

    try {
      const result = await withDbRetry(() =>
        this.prisma.auditSubjectMap.updateMany({
          where: { created_at: { lt: cutoff }, ip_last_seen: { not: null } },
          data: { ip_last_seen: null },
        }),
      );

      if (result.count > 0) {
        logger.info({ count: result.count }, '[AuditIpMaskJob] Masked stale ip_last_seen entries');
      }
    } catch (err) {
      logger.error({ err }, '[AuditIpMaskJob] Run failed');
    }
  }
}
