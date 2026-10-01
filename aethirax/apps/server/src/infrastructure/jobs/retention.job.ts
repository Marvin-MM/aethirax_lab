/**
 * Data retention job (docs/operations.md, "Retention per table").
 *
 * Deletes rows that no flow reads any more once their window has passed.
 * Tables with their own purge (OTPs, security codes, e-mail change history,
 * idempotency keys) or their own lifecycle (hard delete) are handled
 * elsewhere; audit_logs and terms_acceptances are never deleted.
 *
 * Every rule is a single idempotent deleteMany, so overlapping replicas are
 * harmless.
 */
import type { PrismaClientType } from '../../adapters/outbound/persistence/prisma-client.js';
import { withDbRetry } from '../../adapters/outbound/persistence/db-retry.js';
import { logger } from '../logger.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const RETENTION_INTERVAL_MS = DAY_MS;

/** Retention windows in days; docs/operations.md mirrors these values. */
export const RETENTION_DAYS = {
  /** Terminal outbox rows (payloads are already redacted). */
  outboxEvents: 30,
  /** Per-attempt delivery records, kept for dead-letter review. */
  webhookDeliveries: 30,
  /** Refresh tokens past their idle or absolute expiry. */
  refreshTokens: 30,
  /** Revoked grants (their refresh tokens cascade). */
  revokedGrants: 90,
  /** Known devices not seen for this long trigger a new-device notice again. */
  knownDevices: 365,
  /** Resend delivery webhooks. */
  emailDeliveryEvents: 90,
  /** Closed Path B recovery requests (completed, cancelled, expired). */
  closedRecoveryRequests: 365,
  /** Reviewed "this wasn't me" reports. */
  reviewedSecurityReports: 730,
} as const;

export type RetentionCounts = Record<keyof typeof RETENTION_DAYS, number>;

export async function runRetention(prisma: PrismaClientType, now: Date = new Date()): Promise<RetentionCounts> {
  const before = (days: number): Date => new Date(now.getTime() - days * DAY_MS);
  const d = RETENTION_DAYS;

  const rules: { [K in keyof RetentionCounts]: () => Promise<{ count: number }> } = {
    outboxEvents: () => prisma.outboxEvent.deleteMany({
      where: { status: { in: ['sent', 'failed', 'dead_letter'] }, created_at: { lt: before(d.outboxEvents) } },
    }),
    webhookDeliveries: () => prisma.webhookDelivery.deleteMany({ where: { created_at: { lt: before(d.webhookDeliveries) } } }),
    refreshTokens: () => prisma.oAuthRefreshToken.deleteMany({
      where: { OR: [{ idle_expires_at: { lt: before(d.refreshTokens) } }, { absolute_expires_at: { lt: before(d.refreshTokens) } }] },
    }),
    revokedGrants: () => prisma.oAuthGrant.deleteMany({ where: { revoked_at: { lt: before(d.revokedGrants) } } }),
    knownDevices: () => prisma.userKnownDevice.deleteMany({ where: { last_seen_at: { lt: before(d.knownDevices) } } }),
    emailDeliveryEvents: () => prisma.emailDeliveryEvent.deleteMany({ where: { created_at: { lt: before(d.emailDeliveryEvents) } } }),
    closedRecoveryRequests: () => prisma.accountRecoveryRequest.deleteMany({
      where: { status: { in: ['completed', 'cancelled', 'expired'] }, requested_at: { lt: before(d.closedRecoveryRequests) } },
    }),
    reviewedSecurityReports: () => prisma.securityReport.deleteMany({
      where: { status: 'reviewed', created_at: { lt: before(d.reviewedSecurityReports) } },
    }),
  };

  const counts = {} as RetentionCounts;
  for (const [name, rule] of Object.entries(rules) as [keyof RetentionCounts, () => Promise<{ count: number }>][]) {
    try {
      counts[name] = (await withDbRetry(rule, { label: `retention ${name}` })).count;
    } catch (err) {
      counts[name] = 0;
      logger.error({ err, rule: name }, '[RetentionJob] Rule failed');
    }
  }
  return counts;
}

export class RetentionJob {
  private intervalHandle: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly prisma: PrismaClientType) {}

  start(): void {
    if (this.intervalHandle !== null) return;
    void this.run();
    this.intervalHandle = setInterval(() => void this.run(), RETENTION_INTERVAL_MS);
    this.intervalHandle.unref();
  }

  stop(): void {
    if (this.intervalHandle !== null) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = null;
    }
  }

  private async run(): Promise<void> {
    const counts = await runRetention(this.prisma);
    const deleted = Object.fromEntries(Object.entries(counts).filter(([, n]) => n > 0));
    if (Object.keys(deleted).length > 0) logger.info({ deleted }, '[RetentionJob] Purged expired rows');
  }
}
