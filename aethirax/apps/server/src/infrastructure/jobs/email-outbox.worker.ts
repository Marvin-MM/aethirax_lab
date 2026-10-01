/**
 * Email outbox worker (Priority 13).
 * Polls email_outbox, claims a batch via SELECT ... FOR UPDATE SKIP LOCKED
 * (so multiple worker instances/replicas never double-send the same row),
 * renders the template, sends through Resend, and records the outcome.
 * Failures retry with exponential backoff up to a max attempt count, then
 * are marked 'failed'. A row's payload is redacted of sensitive fields
 * (e.g. raw OTPs) in the same write that marks it 'sent'.
 */
import type { IEmailOutboxRepository } from '../../ports/outbound/index.js';
import { ResendApiClient, ResendApiError } from '../../adapters/outbound/notification/resend-api.client.js';
import { renderOutboxEmail, redactSensitivePayloadFields } from '../../adapters/outbound/notification/render-outbox-email.js';
import { decryptSensitiveOutboxPayload, OutboxPayloadExpiredError } from '../../adapters/outbound/notification/outbox-payload-crypto.js';
import { logger } from '../logger.js';
import type { KeyLike } from '../../shared/crypto/key-ring.js';
import { withSpan } from '../observability/telemetry.js';

const POLL_INTERVAL_MS = 5000;
const BATCH_SIZE = 20;
const MAX_ATTEMPTS = 5;
const BACKOFF_BASE_MS = 30_000; // 30s, doubling per attempt, capped

export class EmailOutboxWorker {
  private intervalHandle: ReturnType<typeof setInterval> | null = null;
  private isRunning = false;

  constructor(
    private readonly outboxRepo: IEmailOutboxRepository,
    // Pick<>, not the concrete class, so tests can substitute a stub
    // without fighting TypeScript's private-field nominal typing.
    private readonly resendClient: Pick<ResendApiClient, 'send'>,
    private readonly brandName: string,
    private readonly outboxPayloadEncryptionKey: KeyLike,
  ) {}

  start(): void {
    if (this.intervalHandle !== null) {
      logger.warn('[EmailOutboxWorker] Already running — skipping start()');
      return;
    }

    logger.info({ pollIntervalMs: POLL_INTERVAL_MS, batchSize: BATCH_SIZE }, '[EmailOutboxWorker] Starting');

    void this.run();
    this.intervalHandle = setInterval(() => void this.run(), POLL_INTERVAL_MS);

    if (typeof this.intervalHandle === 'object' && 'unref' in this.intervalHandle) {
      (this.intervalHandle as { unref(): void }).unref();
    }
  }

  stop(): void {
    if (this.intervalHandle !== null) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = null;
      logger.info('[EmailOutboxWorker] Stopped');
    }
  }

  private async run(): Promise<void> {
    if (this.isRunning) return;
    this.isRunning = true;

    try {
      const batch = await withSpan('outbox email.claim', { 'outbox.kind': 'email' }, () => this.outboxRepo.claimBatch(BATCH_SIZE));
      if (batch.length === 0) return;

      logger.debug({ count: batch.length }, '[EmailOutboxWorker] Claimed batch');

      for (const row of batch) {
        // claimBatch always stamps a lease; a row without one is not ours.
        const leaseId = row.leaseId;
        if (!leaseId) continue;
        try {
          const payload = await decryptSensitiveOutboxPayload(row.payload, this.outboxPayloadEncryptionKey);
          const rendered = renderOutboxEmail(this.brandName, row.template, payload);
          const delivery = await this.resendClient.send({ to: row.toAddress, idempotencyKey: row.idempotencyKey ?? row.id, ...rendered });

          const owned = await this.outboxRepo.markSent(row.id, leaseId, redactSensitivePayloadFields(row.payload), delivery.id);
          if (!owned) logger.warn({ id: row.id }, '[EmailOutboxWorker] Lease lost before marking sent (delivery was idempotent)');
        } catch (err) {
          const attempts = row.attempts + 1;
          const message = err instanceof Error ? err.message : String(err);

          if (err instanceof OutboxPayloadExpiredError) {
            await this.outboxRepo.markFailedExpired(row.id, leaseId, message, redactSensitivePayloadFields(row.payload));
            logger.warn({ id: row.id, err: message }, '[EmailOutboxWorker] Sensitive payload expired before send; marked failed and redacted');
            continue;
          }

          if ((err instanceof ResendApiError && !err.retryable) || attempts >= MAX_ATTEMPTS) {
            // Terminal: redact in the same write so no sensitive material stays at rest.
            await this.outboxRepo.markFailedOrRetry(row.id, leaseId, message, null, redactSensitivePayloadFields(row.payload));
            logger.error({ id: row.id, attempts, err: message }, '[EmailOutboxWorker] Permanently failed');
          } else {
            const backoffMs = Math.min(BACKOFF_BASE_MS * 2 ** (attempts - 1), 30 * 60 * 1000);
            await this.outboxRepo.markFailedOrRetry(row.id, leaseId, message, new Date(Date.now() + backoffMs));
            logger.warn({ id: row.id, attempts, backoffMs, err: message }, '[EmailOutboxWorker] Retrying after backoff');
          }
        }
      }
    } catch (err) {
      logger.error({ err }, '[EmailOutboxWorker] Run failed');
    } finally {
      this.isRunning = false;
    }
  }
}
