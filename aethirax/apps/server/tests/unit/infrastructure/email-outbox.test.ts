/**
 * Priority 13: Resend email + outbox.
 * - Failed sends retry with backoff, then mark 'failed' after max attempts.
 * - Duplicate idempotency_key results in exactly one queued send.
 * - A row's payload is redacted of raw OTPs once it reaches 'sent'.
 * - SKIP LOCKED concurrency itself (claimBatch's row-level locking) is a
 *   real-Postgres behavior exercised by the repository's raw SQL, not
 *   something a mock can meaningfully prove — see prisma-email-outbox
 *   .repository.ts's claimBatch for the actual `FOR UPDATE SKIP LOCKED`.
 */
import { describe, test, expect } from 'bun:test';
import { EmailOutboxWorker } from '../../../src/infrastructure/jobs/email-outbox.worker.js';
import { redactSensitivePayloadFields, renderOutboxEmail } from '../../../src/adapters/outbound/notification/render-outbox-email.js';
import { ResendEmailClient } from '../../../src/adapters/outbound/notification/resend-email.client.js';
import { encryptOutboxSecret } from '../../../src/adapters/outbound/notification/outbox-payload-crypto.js';
import { createMockEmailOutboxRepo } from '../../helpers/mocks.js';

const OUTBOX_KEY = 'a'.repeat(64);

describe('ResendEmailClient (Priority 13: enqueue-only)', () => {
  test('sendVerificationOtp enqueues a pending row instead of sending immediately', async () => {
    const outboxRepo = createMockEmailOutboxRepo();
    const client = new ResendEmailClient(outboxRepo, OUTBOX_KEY);

    await client.sendVerificationOtp('a@example.com', '123456', '127.0.0.1');

    const rows = [...outboxRepo.rows.values()];
    expect(rows).toHaveLength(1);
    expect(rows[0]!.status).toBe('pending');
    expect(rows[0]!.template).toBe('verification_otp');
    expect(rows[0]!.payload['otp']).toBeUndefined();
    expect(rows[0]!.payload['otpEncrypted']).toBeTruthy();
  });
});

describe('renderOutboxEmail (Priority 13)', () => {
  test('renders a known template into subject/html/text', () => {
    const rendered = renderOutboxEmail('Aethirax', 'verification_otp', { otp: '042391', ipAddress: '127.0.0.1' });
    expect(rendered.subject).toContain('Verify your email');
    expect(rendered.html).toContain('042391');
    expect(rendered.text).toContain('042391');
  });

  test('throws on an unknown template rather than silently sending garbage', () => {
    expect(() => renderOutboxEmail('Aethirax', 'not-a-real-template', {})).toThrow();
  });
});

describe('redactSensitivePayloadFields (Priority 13)', () => {
  test('redacts the otp field, leaving other fields untouched', () => {
    const redacted = redactSensitivePayloadFields({ otp: '123456', ipAddress: '127.0.0.1' });
    expect(redacted['otp']).toBe('[REDACTED]');
    expect(redacted['ipAddress']).toBe('127.0.0.1');
  });
});

describe('EmailOutboxWorker (Priority 13)', () => {
  test('a successful send marks the row "sent" with the raw OTP redacted', async () => {
    const outboxRepo = createMockEmailOutboxRepo();
    await outboxRepo.enqueue({ toAddress: 'a@example.com', template: 'verification_otp', payload: { otp: '123456', ipAddress: '127.0.0.1' } });

    const sent: unknown[] = [];
    const resendStub = { send: async (input: unknown) => { sent.push(input); return { id: 'resend-message-1' }; } };
    const worker = new EmailOutboxWorker(outboxRepo, resendStub, 'Aethirax', OUTBOX_KEY);

    await (worker as unknown as { run(): Promise<void> }).run();

    expect(sent).toHaveLength(1);
    const row = [...outboxRepo.rows.values()][0]!;
    expect(row.status).toBe('sent');
    expect(row.payload['otp']).toBe('[REDACTED]');
    expect(row.sentAt).not.toBeNull();
  });

  test('a failing send retries with backoff, then is marked "failed" after the max attempt count', async () => {
    const outboxRepo = createMockEmailOutboxRepo();
    await outboxRepo.enqueue({ toAddress: 'a@example.com', template: 'welcome', payload: { firstName: 'Ada' } });
    const rowId = [...outboxRepo.rows.keys()][0]!;

    const resendStub = { send: async () => { throw new Error('Resend API down'); } };
    const worker = new EmailOutboxWorker(outboxRepo, resendStub, 'Aethirax', OUTBOX_KEY);
    const runOnce = () => (worker as unknown as { run(): Promise<void> }).run();

    // Force the row back to 'pending' before each run since claimBatch
    // marks it 'processing' and run() doesn't requeue it automatically in
    // this mock between iterations other than via markFailedOrRetry.
    for (let i = 0; i < 5; i++) {
      const current = outboxRepo.rows.get(rowId)!;
      outboxRepo.rows.set(rowId, { ...current, status: 'pending', availableAt: new Date() });
      await runOnce();
    }

    const finalRow = outboxRepo.rows.get(rowId)!;
    expect(finalRow.status).toBe('failed');
    expect(finalRow.attempts).toBe(5);
  });

  test('an expired OTP payload is marked failed and redacted without sending', async () => {
    const outboxRepo = createMockEmailOutboxRepo();
    await outboxRepo.enqueue({
      toAddress: 'a@example.com',
      template: 'verification_otp',
      payload: {
        otpEncrypted: await encryptOutboxSecret('123456', OUTBOX_KEY),
        otpExpiresAt: new Date(Date.now() - 1000).toISOString(),
        ipAddress: '127.0.0.1',
      },
    });

    const sent: unknown[] = [];
    const resendStub = { send: async (input: unknown) => { sent.push(input); return { id: 'resend-message-1' }; } };
    const worker = new EmailOutboxWorker(outboxRepo, resendStub, 'Aethirax', OUTBOX_KEY);

    await (worker as unknown as { run(): Promise<void> }).run();

    const row = [...outboxRepo.rows.values()][0]!;
    expect(sent).toHaveLength(0);
    expect(row.status).toBe('failed');
    expect(row.payload['otpEncrypted']).toBe('[REDACTED]');
  });
});

describe('Idempotency (Priority 13)', () => {
  test('a duplicate idempotency_key results in exactly one queued row', async () => {
    const outboxRepo = createMockEmailOutboxRepo();
    await outboxRepo.enqueue({ toAddress: 'a@example.com', template: 'welcome', payload: { firstName: 'Ada' }, idempotencyKey: 'signup-welcome-u1' });
    await outboxRepo.enqueue({ toAddress: 'a@example.com', template: 'welcome', payload: { firstName: 'Ada' }, idempotencyKey: 'signup-welcome-u1' });

    expect(outboxRepo.rows.size).toBe(1);
  });
});
