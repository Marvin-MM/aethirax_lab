import { describe, expect, test } from 'bun:test';
import { dueActions, finalNoticeAt, halfwayAt, RECOVERY_COMPLETION_WINDOW_MS, type RecoveryRequest } from '../../../src/contexts/recovery/domain/recovery-request.js';
import { formatSecurityCode, generateSecurityCode, normalizeSecurityCode } from '../../../src/contexts/recovery/domain/security-code.js';

const DAY = 24 * 60 * 60 * 1000;
const requestedAt = new Date('2026-10-01T00:00:00Z');

function request(overrides: Partial<RecoveryRequest> = {}): RecoveryRequest {
  return {
    id: 'r1', userId: 'u1', status: 'pending_wait', channel: 'recovery_email',
    requestedAt, availableAt: new Date(requestedAt.getTime() + 5 * DAY),
    completedAt: null, cancelledAt: null, cancelReason: null, halfwayNotifiedAt: null, finalNotifiedAt: null,
    ...overrides,
  };
}

describe('Path B schedule (§10.1)', () => {
  test('halfway and T-24h notice times', () => {
    expect(halfwayAt(request()).toISOString()).toBe('2026-10-03T12:00:00.000Z');
    expect(finalNoticeAt(request()).toISOString()).toBe('2026-10-05T00:00:00.000Z');
  });
  test('nothing is due at the start', () => {
    expect(dueActions(request(), new Date(requestedAt.getTime() + DAY))).toEqual([]);
  });
  test('notices are due once each; readiness after the wait', () => {
    expect(dueActions(request(), new Date(requestedAt.getTime() + 3 * DAY))).toEqual(['halfway_notice']);
    expect(dueActions(request({ halfwayNotifiedAt: new Date() }), new Date(requestedAt.getTime() + 4.5 * DAY))).toEqual(['final_notice']);
    expect(dueActions(request({ halfwayNotifiedAt: new Date(), finalNotifiedAt: new Date() }), new Date(requestedAt.getTime() + 5 * DAY))).toEqual(['mark_ready']);
  });
  test('support requests never become ready by themselves', () => {
    const due = dueActions(request({ channel: 'support', halfwayNotifiedAt: new Date(), finalNotifiedAt: new Date() }), new Date(requestedAt.getTime() + 6 * DAY));
    expect(due).not.toContain('mark_ready');
  });
  test('an unfinished request expires after the completion window', () => {
    const late = new Date(requestedAt.getTime() + 5 * DAY + RECOVERY_COMPLETION_WINDOW_MS);
    expect(dueActions(request({ status: 'ready', halfwayNotifiedAt: new Date(), finalNotifiedAt: new Date() }), late)).toEqual(['expire']);
    expect(dueActions(request({ status: 'cancelled' }), late)).toEqual([]);
  });
});

describe('12-digit security codes', () => {
  test('generated codes are 12 digits and shown grouped', () => {
    const code = generateSecurityCode();
    expect(code).toMatch(/^\d{12}$/);
    expect(formatSecurityCode('123456789012')).toBe('1234 5678 9012');
  });
  test('user input tolerates spaces and dashes only', () => {
    expect(normalizeSecurityCode(' 1234 5678-9012 ')).toBe('123456789012');
    expect(normalizeSecurityCode('1234 5678 901')).toBeNull();
    expect(normalizeSecurityCode('1234a5678b9012')).toBeNull();
  });
});
