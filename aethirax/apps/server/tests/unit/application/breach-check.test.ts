import { describe, expect, test } from 'bun:test';
import { assertPasswordNotBreached } from '../../../src/application/shared/breach-check.js';
import { createMockAuditRepo } from '../../helpers/mocks.js';
import type { BreachCheckResult } from '../../../src/ports/outbound/index.js';

function checker(result: BreachCheckResult) {
  return { check: async () => result };
}

const base = { userId: 'u1', ipAddress: '127.0.0.1', userAgent: 'ua' };

describe('assertPasswordNotBreached', () => {
  test('rejects a password found by HIBP', async () => {
    await expect(assertPasswordNotBreached({ ...base, breachChecker: checker('breached'), auditRepo: createMockAuditRepo(), password: 'long unique passphrase here' }))
      .rejects.toMatchObject({ code: 'PASSWORD_BREACHED' });
  });

  test('HIBP outage falls back to the local blocklist: a blocklisted password is still rejected', async () => {
    await expect(assertPasswordNotBreached({ ...base, breachChecker: checker('unavailable'), auditRepo: createMockAuditRepo(), password: 'passwordpassword' }))
      .rejects.toMatchObject({ code: 'PASSWORD_BREACHED' });
  });

  test('HIBP outage + locally acceptable password → allowed, with a warning audit event', async () => {
    const events: Array<{ eventType: string; severity?: string }> = [];
    const auditRepo = createMockAuditRepo({
      create: async (input) => {
        events.push({ eventType: input.eventType, ...(input.severity && { severity: input.severity }) });
        return { id: input.id } as never;
      },
    });
    await expect(assertPasswordNotBreached({ ...base, breachChecker: checker('unavailable'), auditRepo, password: 'violet lantern drifts past quiet harbours' }))
      .resolves.toBeUndefined();
    expect(events.some((e) => e.eventType === 'password_breach_check_unavailable' && e.severity === 'warning')).toBe(true);
  });

  test('context words are enforced even when HIBP says safe', async () => {
    await expect(assertPasswordNotBreached({ ...base, breachChecker: checker('safe'), auditRepo: createMockAuditRepo(), password: 'lovelace19151815', contextWords: ['lovelace'] }))
      .rejects.toMatchObject({ code: 'PASSWORD_BREACHED' });
  });
});
