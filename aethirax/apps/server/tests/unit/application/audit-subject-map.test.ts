/**
 * Priority 3: audit integrity & privacy.
 * Signup populates the audit subject map; pseudonymization clears the
 * display identifier without touching the (separately enforced) immutable
 * audit_logs rows. This test exercises the application-level contract
 * against the mock repository — the DB-level immutability trigger itself
 * is covered by tests/integration (requires a real Postgres instance).
 */
import { describe, test, expect } from 'bun:test';
import { createMockAuditSubjectMapRepo } from '../../helpers/mocks.js';

describe('Audit subject map (Priority 3)', () => {
  test('upsert stores a display identifier that pseudonymize later clears', async () => {
    const repo = createMockAuditSubjectMapRepo();
    const userId = crypto.randomUUID();

    await repo.upsert(userId, 'user@example.com', '203.0.113.5');
    const before = await repo.findByUserId(userId);
    expect(before?.displayIdentifier).toBe('user@example.com');
    expect(before?.pseudonymizedAt).toBeNull();

    await repo.pseudonymize(userId);
    const after = await repo.findByUserId(userId);
    expect(after?.displayIdentifier).toBeNull();
    expect(after?.ipLastSeen).toBeNull();
    expect(after?.pseudonymizedAt).not.toBeNull();
  });

  test('pseudonymizing an unknown user is a no-op, not an error', async () => {
    const repo = createMockAuditSubjectMapRepo();
    await expect(repo.pseudonymize('does-not-exist')).resolves.toBeUndefined();
  });
});
