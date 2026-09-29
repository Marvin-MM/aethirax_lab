/**
 * Bootstraps Aethirax staff administrators from the configured allowlist
 * (SUPERADMIN_EMAILS / SUPERADMIN_USER_IDS). Promote-only: removing an
 * address from the allowlist never demotes anyone (demotion is an audited
 * Admin API action). Staff admin is unrelated to any product role and is
 * never exposed in tokens.
 */
import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export interface IStaffAdminRepository {
  /** Sets is_staff_admin=true for matching users that are not yet admins; returns the promoted user ids. */
  promote(emails: readonly string[], userIds: readonly string[]): Promise<string[]>;
}

export async function bootstrapStaffAdmins(
  repo: IStaffAdminRepository,
  audit: IAuditLogRepository,
  allowlist: { emails: readonly string[]; userIds: readonly string[] },
): Promise<number> {
  if (allowlist.emails.length === 0 && allowlist.userIds.length === 0) return 0;
  const promoted = await repo.promote(allowlist.emails.map((e) => e.toLowerCase()), allowlist.userIds);
  for (const userId of promoted) {
    await audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.STAFF_ADMIN_GRANTED,
      ipAddress: 'system',
      userAgent: 'bootstrap',
      actorType: 'system',
      severity: 'critical',
      metadata: { source: 'allowlist' },
    });
  }
  return promoted.length;
}
