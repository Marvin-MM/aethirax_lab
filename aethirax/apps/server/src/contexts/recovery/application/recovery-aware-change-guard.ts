/**
 * §10.1: while a Path B recovery request is pending, e-mail, recovery-email
 * and second-factor changes are blocked for the account (an attacker who
 * started recovery must not be able to entrench themselves, and the owner's
 * notification channels must stay stable).
 */
import type { ISensitiveChangeGuard, SensitiveChange } from '../../identity/ports/sensitive-change-guard.port.js';
import type { IRecoveryRequestRepository } from '../ports/recovery.ports.js';
import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import { AuthError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export class RecoveryAwareChangeGuard implements ISensitiveChangeGuard {
  constructor(
    private readonly requests: IRecoveryRequestRepository,
    private readonly audit: IAuditLogRepository,
  ) {}

  async assertAllowed(userId: string, change: SensitiveChange): Promise<void> {
    const pending = await this.requests.findActiveForUser(userId);
    if (!pending) return;
    void this.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.SENSITIVE_CHANGE_BLOCKED,
      ipAddress: 'system',
      userAgent: 'aethirax',
      severity: 'warning',
      metadata: { change, recoveryRequestId: pending.id },
    });
    throw new AuthError(
      'This change is blocked while an account recovery request is pending. Cancel the request or wait for it to finish.',
      'ACCOUNT_RECOVERY_PENDING',
      409,
    );
  }
}
