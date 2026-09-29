/**
 * Priority 6: shared breach-check enforcement for any flow that accepts a
 * new password (signup, password change, password reset). Never silently
 * skips the check — an 'unavailable' result blocks the flow rather than
 * assuming safety, while still distinguishing "breached" from "unknown".
 *
 * The concrete IBreachChecker is responsible for HIBP/cache/local fallback
 * behavior; this helper keeps every new-password flow fail-restricted.
 */
import type { IBreachChecker, IAuditLogRepository } from '../../ports/outbound/index.js';
import { AuthError } from '../../shared/errors/index.js';
import { AuditEventType } from '../../shared/types/index.js';

export async function assertPasswordNotBreached(params: {
  breachChecker: IBreachChecker;
  auditRepo: IAuditLogRepository;
  password: string;
  userId: string | null;
  ipAddress: string;
  userAgent: string;
}): Promise<void> {
  const result = await params.breachChecker.check(params.password);

  if (result === 'breached') {
    throw new AuthError(
      'This password has appeared in a known data breach. Please choose a different password.',
      'PASSWORD_BREACHED',
      400,
    );
  }

  if (result === 'unavailable') {
    void params.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.PASSWORD_BREACH_CHECK_UNAVAILABLE,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    throw new AuthError(
      'Password breach checking is temporarily unavailable. Please try again shortly.',
      'PASSWORD_CHECK_TEMPORARILY_UNAVAILABLE',
      503,
    );
  }
}
