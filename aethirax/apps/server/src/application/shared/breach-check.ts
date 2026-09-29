/**
 * Shared breach-check enforcement for every flow that accepts a new password
 * (signup, password change, password reset, set-password).
 *
 * 1. The local blocklist (common, repetitive/sequential and context-specific
 *    passwords) is ALWAYS checked.
 * 2. The HaveIBeenPwned k-anonymity range check runs next.
 * 3. If HIBP is unavailable, the local blocklist is the fallback: the flow
 *    proceeds (NIST §5 "local blocklist fallback on outage") and a
 *    `password_breach_check_unavailable` audit event records that the
 *    password was only checked locally.
 */
import type { IBreachChecker, IAuditLogRepository } from '../../ports/outbound/index.js';
import { AuthError } from '../../shared/errors/index.js';
import { AuditEventType } from '../../shared/types/index.js';
import { isLocallyBlocklisted } from '../../domain/value-objects/password-blocklist.js';

const BREACHED_MESSAGE = 'This password is too common or has appeared in a known data breach. Please choose a different password.';

export async function assertPasswordNotBreached(params: {
  breachChecker: IBreachChecker;
  auditRepo: IAuditLogRepository;
  password: string;
  userId: string | null;
  ipAddress: string;
  userAgent: string;
  /** The user's own identifiers (e-mail local part, names) for the context-specific blocklist. */
  contextWords?: readonly string[];
}): Promise<void> {
  const normalized = params.password.normalize('NFKC');
  if (isLocallyBlocklisted(normalized, params.contextWords ?? [])) {
    throw new AuthError(BREACHED_MESSAGE, 'PASSWORD_BREACHED', 400);
  }

  const result = await params.breachChecker.check(normalized);

  if (result === 'breached') {
    throw new AuthError(BREACHED_MESSAGE, 'PASSWORD_BREACHED', 400);
  }

  if (result === 'unavailable') {
    void params.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.PASSWORD_BREACH_CHECK_UNAVAILABLE,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      severity: 'warning',
      metadata: { fallback: 'local_blocklist' },
    });
  }
}
