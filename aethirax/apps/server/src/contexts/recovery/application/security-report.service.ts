/**
 * "This wasn't me" (§10.2) and the e-mail change revert (§10.3).
 *
 * Both are unauthenticated by design (the account may be compromised): the
 * user proves they received a notification by presenting its 12-digit code
 * together with the address it was sent to. Failures are generic and
 * separately rate-limited per IP and per address.
 */
import type { AccountLockdownService } from './account-lockdown.service.js';
import type { SecurityCodeService } from './security-code.service.js';
import type { IEmailChangeHistoryRepository, ISecurityReportRepository } from '../ports/recovery.ports.js';
import { generateSecurityCode, SECURITY_CODE_TTL_SECONDS } from '../domain/security-code.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import { maskEmail } from '../../notification/domain/security-notification.js';
import type { IProductEventPublisher } from '../../events/ports/product-events.port.js';
import type { IRecoveryEmailRepository } from '../../identity/ports/recovery-email.port.js';
import type { IAuditLogRepository, IAuditSubjectMapRepository, IRateLimiter, IUserRepository } from '../../../ports/outbound/index.js';
import { AuthError, RateLimitError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import type { IBotProtection } from '../../platform/ports/bot-protection.port.js';
import { immediateUnitOfWork, type IUnitOfWork } from '../../platform/ports/unit-of-work.port.js';

export interface RequestMeta {
  ipAddress: string;
  userAgent: string;
}

class SecurityCodeInvalidError extends AuthError {
  constructor() {
    super('That code is not valid for this e-mail address, or it has expired.', 'SECURITY_CODE_INVALID', 400);
  }
}

export class SecurityReportService {
  constructor(
    private readonly deps: {
      users: IUserRepository;
      codes: SecurityCodeService;
      reports: ISecurityReportRepository;
      history: IEmailChangeHistoryRepository;
      recoveryEmails: IRecoveryEmailRepository;
      lockdown: AccountLockdownService;
      notifier: ISecurityNotifier;
      events: IProductEventPublisher;
      auditSubjects: IAuditSubjectMapRepository;
      audit: IAuditLogRepository;
      rateLimiter: IRateLimiter;
      rate: { perIp: { max: number; windowMs: number }; perEmail: { max: number; windowMs: number } };
      /** Adaptive Turnstile challenge (§14.1). */
      bot?: IBotProtection;
      uow?: IUnitOfWork;
    },
  ) {}

  private get uow(): IUnitOfWork {
    return this.deps.uow ?? immediateUnitOfWork;
  }

  // ---------------------------------------------------------------------------
  // "This wasn't me"
  // ---------------------------------------------------------------------------
  async report(emailInput: string, code: string, meta: RequestMeta, turnstileToken?: string): Promise<void> {
    const email = emailInput.trim().toLowerCase();
    await this.rateLimit('report', email, meta);
    await this.deps.bot?.guard('security_report', { ip: meta.ipAddress, account: email, token: turnstileToken ?? null });

    // The code may have been sent to the current address, or to an address
    // an attacker has just replaced (open revert window).
    const candidates = new Set<string>();
    const current = await this.deps.users.findByEmail(email);
    if (current) candidates.add(current.id);
    for (const record of await this.deps.history.findOpenByOldEmail(email, new Date())) candidates.add(record.userId);
    for (const id of await this.deps.recoveryEmails.findUserIdsByActiveEmail(email)) candidates.add(id);

    // Consuming the code, the report, the lockdown and its notice commit
    // together: if any step fails, the code still works for a retry.
    const userId = await this.uow.run(async () => {
      for (const candidate of candidates) {
        if (!(await this.deps.codes.consume(candidate, 'report', code))) continue;
        await this.deps.reports.create({ userId: candidate, notificationType: null, ipAddress: meta.ipAddress, userAgent: meta.userAgent });
        await this.deps.lockdown.lockdown(candidate, 'security_report', meta);
        const user = await this.deps.users.findById(candidate);
        if (user) {
          await this.deps.notifier.notify({
            type: 'security_lockdown',
            userId: candidate,
            recipients: [...new Set([user.email, email])],
            occurredAt: new Date(),
            eventId: crypto.randomUUID(),
            details: { ipAddress: meta.ipAddress },
          });
        }
        return candidate;
      }
      return null;
    });
    if (!userId) {
      this.auditFailure(current?.id ?? null, 'report', meta);
      await this.deps.bot?.recordFailure('security_report', meta.ipAddress, email);
      throw new SecurityCodeInvalidError();
    }
  }

  // ---------------------------------------------------------------------------
  // E-mail change revert window (§10.3)
  // ---------------------------------------------------------------------------
  /**
   * Called when an e-mail change completes: the OLD address receives a
   * 12-digit revert code (7 days); the NEW address a plain confirmation.
   */
  recordEmailChange(user: { id: string }, oldEmail: string, newEmail: string, meta: RequestMeta): Promise<void> {
    return this.uow.run(() => this.recordEmailChangeInUnitOfWork(user, oldEmail, newEmail, meta));
  }

  private async recordEmailChangeInUnitOfWork(user: { id: string }, oldEmail: string, newEmail: string, meta: RequestMeta): Promise<void> {
    const code = generateSecurityCode();
    const { kid, hash } = this.deps.codes.hash(code);
    const record = await this.deps.history.create({ userId: user.id, oldEmail, newEmail, revertCodeHash: hash, revertCodeKid: kid, revertExpiresAt: new Date(Date.now() + SECURITY_CODE_TTL_SECONDS * 1000) });
    await this.deps.notifier.notify({
      type: 'email_changed',
      userId: user.id,
      recipients: [oldEmail],
      occurredAt: new Date(),
      eventId: record.id,
      details: { ipAddress: meta.ipAddress, maskedAddress: maskEmail(newEmail) },
      codes: { revertCode: code },
    });
    await this.deps.notifier.notify({
      type: 'email_changed',
      userId: user.id,
      recipients: [newEmail],
      occurredAt: new Date(),
      eventId: `${record.id}:new`,
      details: { ipAddress: meta.ipAddress, maskedAddress: maskEmail(newEmail) },
    });
    await this.deps.events.publish({ type: 'user.email_changed', userId: user.id, occurredAt: new Date() });
  }

  /** Restores the old address, revokes everything and forces a credential reset. */
  async revertEmailChange(oldEmailInput: string, code: string, meta: RequestMeta): Promise<void> {
    const oldEmail = oldEmailInput.trim().toLowerCase();
    await this.rateLimit('revert', oldEmail, meta);
    const now = new Date();
    const record = (await this.deps.history.findOpenByOldEmail(oldEmail, now)).find((r) => this.deps.codes.matches(code, r.revertCodeHash, r.revertCodeKid));
    if (!record) {
      this.auditFailure(null, 'email_revert', meta);
      throw new SecurityCodeInvalidError();
    }
    const holder = await this.deps.users.findByEmail(oldEmail);
    if (holder && holder.id !== record.userId) {
      // The old address now belongs to another account: support must resolve it.
      throw new AuthError('This change can no longer be undone automatically. Contact support.', 'CONFLICT', 409);
    }
    // The revert, the lockdown, the notice and `user.email_changed` commit together (§12.1).
    await this.uow.run(() => this.applyRevert(record, oldEmail, meta, now));
  }

  private async applyRevert(record: { id: string; userId: string }, oldEmail: string, meta: RequestMeta, now: Date): Promise<void> {
    if (!(await this.deps.history.markReverted(record.id, now))) throw new SecurityCodeInvalidError();

    await this.deps.users.update(record.userId, { email: oldEmail, emailVerified: true, pendingEmail: null });
    await this.deps.auditSubjects.upsert(record.userId, oldEmail, meta.ipAddress);
    await this.deps.lockdown.lockdown(record.userId, 'email_revert', meta, now);
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: record.userId,
      eventType: AuditEventType.EMAIL_CHANGE_REVERTED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'critical',
      metadata: { historyId: record.id },
    });
    await this.deps.notifier.notify({
      type: 'email_change_reverted',
      userId: record.userId,
      recipients: [oldEmail],
      occurredAt: now,
      eventId: record.id,
      details: { ipAddress: meta.ipAddress },
    });
    await this.deps.events.publish({ type: 'user.email_changed', userId: record.userId, occurredAt: now, data: { reverted: true } });
  }

  // ---------------------------------------------------------------------------
  private async rateLimit(flow: string, email: string, meta: RequestMeta): Promise<void> {
    const [ip, address] = await Promise.all([
      this.deps.rateLimiter.check(`sec-code:${flow}:ip:${meta.ipAddress}`, this.deps.rate.perIp.max, this.deps.rate.perIp.windowMs),
      this.deps.rateLimiter.check(`sec-code:${flow}:email:${email}`, this.deps.rate.perEmail.max, this.deps.rate.perEmail.windowMs),
    ]);
    if (!ip.allowed || !address.allowed) throw new RateLimitError('Too many attempts. Please try again later.');
  }

  private auditFailure(userId: string | null, flow: string, meta: RequestMeta): void {
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.SECURITY_REPORT_FAILED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'warning',
      metadata: { flow },
    });
  }
}
