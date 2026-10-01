/**
 * Path B account recovery (§10.1) — for users who lost every second factor
 * and every recovery code. Driven by a `recovery` interaction:
 *
 *   email ─▶ verify_primary (6-digit code to the primary address)
 *         ─▶ verify_recovery_email (6-digit code to the recovery address)
 *               └─ no recovery address → support channel (manual identity
 *                  verification through the Admin API)
 *         ─▶ waiting (RECOVERY_WAIT_DAYS; notices at start, halfway and
 *               T-24 h to both addresses, each with a cancellation code)
 *   later: email ─▶ verify_primary (fresh code) ─▶ set_password ─▶ done:
 *         every second factor and recovery code removed, every session and
 *         grant revoked, new password (15-character rule), signed in at AAL1
 *         and sent to enrol a second factor.
 *
 * Enumeration safety: an unknown or ineligible address walks through the
 * same steps and simply never receives a code.
 * During the wait: a successful second-factor sign-in cancels the request;
 * e-mail, recovery-email and second-factor changes are blocked.
 */
import type { InteractionState, RecoveryInteractionData } from '../../oidc/domain/interaction.js';
import type { InteractionService } from '../../oidc/application/interaction.service.js';
import type { FlowOutcome } from '../../oidc/application/sign-in-flow.js';
import type { InteractionStep } from '@aethirax/contracts';
import type { SessionService } from '../../session/application/session.service.js';
import type { IRecoveryEmailRepository } from '../../identity/ports/recovery-email.port.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import type { SecurityNotificationType } from '../../notification/domain/security-notification.js';
import { maskEmail } from '../../notification/domain/security-notification.js';
import { acceptNewPassword } from '../../credential/domain/password-policy.js';
import type { PasskeyService } from '../../credential/application/passkey.service.js';
import { dueActions, isActiveRecovery, type RecoveryRequest } from '../domain/recovery-request.js';
import type { IRecoveryRequestRepository } from '../ports/recovery.ports.js';
import type { EmailCodeService } from './email-code.service.js';
import type { SecurityCodeService } from './security-code.service.js';
import type { IUserGrantRevoker } from './account-lockdown.service.js';
import type {
  IAuditLogRepository,
  IBreachChecker,
  IMfaFactorRepository,
  IPasswordHasher,
  IRateLimiter,
  IRecoveryCodeRepository,
  IUserRepository,
} from '../../../ports/outbound/index.js';
import { assertPasswordNotBreached } from '../../../application/shared/breach-check.js';
import { contextWordsFromEmail } from '../../../domain/value-objects/password-blocklist.js';
import { AuthError, NotFoundError, OtpError, RateLimitError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import type { IBotProtection } from '../../platform/ports/bot-protection.port.js';

export interface RecoveryConfig {
  waitDays: number;
  publicOrigin: string;
  startRate: { perIp: { max: number; windowMs: number }; perEmail: { max: number; windowMs: number } };
  /** Cancellation-code attempts per IP. */
  codeRate: { max: number; windowMs: number };
}

interface Meta {
  ipAddress: string;
  userAgent: string;
  currentSessionSecret?: string | null;
}

const DAY_MS = 24 * 60 * 60 * 1000;

export class AccountRecoveryService {
  constructor(
    private readonly deps: {
      users: IUserRepository;
      recoveryEmails: IRecoveryEmailRepository;
      requests: IRecoveryRequestRepository;
      emailCodes: EmailCodeService;
      securityCodes: SecurityCodeService;
      interactions: InteractionService;
      sessions: SessionService;
      grants: IUserGrantRevoker;
      mfaFactors: IMfaFactorRepository;
      recoveryCodes: IRecoveryCodeRepository;
      passkeys: PasskeyService;
      passwordHasher: IPasswordHasher;
      breachChecker: IBreachChecker;
      notifier: ISecurityNotifier;
      audit: IAuditLogRepository;
      rateLimiter: IRateLimiter;
      config: RecoveryConfig;
      /** Adaptive Turnstile challenge (§14.1). */
      bot?: IBotProtection;
    },
  ) {}

  // ---------------------------------------------------------------------------
  // Interaction steps
  // ---------------------------------------------------------------------------
  view(state: InteractionState): InteractionStep {
    const r = this.data(state);
    return { type: 'show_recovery', stage: r.stage, masked_email: r.maskedEmail, masked_recovery_email: r.maskedRecoveryEmail, available_at: r.availableAt };
  }

  async start(state: InteractionState, emailInput: string, meta: Meta, turnstileToken?: string): Promise<FlowOutcome> {
    this.assertRecovery(state);
    const email = emailInput.trim().toLowerCase();
    await this.deps.bot?.guard('recovery_start', { ip: meta.ipAddress, account: email, token: turnstileToken ?? null });
    const [ip, address] = await Promise.all([
      this.deps.rateLimiter.check(`recovery-start:ip:${meta.ipAddress}`, this.deps.config.startRate.perIp.max, this.deps.config.startRate.perIp.windowMs),
      this.deps.rateLimiter.check(`recovery-start:email:${email}`, this.deps.config.startRate.perEmail.max, this.deps.config.startRate.perEmail.windowMs),
    ]);
    if (!ip.allowed || !address.allowed) throw new RateLimitError('Too many recovery attempts. Please try again later.');

    const user = await this.deps.users.findByEmail(email);
    const eligible = user && user.isActive && user.status === 'active' && user.emailVerified;
    if (eligible) await this.deps.emailCodes.send(user.id, 'account_recovery_primary', user.email, meta);
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: eligible ? user.id : null,
      eventType: AuditEventType.RECOVERY_REQUEST_STARTED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'warning',
      metadata: { stage: 'primary_code_sent', eligible: !!eligible },
    });
    state.recovery = { stage: 'verify_primary', userId: eligible ? user.id : null, maskedEmail: maskEmail(email), maskedRecoveryEmail: null, availableAt: null, primaryVerified: false };
    return this.stay(state);
  }

  async verifyPrimary(state: InteractionState, code: string, meta: Meta): Promise<FlowOutcome> {
    const r = this.data(state);
    if (r.stage !== 'verify_primary') throw new AuthError('Unexpected step.', 'INTERACTION_STEP_INVALID', 409);
    if (!r.userId) throw new OtpError('Invalid or expired code.', 'OTP_INVALID');
    await this.verifyOrAudit(r.userId, 'account_recovery_primary', code, meta);
    r.primaryVerified = true;

    const active = await this.deps.requests.findActiveForUser(r.userId);
    if (active) {
      // Second visit: completion once the waiting period is over.
      const ready = await this.refreshReadiness(active);
      r.availableAt = active.availableAt.toISOString();
      r.stage = ready ? 'set_password' : active.channel === 'support' ? 'support' : 'waiting';
      return this.stay(state);
    }

    const recoveryEmail = (await this.deps.recoveryEmails.findByUserId(r.userId))?.email ?? null;
    if (recoveryEmail) {
      await this.deps.emailCodes.send(r.userId, 'account_recovery_secondary', recoveryEmail, meta);
      r.maskedRecoveryEmail = maskEmail(recoveryEmail);
      r.stage = 'verify_recovery_email';
      return this.stay(state);
    }
    // No recovery address: the request goes to the support channel.
    const request = await this.createRequest(r.userId, 'support', meta);
    r.availableAt = request.availableAt.toISOString();
    r.stage = 'support';
    return this.stay(state);
  }

  async verifyRecoveryEmail(state: InteractionState, code: string, meta: Meta): Promise<FlowOutcome> {
    const r = this.data(state);
    if (r.stage !== 'verify_recovery_email' || !r.userId || !r.primaryVerified) throw new AuthError('Unexpected step.', 'INTERACTION_STEP_INVALID', 409);
    await this.verifyOrAudit(r.userId, 'account_recovery_secondary', code, meta);
    const request = await this.createRequest(r.userId, 'recovery_email', meta);
    r.availableAt = request.availableAt.toISOString();
    r.stage = 'waiting';
    return this.stay(state);
  }

  /** After the wait: new password, factors wiped, everything revoked, signed in at AAL1. */
  async complete(state: InteractionState, newPassword: string, meta: Meta): Promise<FlowOutcome> {
    const r = this.data(state);
    if (r.stage !== 'set_password' || !r.userId || !r.primaryVerified) throw new AuthError('Unexpected step.', 'INTERACTION_STEP_INVALID', 409);
    const userId = r.userId;
    const request = await this.deps.requests.findActiveForUser(userId);
    if (!request || !(await this.refreshReadiness(request))) throw new AuthError('This recovery request is not ready.', 'INTERACTION_STEP_INVALID', 409);
    const user = await this.deps.users.findById(userId);
    if (!user) throw new AuthError('This recovery request is not ready.', 'INTERACTION_STEP_INVALID', 409);

    // No second factor will remain: the password-only rule (15+) applies.
    const decision = acceptNewPassword(newPassword, false);
    await assertPasswordNotBreached({
      breachChecker: this.deps.breachChecker,
      auditRepo: this.deps.audit,
      password: decision.password.rawValue,
      userId,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      contextWords: [...contextWordsFromEmail(user.email), user.firstName, user.lastName],
    });
    if (!(await this.deps.requests.transition(request.id, ['ready'], 'completed'))) {
      throw new AuthError('This recovery request is not ready.', 'INTERACTION_STEP_INVALID', 409);
    }

    await this.deps.mfaFactors.revokeAllForUser(userId);
    await this.deps.passkeys.revokeAll(userId);
    await this.deps.recoveryCodes.deleteAllForUser(userId);
    await this.deps.users.update(userId, {
      passwordHash: await this.deps.passwordHasher.hash(decision.password.rawValue),
      passwordRequiresSecondFactor: false,
      passwordChangedAt: new Date(),
      mfaEnabled: false,
      credentialResetRequired: false,
      passwordUpgradeRequired: false,
    });
    await this.deps.sessions.revokeAll(userId, 'credential_change');
    await this.deps.grants.revokeForUser(userId, 'credential_change');
    await this.deps.securityCodes.invalidate(userId, 'recovery_cancel', request.id);

    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.RECOVERY_REQUEST_COMPLETED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'critical',
      metadata: { requestId: request.id, channel: request.channel },
    });
    await this.notifyAll(userId, 'recovery_completed', request.id, meta.ipAddress, undefined);

    const issued = await this.deps.sessions.issue({
      user: { id: user.id, email: user.email, emailVerified: true },
      sessionClass: 'standard',
      authEvents: [{ method: 'password' }],
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      replaceSecret: meta.currentSessionSecret ?? null,
    });
    await this.deps.interactions.finish(state.id);
    const session = { sessionSecret: issued.secret, sessionHandle: issued.session.handle, sessionClass: issued.session.sessionClass };
    // Strongly prompted: enrol a second factor to reach AAL2 again.
    return { kind: 'complete', step: { type: 'redirect', location: `${this.deps.config.publicOrigin}/account/security?enroll=second_factor` }, session };
  }

  // ---------------------------------------------------------------------------
  // Cancellation, auto-cancel, scheduler
  // ---------------------------------------------------------------------------
  /** Cancellation with the 12-digit code from any recovery notice. Generic failures. */
  async cancelWithCode(emailInput: string, code: string, meta: Meta): Promise<void> {
    const email = emailInput.trim().toLowerCase();
    const rate = await this.deps.rateLimiter.check(`recovery-cancel:${meta.ipAddress}`, this.deps.config.codeRate.max, this.deps.config.codeRate.windowMs);
    if (!rate.allowed) throw new RateLimitError('Too many attempts. Please try again later.');
    const invalid = new AuthError('That code is not valid for this e-mail address, or it has expired.', 'SECURITY_CODE_INVALID', 400);
    const user = await this.deps.users.findByEmail(email);
    if (!user) throw invalid;
    const used = await this.deps.securityCodes.consume(user.id, 'recovery_cancel', code);
    if (!used) throw invalid;
    const request = used.refId ? await this.deps.requests.findById(used.refId) : null;
    if (!request || !isActiveRecovery(request)) throw invalid;
    await this.cancel(request, 'cancel_code', meta);
  }

  /**
   * Support channel (§10.1, §14.6): an administrator approves a request after
   * manual identity verification, recording HOW identity was verified. The
   * waiting period still applies: approval is only possible once it is over,
   * and the user then completes through the hosted flow (fresh primary code,
   * new password).
   */
  async approveSupportRequest(id: string, verificationNote: string, meta: { ipAddress: string; userAgent: string; adminId: string }): Promise<void> {
    const request = await this.deps.requests.findById(id);
    if (!request || request.channel !== 'support' || request.status !== 'pending_wait') throw new NotFoundError('Pending support recovery request');
    if (Date.now() < request.availableAt.getTime()) {
      throw new AuthError('The waiting period of this request is not over yet.', 'CONFLICT', 409);
    }
    if (!(await this.deps.requests.transition(id, ['pending_wait'], 'ready'))) throw new NotFoundError('Pending support recovery request');
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: request.userId,
      eventType: AuditEventType.RECOVERY_REQUEST_READY,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      actorType: 'admin',
      severity: 'critical',
      metadata: { requestId: id, channel: 'support', approvedBy: meta.adminId, verificationNote },
    });
  }

  async rejectSupportRequest(id: string, note: string, meta: { ipAddress: string; userAgent: string; adminId: string }): Promise<void> {
    const request = await this.deps.requests.findById(id);
    if (!request || request.channel !== 'support' || !isActiveRecovery(request)) throw new NotFoundError('Active support recovery request');
    await this.cancel(request, 'support_rejected', meta);
    void this.deps.audit.create({
      id: crypto.randomUUID(), userId: request.userId, eventType: AuditEventType.RECOVERY_REQUEST_CANCELLED,
      ipAddress: meta.ipAddress, userAgent: meta.userAgent, actorType: 'admin', severity: 'warning',
      metadata: { requestId: id, rejectedBy: meta.adminId, note },
    });
  }

  /** §10.1: a successful second-factor sign-in cancels a pending request. */
  async cancelOnSecondFactorSignIn(userId: string, meta: Meta): Promise<void> {
    const request = await this.deps.requests.findActiveForUser(userId);
    if (request) await this.cancel(request, 'second_factor_sign_in', meta);
  }

  /** Halfway / final notices, readiness and expiry. Idempotent; safe on every replica. */
  async runScheduled(now: Date = new Date()): Promise<void> {
    for (const request of await this.deps.requests.listActive(500)) {
      for (const action of dueActions(request, now)) {
        switch (action) {
          case 'halfway_notice':
            if (await this.deps.requests.markNotified(request.id, 'halfway', now)) {
              await this.notifyAll(request.userId, 'recovery_halfway', `${request.id}:halfway`, undefined, request);
            }
            break;
          case 'final_notice':
            if (await this.deps.requests.markNotified(request.id, 'final', now)) {
              await this.notifyAll(request.userId, 'recovery_final_notice', `${request.id}:final`, undefined, request);
            }
            break;
          case 'mark_ready':
            if (await this.deps.requests.transition(request.id, ['pending_wait'], 'ready', { at: now })) {
              void this.deps.audit.create({ id: crypto.randomUUID(), userId: request.userId, eventType: AuditEventType.RECOVERY_REQUEST_READY, ipAddress: 'system', userAgent: 'aethirax', actorType: 'system', severity: 'warning', metadata: { requestId: request.id } });
            }
            break;
          case 'expire':
            if (await this.deps.requests.transition(request.id, ['pending_wait', 'ready'], 'expired', { at: now })) {
              void this.deps.audit.create({ id: crypto.randomUUID(), userId: request.userId, eventType: AuditEventType.RECOVERY_REQUEST_EXPIRED, ipAddress: 'system', userAgent: 'aethirax', actorType: 'system', severity: 'warning', metadata: { requestId: request.id } });
            }
            break;
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  private data(state: InteractionState): RecoveryInteractionData {
    this.assertRecovery(state);
    if (!state.recovery) {
      state.recovery = { stage: 'email', userId: null, maskedEmail: null, maskedRecoveryEmail: null, availableAt: null, primaryVerified: false };
    }
    return state.recovery;
  }

  private assertRecovery(state: InteractionState): void {
    if (state.purpose !== 'recovery') throw new AuthError('Not a recovery request.', 'INTERACTION_STEP_INVALID', 409);
  }

  private async stay(state: InteractionState): Promise<FlowOutcome> {
    await this.deps.interactions.save(state);
    return { kind: 'step', step: this.view(state) };
  }

  private async verifyOrAudit(userId: string, type: 'account_recovery_primary' | 'account_recovery_secondary', code: string, meta: Meta): Promise<void> {
    try {
      await this.deps.emailCodes.verify(userId, type, code);
    } catch (err) {
      void this.deps.audit.create({ id: crypto.randomUUID(), userId, eventType: AuditEventType.RECOVERY_VERIFICATION_FAILED, ipAddress: meta.ipAddress, userAgent: meta.userAgent, severity: 'warning', metadata: { step: type } });
      throw err;
    }
  }

  private async createRequest(userId: string, channel: 'recovery_email' | 'support', meta: Meta): Promise<RecoveryRequest> {
    const request = await this.deps.requests.create({
      userId,
      channel,
      availableAt: new Date(Date.now() + this.deps.config.waitDays * DAY_MS),
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.RECOVERY_REQUEST_STARTED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'critical',
      metadata: { requestId: request.id, channel, availableAt: request.availableAt.toISOString() },
    });
    await this.notifyAll(userId, 'recovery_started', request.id, meta.ipAddress, request);
    return request;
  }

  /** A recovery_email-channel request becomes ready once its wait is over. */
  private async refreshReadiness(request: RecoveryRequest): Promise<boolean> {
    if (request.status === 'ready') return true;
    if (request.channel !== 'recovery_email' || Date.now() < request.availableAt.getTime()) return false;
    await this.deps.requests.transition(request.id, ['pending_wait'], 'ready');
    request.status = 'ready';
    return true;
  }

  private async cancel(request: RecoveryRequest, reason: string, meta: Meta): Promise<void> {
    if (!(await this.deps.requests.transition(request.id, ['pending_wait', 'ready'], 'cancelled', { cancelReason: reason }))) return;
    await this.deps.securityCodes.invalidate(request.userId, 'recovery_cancel', request.id);
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: request.userId,
      eventType: AuditEventType.RECOVERY_REQUEST_CANCELLED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'warning',
      metadata: { requestId: request.id, reason },
    });
    await this.notifyAll(request.userId, 'recovery_cancelled', `${request.id}:cancelled`, meta.ipAddress, undefined);
  }

  /** Primary + recovery address; notices during the wait carry a fresh cancellation code. */
  private async notifyAll(userId: string, type: SecurityNotificationType, eventId: string, ipAddress: string | undefined, withCancelCodeFor: RecoveryRequest | undefined): Promise<void> {
    const user = await this.deps.users.findById(userId);
    if (!user) return;
    const recoveryEmail = (await this.deps.recoveryEmails.findByUserId(userId))?.email ?? null;
    const cancelCode = withCancelCodeFor ? await this.deps.securityCodes.issue(userId, 'recovery_cancel', withCancelCodeFor.id) : undefined;
    await this.deps.notifier.notify({
      type,
      userId,
      recipients: recoveryEmail ? [user.email, recoveryEmail] : [user.email],
      occurredAt: new Date(),
      eventId,
      details: {
        ...(ipAddress && { ipAddress }),
        ...(withCancelCodeFor && { availableAt: withCancelCodeFor.availableAt.toISOString() }),
      },
      ...(cancelCode && { codes: { cancelCode } }),
    });
  }
}
