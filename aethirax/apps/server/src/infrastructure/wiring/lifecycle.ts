/**
 * Account lifecycle wiring (§10): lockdown, "this wasn't me", e-mail revert,
 * Path B recovery, deletion, new-sign-in notices.
 */
import type Redis from 'ioredis';
import type { Env } from '../config/env.js';
import type { PrismaClientType } from '../../adapters/outbound/persistence/prisma-client.js';
import type {
  IAuditLogRepository,
  IAuditSubjectMapRepository,
  IBreachChecker,
  ICacheStore,
  IEmailSender,
  IMfaFactorRepository,
  IOtpHasher,
  IPasswordHasher,
  IRateLimiter,
  IRecoveryCodeRepository,
  IUserRepository,
  IVerificationRepository,
} from '../../ports/outbound/index.js';
import type { SessionService } from '../../contexts/session/application/session.service.js';
import type { InteractionService } from '../../contexts/oidc/application/interaction.service.js';
import type { SignInFlow } from '../../contexts/oidc/application/sign-in-flow.js';
import type { PasskeyService } from '../../contexts/credential/application/passkey.service.js';
import type { DisableMfaUseCase } from '../../application/use-cases/mfa.use-cases.js';
import type { ISecurityNotifier } from '../../contexts/notification/ports/security-notifier.port.js';
import type { IRecoveryEmailRepository } from '../../contexts/identity/ports/recovery-email.port.js';
import type { IRecoveryRequestRepository } from '../../contexts/recovery/ports/recovery.ports.js';
import type { SecurityCodeService } from '../../contexts/recovery/application/security-code.service.js';
import { hasSecondFactor } from '../../contexts/oidc/domain/interaction.js';
import type { IProductEventPublisher } from '../../contexts/events/ports/product-events.port.js';
import type { IBotProtection } from '../../contexts/platform/ports/bot-protection.port.js';
import {
  PrismaEmailChangeHistoryRepository,
  PrismaSecurityReportRepository,
} from '../../contexts/recovery/adapters/persistence/prisma-recovery.repositories.js';
import { PrismaUserLifecycleRepository } from '../../contexts/recovery/adapters/persistence/prisma-user-lifecycle.repository.js';
import { PrismaKnownDeviceRepository } from '../../contexts/session/adapters/persistence/prisma-known-device.repository.js';
import { EmailCodeService } from '../../contexts/recovery/application/email-code.service.js';
import { AccountLockdownService, type IUserGrantRevoker } from '../../contexts/recovery/application/account-lockdown.service.js';
import { SecurityReportService } from '../../contexts/recovery/application/security-report.service.js';
import { AccountRecoveryService } from '../../contexts/recovery/application/account-recovery.service.js';
import { AccountDeletionService } from '../../contexts/recovery/application/account-deletion.service.js';
import { NewSignInDetector } from '../../contexts/session/application/new-sign-in-detector.js';
import { logger } from '../logger.js';
import type { IUnitOfWork } from '../../contexts/platform/ports/unit-of-work.port.js';

export interface LifecycleServices {
  lockdown: AccountLockdownService;
  reports: SecurityReportService;
  recovery: AccountRecoveryService;
  deletion: AccountDeletionService;
  emailCodes: EmailCodeService;
  /** Scheduled maintenance (recovery notices/readiness/expiry, hard deletes, retention). */
  runMaintenance(now?: Date): Promise<void>;
}

export function wireLifecycle(params: {
  env: Env;
  prisma: PrismaClientType;
  redis: Redis;
  users: IUserRepository;
  audit: IAuditLogRepository;
  auditSubjects: IAuditSubjectMapRepository;
  notifier: ISecurityNotifier;
  sessions: SessionService;
  interactions: InteractionService;
  signIn: SignInFlow;
  passkeys: PasskeyService;
  disableTotp: DisableMfaUseCase;
  mfaFactors: IMfaFactorRepository;
  recoveryCodes: IRecoveryCodeRepository;
  recoveryEmails: IRecoveryEmailRepository;
  recoveryRequests: IRecoveryRequestRepository;
  securityCodes: SecurityCodeService;
  verifications: IVerificationRepository;
  emailSender: IEmailSender;
  otpHasher: IOtpHasher;
  passwordHasher: IPasswordHasher;
  breachChecker: IBreachChecker;
  rateLimiter: IRateLimiter;
  cache: ICacheStore;
  grants: IUserGrantRevoker;
  events: IProductEventPublisher;
  bot: IBotProtection;
  uow: IUnitOfWork;
}): LifecycleServices {
  const { env, prisma, users, audit, notifier, sessions, events, uow } = params;

  const emailCodes = new EmailCodeService({
    verifications: params.verifications,
    emailSender: params.emailSender,
    otpHasher: params.otpHasher,
    rateLimiter: params.rateLimiter,
    cache: params.cache,
    audit,
    sendRate: { max: env.RATE_LIMIT_VERIFY_EMAIL_MAX, windowMs: env.RATE_LIMIT_VERIFY_EMAIL_WINDOW_MS },
  });
  const lockdown = new AccountLockdownService({ users, sessions, grants: params.grants, recoveries: params.recoveryRequests, events, audit, uow });
  const history = new PrismaEmailChangeHistoryRepository(prisma);
  const reports = new SecurityReportService({
    users,
    codes: params.securityCodes,
    reports: new PrismaSecurityReportRepository(prisma),
    history,
    recoveryEmails: params.recoveryEmails,
    lockdown,
    notifier,
    events,
    auditSubjects: params.auditSubjects,
    audit,
    rateLimiter: params.rateLimiter,
    rate: {
      perIp: { max: env.RATE_LIMIT_SECURITY_CODE_IP_MAX, windowMs: 60 * 60 * 1000 },
      perEmail: { max: env.RATE_LIMIT_SECURITY_CODE_EMAIL_MAX, windowMs: 60 * 60 * 1000 },
    },
    bot: params.bot,
    uow,
  });
  const recovery = new AccountRecoveryService({
    users,
    recoveryEmails: params.recoveryEmails,
    requests: params.recoveryRequests,
    emailCodes,
    securityCodes: params.securityCodes,
    interactions: params.interactions,
    sessions,
    grants: params.grants,
    mfaFactors: params.mfaFactors,
    recoveryCodes: params.recoveryCodes,
    passkeys: params.passkeys,
    passwordHasher: params.passwordHasher,
    breachChecker: params.breachChecker,
    notifier,
    audit,
    rateLimiter: params.rateLimiter,
    bot: params.bot,
    config: {
      waitDays: env.RECOVERY_WAIT_DAYS,
      publicOrigin: env.PUBLIC_ORIGIN,
      startRate: {
        perIp: { max: env.RATE_LIMIT_RECOVERY_START_IP_MAX, windowMs: 60 * 60 * 1000 },
        perEmail: { max: env.RATE_LIMIT_RECOVERY_START_EMAIL_MAX, windowMs: 24 * 60 * 60 * 1000 },
      },
      codeRate: { max: env.RATE_LIMIT_SECURITY_CODE_IP_MAX, windowMs: 60 * 60 * 1000 },
    },
  });
  const deletion = new AccountDeletionService({
    users,
    lifecycle: new PrismaUserLifecycleRepository(prisma),
    sessions,
    grants: params.grants,
    notifier,
    events,
    auditSubjects: params.auditSubjects,
    audit,
    purgeUserCache: async (userId) => { await params.redis.del(`user_session_version:${userId}`, `user_sessions:${userId}`); },
    uow,
  });

  // Sign-in hooks: new-device notices and the §10.1 auto-cancel.
  const detector = new NewSignInDetector(new PrismaKnownDeviceRepository(prisma), notifier);
  sessions.setHooks({
    onSignedIn: async (session, meta) => {
      await detector.onSignIn(session, meta).catch((err: unknown) => logger.error({ err }, '[Lifecycle] new sign-in detection failed'));
      if (hasSecondFactor(meta.events)) {
        await recovery.cancelOnSecondFactorSignIn(session.userId, meta).catch((err: unknown) => logger.error({ err }, '[Lifecycle] recovery auto-cancel failed'));
      }
    },
  });

  params.signIn.setLifecycle({
    restoreAccount: (userId, meta) => deletion.restore(userId, meta),
    onSecondFactorSignIn: (userId, meta) => recovery.cancelOnSecondFactorSignIn(userId, meta),
    sendResetCode: (userId, email, meta) => emailCodes.send(userId, 'credential_reset', email, meta),
    verifyResetCode: (userId, code) => emailCodes.verify(userId, 'credential_reset', code),
    listFactors: async (userId) => {
      const [passkeys, totp] = await Promise.all([params.passkeys.list(userId), params.mfaFactors.findActiveTotpByUserId(userId)]);
      return { passkeys: passkeys.map((p) => ({ id: p.id, device_name: p.deviceName, synced: p.synced })), totp: totp !== null };
    },
    removeFactors: async (userId, input, meta) => {
      // The review already enforced the last-factor rule and the user just
      // re-proved every channel; no separate step-up.
      for (const id of input.passkeyIds) await params.passkeys.revoke(userId, id, meta);
      if (input.totp) await params.disableTotp.execute({ userId, ...meta });
    },
  });

  async function runMaintenance(now: Date = new Date()): Promise<void> {
    const steps: [string, () => Promise<unknown>][] = [
      ['recovery schedule', () => recovery.runScheduled(now)],
      ['hard delete', () => deletion.hardDeleteDue(now)],
      ['email change history retention', () => history.purgeClosed(now)],
      ['security code retention', () => params.securityCodes.purgeExpired(new Date(now.getTime() - 24 * 60 * 60 * 1000))],
    ];
    for (const [name, step] of steps) {
      await step().catch((err: unknown) => logger.error({ err, step: name }, '[Lifecycle] maintenance step failed'));
    }
  }

  return { lockdown, reports, recovery, deletion, emailCodes, runMaintenance };
}
