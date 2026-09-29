/**
 * Signup use case.
 * Creates a new user, sets up a session, and asynchronously sends a verification email.
 */
import type {
  IUserRepository,
  IPasswordHasher,
  IEmailSender,
  IAuditLogRepository,
  IAuditSubjectMapRepository,
} from '../../ports/outbound/index.js';
import type { ISessionStore } from '../../ports/outbound/index.js';
import type { IRateLimiter } from '../../ports/outbound/index.js';
import type { IVerificationRepository } from '../../ports/outbound/index.js';
import type { IOtpHasher } from '../../ports/outbound/index.js';
import { Email } from '../../domain/value-objects/email.js';
import { contextWordsFromEmail } from '../../domain/value-objects/password-blocklist.js';
import { Password } from '../../domain/value-objects/password.js';
import { Session } from '../../domain/entities/session.js';
import { generateOtp, getOtpExpiresAt } from '../../shared/crypto/otp-generator.js';
import { ConflictError, RateLimitError } from '../../shared/errors/index.js';
import { AuditEventType } from '../../shared/types/index.js';
import { OTP_EXPIRY_MINUTES } from '../../shared/constants.js';
import type { UserProfile } from '../../shared/types/index.js';
import { toPublicUser } from '../mappers/public-user.mapper.js';
import type { RbacService } from '../services/rbac.service.js';
import { assertPasswordNotBreached } from '../shared/breach-check.js';
import { bestEffort } from '../shared/best-effort.js';
import type { IBreachChecker } from '../../ports/outbound/index.js';

export interface SignupInput {
  email: string;
  password: string;
  firstName: string;
  lastName: string;
  userAgent: string;
  ipAddress: string;
  rememberMe?: boolean;
}

export interface SignupOutput {
  user: UserProfile;
  sessionId: string;
  sessionExpiresAt: Date;
}

export class SignupUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly passwordHasher: IPasswordHasher,
    private readonly otpHasher: IOtpHasher,
    private readonly sessionStore: ISessionStore,
    private readonly verificationRepo: IVerificationRepository,
    private readonly emailSender: IEmailSender,
    private readonly auditRepo: IAuditLogRepository,
    private readonly rateLimiter: IRateLimiter,
    private readonly auditSubjectMapRepo: IAuditSubjectMapRepository,
    private readonly breachChecker: IBreachChecker,
    private readonly config: {
      signupRateMax: number;
      signupRateWindowMs: number;
      signupEmailRateMax: number;
      signupEmailRateWindowMs: number;
      signupIpEmailRateMax: number;
      signupIpEmailRateWindowMs: number;
      sessionTtlDays: number;
      rememberMeTtlDays: number;
    },
    private readonly rbac: RbacService,
  ) {}

  async execute(input: SignupInput): Promise<SignupOutput> {
    // Rate limit by IP
    const rateKey = `signup:${input.ipAddress}`;
    const rateResult = await this.rateLimiter.check(
      rateKey,
      this.config.signupRateMax,
      this.config.signupRateWindowMs,
    );
    if (!rateResult.allowed) {
      throw new RateLimitError('Too many signup attempts from this IP. Please try again later.');
    }

    // Validate email (normalizes to lowercase)
    const email = Email.create(input.email);

    const [emailRateResult, ipEmailRateResult] = await Promise.all([
      this.rateLimiter.check(
        `signup:email:${email.value}`,
        this.config.signupEmailRateMax,
        this.config.signupEmailRateWindowMs,
      ),
      this.rateLimiter.check(
        `signup:ip-email:${input.ipAddress}:${email.value}`,
        this.config.signupIpEmailRateMax,
        this.config.signupIpEmailRateWindowMs,
      ),
    ]);
    if (!emailRateResult.allowed || !ipEmailRateResult.allowed) {
      throw new RateLimitError('Too many signup attempts for this email. Please try again later.');
    }

    // Validate password strength (domain rule)
    const password = Password.create(input.password);

    // Breach-check (Priority 6) — never silently skipped; see breach-check.ts
    await assertPasswordNotBreached({
      breachChecker: this.breachChecker,
      auditRepo: this.auditRepo,
      password: password.rawValue,
      userId: null,
      contextWords: [...contextWordsFromEmail(email.value), input.firstName, input.lastName],
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });

    // Check email uniqueness
    const existingUser = await this.userRepo.findByEmail(email.value);
    if (existingUser) {
      bestEffort(this.auditRepo.create({
        id: crypto.randomUUID(),
        userId: existingUser.id,
        eventType: AuditEventType.SIGNUP,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
        severity: 'warning',
        metadata: {
          duplicateEmailAttempt: true,
          email: email.value,
          rateLimitRemaining: {
            email: emailRateResult.remaining,
            ipEmail: ipEmailRateResult.remaining,
          },
        },
      }));
      throw new ConflictError('An account with this email address already exists', 'EMAIL_ALREADY_IN_USE');
    }

    // Hash password with argon2id
    const passwordHash = await this.passwordHasher.hash(password.rawValue);

    // Create user — superadmin-allowlisted emails are seeded as superadmin,
    // everyone else gets the default `user` role.
    const userId = crypto.randomUUID();
    const roleId = await this.rbac.roleIdForNewUser(email.value, userId);
    const user = await this.userRepo.create({
      id: userId,
      email: email.value,
      passwordHash,
      firstName: input.firstName.trim(),
      lastName: input.lastName.trim(),
      roleId,
    });

    // Create session
    const ttlDays = input.rememberMe ? this.config.rememberMeTtlDays : this.config.sessionTtlDays;
    const ttlSeconds = ttlDays * 24 * 60 * 60;
    const session = Session.create({
      userId: user.id,
      email: user.email,
      emailVerified: user.emailVerified,
      userAgent: input.userAgent,
      ipAddress: input.ipAddress,
      ttlSeconds,
      lastStepUpAt: new Date(),
    });

    await this.sessionStore.create(session, ttlSeconds);
    await this.sessionStore.addToUserSessionSet(user.id, session.sessionId, ttlSeconds);

    // Emit signup audit event (do not await — fire and forget for performance)
    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: user.id,
      eventType: AuditEventType.SIGNUP,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { email: user.email },
    });

    // Populate the audit subject map so future audit rows for this user can
    // be displayed with a human-readable identifier. This is the only place
    // that identifier can later be cleared (pseudonymized) — audit_logs rows
    // themselves are immutable.
    bestEffort(this.auditSubjectMapRepo.upsert(user.id, user.email, input.ipAddress));

    // Send verification OTP asynchronously — do NOT block signup response
    void this.sendVerificationOtpAsync(user.id, user.email, input.ipAddress);

    const { roleName, permissions } = await this.rbac.resolve(user.roleId);
    const userProfile: UserProfile = toPublicUser(user, [], roleName, permissions);

    return {
      user: userProfile,
      sessionId: session.sessionId,
      sessionExpiresAt: session.expiresAt,
    };
  }

  private async sendVerificationOtpAsync(userId: string, email: string, ipAddress: string): Promise<void> {
    try {
      const otp = generateOtp();
      const otpHash = await this.otpHasher.hash(otp);

      await this.verificationRepo.createEmailVerification({
        id: crypto.randomUUID(),
        userId,
        type: 'email_verification',
        otpHash,
        otpSecretKid: this.otpHasher.currentKid?.() ?? 'v1',
        expiresAt: getOtpExpiresAt(OTP_EXPIRY_MINUTES),
        ipAddress,
      });

      await this.emailSender.sendVerificationOtp(email, otp, ipAddress);

      void this.auditRepo.create({
        id: crypto.randomUUID(),
        userId,
        eventType: AuditEventType.EMAIL_VERIFICATION_SENT,
        ipAddress,
        userAgent: '',
        metadata: {},
      });
    } catch {
      // Log but don't fail signup — email sending is non-critical for account creation
    }
  }
}
