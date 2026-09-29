/**
 * Outbound port interfaces — implemented by adapters in the infrastructure layer.
 * The application layer ONLY imports from this file, never from adapters directly.
 */
import type { User, OAuthAccount, EmailVerification, PhoneVerification, AuditLog } from '../../domain/entities/index.js';
import type { Session, SessionData } from '../../domain/entities/session.js';
import type { OAuthProvider, AuditEventType } from '../../shared/types/index.js';

// ---------------------------------------------------------------------------
// User Repository
// ---------------------------------------------------------------------------
export interface CreateUserInput {
  id: string;
  email: string;
  passwordHash: string | null;
  firstName: string;
  lastName: string;
  username?: string | null;
  phoneNumber?: string | null;
  avatarUrl?: string | null;
  emailVerified?: boolean;
  /** Auth-level role to assign at creation (default `user` when omitted). */
  roleId?: string | null;
  passwordChangedAt?: Date | null;
}

export interface UpdateUserInput {
  firstName?: string;
  lastName?: string;
  username?: string | null;
  avatarUrl?: string | null;
  phoneNumber?: string | null;
  phoneVerified?: boolean;
  emailVerified?: boolean;
  isActive?: boolean;
  lastLoginAt?: Date;
  passwordHash?: string;
  email?: string;
  /** Durable copy of the Redis session_version counter — see Priority 5. */
  sessionVersion?: number;
  /** Priority 6: set when an existing password fails the new policy; never blocks login. */
  passwordUpgradeRequired?: boolean;
  passwordUpgradeRequiredAt?: Date | null;
  passwordUpgradeGraceExpiresAt?: Date | null;
  /** Priority 10: pass null to clear (e.g. on completion, expiry, or cancellation). */
  pendingEmail?: string | null;
  /** Priority 11: flipped true on TOTP activation, false on disable. */
  mfaEnabled?: boolean;
  status?: 'active' | 'deletion_scheduled';
  deletionScheduledAt?: Date | null;
  hardDeleteAfter?: Date | null;
  credentialResetRequired?: boolean;
  isStaffAdmin?: boolean;
  /** Set together with passwordHash: true when the new password is shorter than the password-only minimum. */
  passwordRequiresSecondFactor?: boolean;
  passwordChangedAt?: Date | null;
}

export interface IUserRepository {
  findById(id: string): Promise<User | null>;
  findByEmail(email: string): Promise<User | null>;
  findByUsername(username: string): Promise<User | null>;
  create(input: CreateUserInput): Promise<User>;
  update(id: string, input: UpdateUserInput): Promise<User>;
  existsByEmail(email: string): Promise<boolean>;
  existsByUsername(username: string): Promise<boolean>;
  existsByPhone(phone: string): Promise<boolean>;
  findMany(ids: string[]): Promise<User[]>;
}

// ---------------------------------------------------------------------------
// OAuth Account Repository
// ---------------------------------------------------------------------------
// Priority 12: no token fields — provider tokens are never persisted.
export interface CreateOAuthAccountInput {
  id: string;
  userId: string;
  provider: OAuthProvider;
  providerUserId: string;
}

export interface IOAuthAccountRepository {
  findByProvider(provider: OAuthProvider, providerUserId: string): Promise<OAuthAccount | null>;
  findByUserId(userId: string): Promise<OAuthAccount[]>;
  create(input: CreateOAuthAccountInput): Promise<OAuthAccount>;
  createUserAndAccount?(user: CreateUserInput, account: CreateOAuthAccountInput): Promise<void>;
  deleteByUserIdAndProvider(userId: string, provider: OAuthProvider): Promise<void>;
}

// ---------------------------------------------------------------------------
// Verification Repository (Email + Phone)
// ---------------------------------------------------------------------------
/** Purposes an e-mailed 6-digit code can serve (verification/recovery only — never an authentication factor). */
export type EmailVerificationType = 'email_verification' | 'password_reset' | 'email_change' | 'recovery_email';

export interface CreateEmailVerificationInput {
  id: string;
  userId: string;
  type: EmailVerificationType;
  otpHash: string;
  /** Priority 7 — defaults to 'hmac_sha256' at the repo layer when omitted. */
  otpSecretKid?: string;
  expiresAt: Date;
  ipAddress: string;
}

export interface CreatePhoneVerificationInput {
  id: string;
  userId: string;
  phoneNumber: string;
  otpHash: string;
  otpSecretKid?: string;
  expiresAt: Date;
  ipAddress: string;
}

export interface IVerificationRepository {
  // Email verifications
  createEmailVerification(input: CreateEmailVerificationInput): Promise<EmailVerification>;
  findLatestEmailVerification(
    userId: string,
    type: EmailVerificationType,
  ): Promise<EmailVerification | null>;
  findEmailVerificationById(id: string): Promise<EmailVerification | null>;
  markEmailVerificationUsed(id: string): Promise<void>;

  /**
   * ACID verification transaction:
   * SELECT FOR UPDATE → verify → mark used → update user
   * Returns the verification record if successful.
   */
  verifyEmailOtpTransaction(params: {
    userId: string;
    type: EmailVerificationType;
    /** Verifies the presented code against the stored HMAC (with its key id). */
    verifyFn: (otpHash: string, otpSecretKid: string) => Promise<boolean>;
    onSuccess: (tx: unknown) => Promise<void>;
  }): Promise<{ success: boolean; reason?: string }>;

  // Phone verifications
  createPhoneVerification(input: CreatePhoneVerificationInput): Promise<PhoneVerification>;
  findLatestPhoneVerification(userId: string): Promise<PhoneVerification | null>;
  markPhoneVerificationUsed(id: string): Promise<void>;

  verifyPhoneOtpTransaction(params: {
    userId: string;
    verifyFn: (otpHash: string, otpSecretKid: string) => Promise<boolean>;
    onSuccess: (tx: unknown) => Promise<void>;
  }): Promise<{ success: boolean; reason?: string }>;

  // Cleanup
  deleteExpiredAndUsedBefore(cutoff: Date): Promise<number>;
}

// ---------------------------------------------------------------------------
// Audit Log Repository
// ---------------------------------------------------------------------------
export interface CreateAuditLogInput {
  id: string;
  userId: string | null;
  eventType: AuditEventType;
  ipAddress: string;
  userAgent: string;
  metadata?: Record<string, unknown>;
  /** Defaults to 'user' — set to 'service'/'system'/'admin' for non-user-initiated events. */
  actorType?: 'user' | 'service' | 'system' | 'admin';
  /** gRPC caller cert identity, for service-initiated events. */
  serviceCallerIdentity?: string;
  requestId?: string;
  /** Defaults to 'info'. */
  severity?: 'info' | 'warning' | 'critical';
}

/**
 * A row as the platform-admin audit console needs it. Deliberately wider than
 * the `AuditLog` domain entity: the console keys on `severity` and `actorType`,
 * which the entity does not carry.
 */
export interface AuditLogListItem {
  id: string;
  userId: string | null;
  eventType: string;
  ipAddress: string;
  userAgent: string;
  actorType: string;
  severity: string;
  /**
   * Readable identity of the subject, from `audit_subject_map` — the only
   * mutable record of *who* an audit row is about. Null once pseudonymized (or
   * for rows with no user), which is the intended outcome, not a lookup failure.
   */
  subjectIdentifier: string | null;
  serviceCallerIdentity: string | null;
  requestId: string | null;
  metadata: Record<string, unknown> | null;
  createdAt: Date;
}

export interface ListAuditLogsParams {
  limit: number;
  offset: number;
  severity?: 'info' | 'warning' | 'critical';
  eventType?: string;
  userId?: string;
}

export interface IAuditLogRepository {
  create(input: CreateAuditLogInput): Promise<AuditLog>;
  findByUserId(userId: string, limit?: number): Promise<AuditLog[]>;
  /** Cross-user listing for the platform-admin console. Permission-gated at the route. */
  listRecent(params: ListAuditLogsParams): Promise<{ items: AuditLogListItem[]; total: number }>;
}

// ---------------------------------------------------------------------------
// Audit Subject Map — the only mutable record of "who" an audit row is
// about. Pseudonymization on account deletion/deactivation updates this
// table; audit_logs rows themselves are never touched.
// ---------------------------------------------------------------------------
export interface AuditSubjectMapEntry {
  userId: string;
  displayIdentifier: string | null;
  ipLastSeen: string | null;
  createdAt: Date;
  pseudonymizedAt: Date | null;
}

export interface IAuditSubjectMapRepository {
  upsert(userId: string, displayIdentifier: string, ipAddress?: string): Promise<void>;
  pseudonymize(userId: string): Promise<void>;
  findByUserId(userId: string): Promise<AuditSubjectMapEntry | null>;
}

// ---------------------------------------------------------------------------
// Session Store (Redis-backed)
// ---------------------------------------------------------------------------
export interface ISessionStore {
  create(session: Session, ttlSeconds: number): Promise<void>;
  findById(sessionId: string): Promise<Session | null>;
  refresh(sessionId: string, newTtlSeconds: number): Promise<void>;
  revoke(sessionId: string, userId: string): Promise<void>;
  revokeAll(userId: string): Promise<number>; // Returns count of revoked sessions
  listByUserId(userId: string): Promise<SessionData[]>;
  addToUserSessionSet(userId: string, sessionId: string, ttlSeconds: number): Promise<void>;

  // --- Priority 5: cheap revoke-all via session version (Redis-only hot path) ---
  /** Returns null if no version has been seeded into Redis yet for this user (cold start). */
  getUserSessionVersion(userId: string): Promise<number | null>;
  /** SET NX semantics — seeds the Redis counter from the DB's durable copy without clobbering a concurrent writer. */
  seedUserSessionVersion(userId: string, version: number): Promise<void>;
  /** Atomically increments the Redis counter and returns the new value. Callers also persist the durable DB copy. */
  incrementUserSessionVersion(userId: string): Promise<number>;

  /** Issues a new session and atomically retires the old one — used after login, OAuth login, and sensitive account changes. */
  rotate(oldSessionId: string | null, newSession: Session, ttlSeconds: number): Promise<void>;
  /** Marks step-up freshness on an existing session without rotating its ID. */
  recordStepUp(sessionId: string): Promise<void>;
  /** Flips emailVerified=true on every live session of the user — sessions snapshot the flag at creation, so mid-session verification must patch them. */
  markEmailVerified(userId: string): Promise<void>;
}

// ---------------------------------------------------------------------------
// Password Hasher
// ---------------------------------------------------------------------------
export interface IPasswordHasher {
  hash(password: string): Promise<string>;
  verify(hash: string, password: string): Promise<boolean>;
}

// ---------------------------------------------------------------------------
// Breach Checker (Priority 6 — port shape wired now, real HIBP integration
// deferred per README scope-outs until the "going public" phase)
// ---------------------------------------------------------------------------
export type BreachCheckResult = 'safe' | 'breached' | 'unavailable';

export interface IBreachChecker {
  check(password: string): Promise<BreachCheckResult>;
}

// ---------------------------------------------------------------------------
// OTP Hasher
// ---------------------------------------------------------------------------
export interface IOtpHasher {
  hash(otp: string): Promise<string>;
  verify(hash: string, otp: string, kid?: string): Promise<boolean>;
  currentKid?(): string;
}

// ---------------------------------------------------------------------------
// Email Sender
// ---------------------------------------------------------------------------
export interface SendEmailOptions {
  to: string;
  subject: string;
  html: string;
  text: string;
}

export interface IEmailSender {
  send(options: SendEmailOptions): Promise<void>;
  sendVerificationOtp(to: string, otp: string, ipAddress: string): Promise<void>;
  sendPasswordResetOtp(to: string, otp: string, ipAddress: string): Promise<void>;
  sendWelcome(to: string, firstName: string): Promise<void>;
  sendPasswordChangedAlert(to: string, firstName: string, ipAddress: string, userAgent: string, timestamp: Date): Promise<void>;
  sendNewDeviceAlert(to: string, firstName: string, ipAddress: string, userAgent: string, timestamp: Date): Promise<void>;
  sendAccountInvite(to: string, inviterName: string, inviteUrl: string): Promise<void>;
}

// ---------------------------------------------------------------------------
// SMS Sender
// ---------------------------------------------------------------------------
export interface ISmsSender {
  sendOtp(phoneNumber: string, otp: string): Promise<void>;
}

// ---------------------------------------------------------------------------
// OAuth Provider
// ---------------------------------------------------------------------------
export interface OAuthTokens {
  accessToken: string;
  refreshToken: string | null;
  expiresAt: Date | null;
  /**
   * Present only for OIDC providers (Google) — the ID token has already
   * been fully verified (signature against the provider's JWKS, iss, aud,
   * exp, iat, nonce) by the time this is populated. When set, the use-case
   * uses this instead of calling getUserProfile(), since these claims are
   * already authoritative and signed by the provider.
   */
  verifiedIdTokenProfile?: OAuthUserProfile;
}

export interface OAuthUserProfile {
  providerUserId: string;
  email: string;
  /** True only if the provider attests the email is verified (Google: `email_verified` claim; GitHub: verified primary email). */
  emailVerified: boolean;
  firstName: string;
  lastName: string;
  avatarUrl: string | null;
}

export interface OAuthAuthorizationParams {
  codeVerifier: string;
  codeChallenge: string;
  state: string;
  authUrl: string;
  /** OIDC nonce (Google only) — stored alongside state, checked against the ID token's `nonce` claim on callback. */
  nonce?: string;
}

export interface IOAuthProvider {
  readonly providerName: OAuthProvider;
  generateAuthorizationParams(redirectMetadata?: Record<string, string>): Promise<OAuthAuthorizationParams>;
  exchangeCode(code: string, codeVerifier: string, expectedNonce?: string): Promise<OAuthTokens>;
  getUserProfile(accessToken: string): Promise<OAuthUserProfile>;
}

// ---------------------------------------------------------------------------
// Rate Limiter
// ---------------------------------------------------------------------------
export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAt: Date;
}

export interface IRateLimiter {
  check(key: string, max: number, windowMs: number): Promise<RateLimitResult>;
  reset(key: string): Promise<void>;
}

// ---------------------------------------------------------------------------
// Login Attempt Tracker
// ---------------------------------------------------------------------------
export interface ILoginAttemptTracker {
  increment(email: string): Promise<number>; // Returns new attempt count
  getCount(email: string): Promise<number>;
  reset(email: string): Promise<void>;
  isLocked(email: string): Promise<boolean>;
}

// ---------------------------------------------------------------------------
// Cache Store (generic Redis operations)
// ---------------------------------------------------------------------------
export interface ICacheStore {
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  get(key: string): Promise<string | null>;
  /** Atomically returns and deletes a value. Required for one-time security state. */
  getDel?(key: string): Promise<string | null>;
  del(key: string): Promise<void>;
  sAdd(key: string, member: string, ttlSeconds?: number): Promise<void>;
  sMembers(key: string): Promise<string[]>;
  sRem(key: string, member: string): Promise<void>;
  exists(key: string): Promise<boolean>;
  incr(key: string, ttlSeconds?: number): Promise<number>;
  /**
   * Atomically stores `value` only if it is numerically greater than the value
   * already held (or the key is unset), returning whether this caller won.
   *
   * Exists for monotonic one-shot counters where read-then-write is a real
   * vulnerability — TOTP replay protection advances a time step, and two
   * concurrent requests presenting the same code must not both observe the
   * older step and both succeed.
   */
  setIfGreater(key: string, value: number, ttlSeconds: number): Promise<boolean>;
}

// ---------------------------------------------------------------------------
// MFA Factors (Priority 11)
// ---------------------------------------------------------------------------
export type MfaFactorType = 'totp' | 'webauthn';
export type MfaFactorStatus = 'pending' | 'active' | 'revoked';

export interface MfaFactorRecord {
  id: string;
  userId: string;
  type: MfaFactorType;
  status: MfaFactorStatus;
  secretEncrypted: string | null;
  label: string | null;
  createdAt: Date;
  activatedAt: Date | null;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
}

export interface IMfaFactorRepository {
  create(input: {
    id: string;
    userId: string;
    type: MfaFactorType;
    secretEncrypted: string;
    expiresAt: Date;
  }): Promise<MfaFactorRecord>;
  findActiveTotpByUserId(userId: string): Promise<MfaFactorRecord | null>;
  findPendingTotpByUserId(userId: string): Promise<MfaFactorRecord | null>;
  /** Expires/revokes any existing pending factor for this user — only one pending factor at a time. */
  expireAllPendingForUser(userId: string): Promise<void>;
  /** Activates the factor and atomically revokes any other active factor of the same type for the user. */
  activate(id: string): Promise<void>;
  revokeAllForUser(userId: string): Promise<void>;
  touchLastUsedAt(id: string): Promise<void>;
}

// ---------------------------------------------------------------------------
// Recovery Codes (Priority 11)
// ---------------------------------------------------------------------------
export interface IRecoveryCodeRepository {
  createMany(userId: string, codes: { id: string; codeHash: string; codeKid: string }[]): Promise<void>;
  /** Atomically marks the matching unused code used; returns true if one matched (single-use enforced here). */
  consume(userId: string, verify: (codeHash: string, codeKid: string) => Promise<boolean>): Promise<boolean>;
  deleteAllForUser(userId: string): Promise<void>;
  countRemaining(userId: string): Promise<number>;
}

// ---------------------------------------------------------------------------
// TOTP Service (Priority 11)
// ---------------------------------------------------------------------------
export interface ITotpService {
  generateSecret(): string;
  buildOtpauthUri(secret: string, accountLabel: string): string;
  /** epochTolerance gives a ±1 step (30s) window; afterTimeStep rejects replays. */
  verify(secret: string, token: string, afterTimeStep?: number): Promise<{ valid: boolean; timeStep?: number }>;
}

// ---------------------------------------------------------------------------
// Pre-auth Token Store (Priority 11)
// ---------------------------------------------------------------------------
export interface PreAuthTokenData {
  userId: string;
  email: string;
  requestId: string;
  /**
   * SHA-256 of the browser-binding secret (HttpOnly cookie set when the
   * password step succeeded) and the User-Agent. When present, the MFA step
   * must be completed from the same browser; a leaked token alone is useless.
   */
  bindingHash?: string;
}

export interface IPreAuthTokenStore {
  /** Returns the opaque token to hand to the client; stores only its hash. */
  create(data: PreAuthTokenData, ttlSeconds: number): Promise<string>;
  /** Read-only — does NOT consume. Returns null if missing/expired/already destroyed. */
  get(token: string): Promise<PreAuthTokenData | null>;
  /** Explicit single-use destruction, called once the outcome (success or attempts-exceeded) is final. */
  destroy(token: string): Promise<void>;
  /** Own attempt counter, distinct from the OTP/login ones — exceeding the cap invalidates the token. */
  incrementAttempts(token: string): Promise<number>;
}

// ---------------------------------------------------------------------------
// Email Outbox (Priority 13)
// ---------------------------------------------------------------------------
export type EmailOutboxStatus = 'pending' | 'processing' | 'sent' | 'failed';

export interface EmailOutboxRecord {
  id: string;
  toAddress: string;
  template: string;
  payload: Record<string, unknown>;
  status: EmailOutboxStatus;
  attempts: number;
  idempotencyKey: string | null;
  lastError: string | null;
  availableAt: Date;
  createdAt: Date;
  sentAt: Date | null;
  lockedAt: Date | null;
  /** Set when the row is claimed; every later write must present it (lease ownership). */
  leaseId: string | null;
  providerMessageId: string | null;
}

export interface EnqueueEmailInput {
  toAddress: string;
  template: string;
  payload: Record<string, unknown>;
  /** Optional — when provided, a duplicate enqueue with the same key is a no-op (unique constraint). */
  idempotencyKey?: string;
}

export interface IEmailOutboxRepository {
  enqueue(input: EnqueueEmailInput): Promise<void>;
  /** Atomically claims up to `limit` pending-and-due rows via SELECT ... FOR UPDATE SKIP LOCKED, marking them 'processing'. */
  claimBatch(limit: number): Promise<EmailOutboxRecord[]>;
  /**
   * All mark* writes are conditional on the lease the row was claimed with:
   * they return false (and change nothing) when the lease was lost, e.g.
   * because a stale 'processing' row was reclaimed by another worker.
   */
  /** Marks sent and redacts the payload in the same write — raw OTPs must never remain at rest after delivery. */
  markSent(id: string, leaseId: string, redactedPayload: Record<string, unknown>, providerMessageId: string): Promise<boolean>;
  /** Marks permanently failed and redacts payload when sensitive delivery material has expired. */
  markFailedExpired(id: string, leaseId: string, error: string, redactedPayload: Record<string, unknown>): Promise<boolean>;
  /**
   * Increments attempts; sets a new availableAt (backoff) or, when
   * `nextAvailableAt` is null, marks 'failed' and replaces the payload with
   * `redactedPayload` so no sensitive material stays at rest.
   */
  markFailedOrRetry(id: string, leaseId: string, error: string, nextAvailableAt: Date | null, redactedPayload?: Record<string, unknown>): Promise<boolean>;
  getDeliveryStats?(): Promise<{ pendingSecurityEmails: number; failedSecurityEmails: number; stuckSecurityEmails: number }>;
}

// ---------------------------------------------------------------------------
// RBAC Repository (auth-level roles & permissions)
// ---------------------------------------------------------------------------
export interface RoleRecord {
  id: string;
  name: string;
  description: string | null;
  isSystem: boolean;
  permissions: string[]; // permission keys
  createdAt: Date;
  updatedAt: Date;
}

export interface PermissionRecord {
  id: string;
  key: string;
  description: string | null;
  category: string | null;
  isSystem: boolean;
}

export interface AdminUserRecord {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
  isActive: boolean;
  roleId: string | null;
  roleName: string; // resolved (default 'user')
  createdAt: Date;
  lastLoginAt: Date | null;
}

export interface ListUsersFilter {
  search?: string;
  roleId?: string;
  limit: number;
  offset: number;
}

export interface IRbacRepository {
  // seeding / bootstrap
  upsertPermission(input: { key: string; description: string; category: string; isSystem: boolean }): Promise<PermissionRecord>;
  upsertRole(input: { name: string; description: string; isSystem: boolean }): Promise<RoleRecord>;
  setRolePermissions(roleId: string, permissionKeys: string[]): Promise<void>;
  getRoleByName(name: string): Promise<RoleRecord | null>;
  promoteUsersToRoleByEmail(emails: string[], roleId: string): Promise<number>;
  promoteUsersToRoleById(userIds: string[], roleId: string): Promise<number>;

  // resolution (hot path — service memoizes)
  listRolesWithPermissions(): Promise<RoleRecord[]>;
  listPermissions(): Promise<PermissionRecord[]>;

  // admin CRUD
  createRole(input: { name: string; description: string; permissionKeys: string[] }, audit?: CreateAuditLogInput): Promise<RoleRecord>;
  updateRole(roleId: string, input: { description?: string; permissionKeys?: string[] }, audit?: CreateAuditLogInput): Promise<RoleRecord>;
  deleteRole(roleId: string, audit?: CreateAuditLogInput): Promise<void>;

  // resolution helper (hot path)
  getUserRoleId(userId: string): Promise<string | null>;
  getUserEffectiveRole(userId: string): Promise<RoleRecord | null>;

  // users admin
  listUsers(filter: ListUsersFilter): Promise<{ users: AdminUserRecord[]; total: number }>;
  getUserAdmin(userId: string): Promise<AdminUserRecord | null>;
  assignUserRole(userId: string, roleId: string, audit?: CreateAuditLogInput): Promise<void>;
  setUserActive(userId: string, isActive: boolean, audit?: CreateAuditLogInput): Promise<void>;
  countUsers(): Promise<number>;
}
