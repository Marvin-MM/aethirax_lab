/**
 * Shared test helpers and mock factories.
 * All mocks fully implement the port interfaces using in-memory stores.
 */
import type {
  IUserRepository,
  ISessionStore,
  IPasswordHasher,
  IOtpHasher,
  IEmailSender,
  ISmsSender,
  IAuditLogRepository,
  IVerificationRepository,
  IRateLimiter,
  ILoginAttemptTracker,
  ICacheStore,
  IAuditSubjectMapRepository,
  IBreachChecker,
  BreachCheckResult,
  CreateEmailVerificationInput,
  CreatePhoneVerificationInput,
  RateLimitResult,
  IPreAuthTokenStore,
  PreAuthTokenData,
  IMfaFactorRepository,
  MfaFactorRecord,
  IRecoveryCodeRepository,
  ITotpService,
  IEmailOutboxRepository,
  EmailOutboxRecord,
  EnqueueEmailInput,
} from '../../src/ports/outbound/index.js';
import type { Session, SessionData } from '../../src/domain/entities/session.js';
import type { User, EmailVerification, PhoneVerification, AuditLog } from '../../src/domain/entities/index.js';

// ---------------------------------------------------------------------------
// Mock User Repository
// ---------------------------------------------------------------------------
export function createMockUserRepo(overrides: Partial<IUserRepository> = {}): IUserRepository {
  const store = new Map<string, User>();

  return {
    findById: async (id: string) => store.get(id) ?? null,
    findByEmail: async (email: string) => [...store.values()].find((u) => u.email === email) ?? null,
    findByUsername: async (username: string) => [...store.values()].find((u) => u.username === username) ?? null,
    existsByEmail: async (email: string) => [...store.values()].some((u) => u.email === email),
    existsByUsername: async (username: string) => [...store.values()].some((u) => u.username === username),
    existsByPhone: async (phone: string) => [...store.values()].some((u) => u.phoneNumber === phone),
    findMany: async (ids: string[]) => ids.map((id) => store.get(id)).filter(Boolean) as User[],
    create: async (user) => {
      const u = { ...user, username: user.username ?? null, phoneNumber: user.phoneNumber ?? null, phoneVerified: false, emailVerified: user.emailVerified ?? false, avatarUrl: user.avatarUrl ?? null, isActive: true, lastLoginAt: null, createdAt: new Date(), updatedAt: new Date() } as User;
      store.set(u.id, u);
      return u;
    },
    update: async (id: string, data) => {
      const existing = store.get(id);
      if (!existing) throw new Error('User not found');
      const updated = { ...existing, ...data, updatedAt: new Date() } as User;
      store.set(id, updated);
      return updated;
    },
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Session Store
// ---------------------------------------------------------------------------
export function createMockSessionStore(overrides: Partial<ISessionStore> = {}): ISessionStore {
  const sessions = new Map<string, Session>();
  const userSets = new Map<string, Set<string>>();
  const versions = new Map<string, number>();

  const store: ISessionStore = {
    create: async (session: Session) => { sessions.set(session.sessionId, session); },
    findById: async (id: string) => sessions.get(id) ?? null,
    refresh: async (_sessionId: string, _newTtl: number) => {},
    revoke: async (sessionId: string, userId: string) => {
      sessions.delete(sessionId);
      userSets.get(userId)?.delete(sessionId);
    },
    revokeAll: async (userId: string) => {
      const ids = userSets.get(userId) ?? new Set<string>();
      for (const id of ids) sessions.delete(id);
      userSets.delete(userId);
      return ids.size;
    },
    listByUserId: async (userId: string): Promise<SessionData[]> => {
      const ids = [...(userSets.get(userId) ?? [])];
      return ids.map((id) => {
        const s = sessions.get(id);
        return s ? s.toRedisData() : null;
      }).filter(Boolean) as SessionData[];
    },
    addToUserSessionSet: async (userId: string, sessionId: string) => {
      if (!userSets.has(userId)) userSets.set(userId, new Set());
      userSets.get(userId)!.add(sessionId);
    },
    getUserSessionVersion: async (userId: string) => versions.get(userId) ?? null,
    seedUserSessionVersion: async (userId: string, version: number) => {
      if (!versions.has(userId)) versions.set(userId, version);
    },
    incrementUserSessionVersion: async (userId: string) => {
      const next = (versions.get(userId) ?? 0) + 1;
      versions.set(userId, next);
      return next;
    },
    rotate: async (oldSessionId: string | null, newSession: Session, ttlSeconds: number) => {
      await store.create(newSession, ttlSeconds);
      await store.addToUserSessionSet(newSession.userId, newSession.sessionId, ttlSeconds);
      if (oldSessionId && oldSessionId !== newSession.sessionId) {
        await store.revoke(oldSessionId, newSession.userId);
      }
    },
    recordStepUp: async (sessionId: string) => {
      const s = sessions.get(sessionId);
      if (s) sessions.set(sessionId, s.withStepUp());
    },
    markEmailVerified: async (_userId: string) => {},
    ...overrides,
  };

  return store;
}

// ---------------------------------------------------------------------------
// Mock Password Hasher
// ---------------------------------------------------------------------------
export function createMockPasswordHasher(overrides: Partial<IPasswordHasher> = {}): IPasswordHasher {
  return {
    hash: async (password: string) => `hashed:${password}`,
    verify: async (hash: string, password: string) => hash === `hashed:${password}`,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock OTP Hasher
// ---------------------------------------------------------------------------
export function createMockOtpHasher(overrides: Partial<IOtpHasher> = {}): IOtpHasher {
  return {
    hash: async (otp: string) => `otphash:${otp}`,
    verify: async (hash: string, otp: string) => hash === `otphash:${otp}`,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Email Sender
// ---------------------------------------------------------------------------
type SentEmail = { to: string; type: string };
export function createMockEmailSender(overrides: Partial<IEmailSender> = {}): IEmailSender & { sent: SentEmail[] } {
  const sent: SentEmail[] = [];
  return {
    send: async ({ to }) => { sent.push({ to, type: 'generic' }); },
    sendVerificationOtp: async (to) => { sent.push({ to, type: 'verification' }); },
    sendPasswordResetOtp: async (to) => { sent.push({ to, type: 'password-reset' }); },
    sendWelcome: async (to) => { sent.push({ to, type: 'welcome' }); },
    sendPasswordChangedAlert: async (to) => { sent.push({ to, type: 'password-changed' }); },
    sendNewDeviceAlert: async (to) => { sent.push({ to, type: 'new-device' }); },
    sendAccountInvite: async (to) => { sent.push({ to, type: 'invite' }); },
    sent,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock SMS Sender
// ---------------------------------------------------------------------------
export function createMockSmsSender(overrides: Partial<ISmsSender> = {}): ISmsSender & { sent: string[] } {
  const sent: string[] = [];
  return {
    sendOtp: async (phoneNumber: string) => { sent.push(phoneNumber); },
    sent,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Audit Log Repository
// ---------------------------------------------------------------------------
export function createMockAuditRepo(overrides: Partial<IAuditLogRepository> = {}): IAuditLogRepository {
  return {
    create: async () => ({ id: crypto.randomUUID() }) as AuditLog,
    findByUserId: async () => [],
    listRecent: async () => ({ items: [], total: 0 }),
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Verification Repository
// ---------------------------------------------------------------------------
export function createMockVerificationRepo(overrides: Partial<IVerificationRepository> = {}): IVerificationRepository {
  const emailStore = new Map<string, EmailVerification>();
  const phoneStore = new Map<string, PhoneVerification>();

  return {
    createEmailVerification: async (input: CreateEmailVerificationInput) => {
      const record = { id: input.id, userId: input.userId, type: input.type, otpHash: input.otpHash, expiresAt: input.expiresAt, usedAt: null, attempts: 0, ipAddress: input.ipAddress, createdAt: new Date() } as unknown as EmailVerification;
      emailStore.set(input.userId, record);
      return record;
    },
    findLatestEmailVerification: async (userId: string) => emailStore.get(userId) ?? null,
    findEmailVerificationById: async (id: string) => [...emailStore.values()].find((v) => v.id === id) ?? null,
    markEmailVerificationUsed: async () => {},
    verifyEmailOtpTransaction: async ({ verifyFn, onSuccess }) => {
      // Simplified in-memory implementation
      const verified = await verifyFn('mock-hash', 'v1');
      if (verified) await onSuccess(null);
      return { success: verified };
    },
    createPhoneVerification: async (input: CreatePhoneVerificationInput) => {
      const record = { id: input.id, userId: input.userId, phoneNumber: input.phoneNumber, otpHash: input.otpHash, expiresAt: input.expiresAt, usedAt: null, attempts: 0, ipAddress: input.ipAddress, createdAt: new Date() } as unknown as PhoneVerification;
      phoneStore.set(input.userId, record);
      return record;
    },
    findLatestPhoneVerification: async (userId: string) => phoneStore.get(userId) ?? null,
    markPhoneVerificationUsed: async () => {},
    verifyPhoneOtpTransaction: async ({ verifyFn, onSuccess }) => {
      const verified = await verifyFn('mock-hash', 'v1');
      if (verified) await onSuccess(null);
      return { success: verified };
    },
    deleteExpiredAndUsedBefore: async () => 0,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Rate Limiter
// ---------------------------------------------------------------------------
export function createMockRateLimiter(overrides: Partial<IRateLimiter> = {}): IRateLimiter {
  return {
    check: async (_key: string, _max: number, _windowMs: number): Promise<RateLimitResult> => ({
      allowed: true,
      remaining: 99,
      resetAt: new Date(Date.now() + 60000),
    }),
    reset: async () => {},
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Login Attempt Tracker
// ---------------------------------------------------------------------------
export function createMockLoginTracker(overrides: Partial<ILoginAttemptTracker> = {}): ILoginAttemptTracker {
  const counts = new Map<string, number>();
  return {
    increment: async (email: string) => {
      const n = (counts.get(email) ?? 0) + 1;
      counts.set(email, n);
      return n;
    },
    getCount: async (email: string) => counts.get(email) ?? 0,
    reset: async (email: string) => { counts.delete(email); },
    isLocked: async () => false,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Audit Subject Map Repository
// ---------------------------------------------------------------------------
export function createMockAuditSubjectMapRepo(
  overrides: Partial<IAuditSubjectMapRepository> = {},
): IAuditSubjectMapRepository {
  const store = new Map<string, { displayIdentifier: string | null; ipLastSeen: string | null; createdAt: Date; pseudonymizedAt: Date | null }>();

  return {
    upsert: async (userId: string, displayIdentifier: string, ipAddress?: string) => {
      store.set(userId, {
        displayIdentifier,
        ipLastSeen: ipAddress ?? null,
        createdAt: store.get(userId)?.createdAt ?? new Date(),
        pseudonymizedAt: null,
      });
    },
    pseudonymize: async (userId: string) => {
      const existing = store.get(userId);
      if (existing) {
        store.set(userId, { ...existing, displayIdentifier: null, ipLastSeen: null, pseudonymizedAt: new Date() });
      }
    },
    findByUserId: async (userId: string) => {
      const entry = store.get(userId);
      return entry ? { userId, ...entry } : null;
    },
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Breach Checker
// ---------------------------------------------------------------------------
export function createMockBreachChecker(result: BreachCheckResult = 'safe'): IBreachChecker {
  return {
    check: async (_password: string) => result,
  };
}

// ---------------------------------------------------------------------------
// Mock Pre-auth Token Store
// ---------------------------------------------------------------------------
export function createMockPreAuthTokenStore(overrides: Partial<IPreAuthTokenStore> = {}): IPreAuthTokenStore {
  const store = new Map<string, PreAuthTokenData>();
  const attempts = new Map<string, number>();

  return {
    create: async (data: PreAuthTokenData) => {
      const token = crypto.randomUUID();
      store.set(token, data);
      return token;
    },
    get: async (token: string) => store.get(token) ?? null,
    destroy: async (token: string) => { store.delete(token); attempts.delete(token); },
    incrementAttempts: async (token: string) => {
      const n = (attempts.get(token) ?? 0) + 1;
      attempts.set(token, n);
      return n;
    },
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock MFA Factor Repository
// ---------------------------------------------------------------------------
export function createMockMfaFactorRepo(overrides: Partial<IMfaFactorRepository> = {}): IMfaFactorRepository {
  const store = new Map<string, MfaFactorRecord>();

  return {
    create: async (input) => {
      const record: MfaFactorRecord = {
        id: input.id,
        userId: input.userId,
        type: input.type,
        status: 'pending',
        secretEncrypted: input.secretEncrypted,
        label: null,
        createdAt: new Date(),
        activatedAt: null,
        expiresAt: input.expiresAt,
        lastUsedAt: null,
      };
      store.set(record.id, record);
      return record;
    },
    findActiveTotpByUserId: async (userId) =>
      [...store.values()].find((f) => f.userId === userId && f.type === 'totp' && f.status === 'active') ?? null,
    findPendingTotpByUserId: async (userId) =>
      [...store.values()].find(
        (f) => f.userId === userId && f.type === 'totp' && f.status === 'pending' && f.expiresAt! > new Date(),
      ) ?? null,
    expireAllPendingForUser: async (userId) => {
      for (const [id, f] of store) {
        if (f.userId === userId && f.status === 'pending') store.set(id, { ...f, status: 'revoked' });
      }
    },
    activate: async (id) => {
      const f = store.get(id);
      if (f) store.set(id, { ...f, status: 'active', activatedAt: new Date() });
    },
    revokeAllForUser: async (userId) => {
      for (const [id, f] of store) {
        if (f.userId === userId) store.set(id, { ...f, status: 'revoked' });
      }
    },
    touchLastUsedAt: async (id) => {
      const f = store.get(id);
      if (f) store.set(id, { ...f, lastUsedAt: new Date() });
    },
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Recovery Code Repository
// ---------------------------------------------------------------------------
export function createMockRecoveryCodeRepo(overrides: Partial<IRecoveryCodeRepository> = {}): IRecoveryCodeRepository {
  const store = new Map<string, { userId: string; codeHash: string; codeKid: string; usedAt: Date | null }>();

  return {
    createMany: async (userId, codes) => {
      for (const c of codes) store.set(c.id, { userId, codeHash: c.codeHash, codeKid: c.codeKid, usedAt: null });
    },
    consume: async (userId, verify) => {
      for (const [id, c] of store) {
        if (c.userId === userId && !c.usedAt && (await verify(c.codeHash, c.codeKid))) {
          store.set(id, { ...c, usedAt: new Date() });
          return true;
        }
      }
      return false;
    },
    deleteAllForUser: async (userId) => {
      for (const [id, c] of store) {
        if (c.userId === userId) store.delete(id);
      }
    },
    countRemaining: async (userId) =>
      [...store.values()].filter((c) => c.userId === userId && !c.usedAt).length,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock TOTP Service — deterministic "code" derived from the secret, with
// in-memory replay tracking honoring afterTimeStep like the real otplib-backed one.
// ---------------------------------------------------------------------------
/** Deterministic 6-digit "code" for a given secret — mirrors real TOTP's fixed-width digit output. */
export function mockTotpCodeFor(secret: string): string {
  let hash = 0;
  for (const ch of secret) hash = (hash * 31 + ch.charCodeAt(0)) % 1_000_000;
  return hash.toString().padStart(6, '0');
}

export function createMockTotpService(overrides: Partial<ITotpService> = {}): ITotpService {
  return {
    generateSecret: () => 'MOCKSECRETMOCKSECRET',
    buildOtpauthUri: (secret, accountLabel) => `otpauth://totp/${accountLabel}?secret=${secret}`,
    verify: async (secret: string, token: string, afterTimeStep?: number) => {
      if (token !== mockTotpCodeFor(secret)) return { valid: false };
      const timeStep = 1;
      if (afterTimeStep !== undefined && timeStep <= afterTimeStep) return { valid: false };
      return { valid: true, timeStep };
    },
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mock Email Outbox Repository
// ---------------------------------------------------------------------------
export function createMockEmailOutboxRepo(
  overrides: Partial<IEmailOutboxRepository> = {},
): IEmailOutboxRepository & { rows: Map<string, EmailOutboxRecord> } {
  const rows = new Map<string, EmailOutboxRecord>();

  const store: IEmailOutboxRepository & { rows: Map<string, EmailOutboxRecord> } = {
    rows,
    enqueue: async (input: EnqueueEmailInput) => {
      if (input.idempotencyKey && [...rows.values()].some((r) => r.idempotencyKey === input.idempotencyKey)) {
        return; // duplicate — no-op, mirrors the unique-constraint ON CONFLICT behavior
      }
      const id = crypto.randomUUID();
      rows.set(id, {
        id,
        toAddress: input.toAddress,
        template: input.template,
        payload: input.payload,
        status: 'pending',
        attempts: 0,
        idempotencyKey: input.idempotencyKey ?? null,
        lastError: null,
        availableAt: new Date(),
        createdAt: new Date(),
        sentAt: null,
        lockedAt: null,
        leaseId: null,
        providerMessageId: null,
      });
    },
    claimBatch: async (limit: number) => {
      const claimed = [...rows.values()]
        .filter((r) => r.status === 'pending' && r.availableAt <= new Date())
        .slice(0, limit);
      const leaseId = crypto.randomUUID();
      for (const r of claimed) rows.set(r.id, { ...r, status: 'processing', lockedAt: new Date(), leaseId });
      return claimed.map((r) => ({ ...r, status: 'processing' as const, lockedAt: new Date(), leaseId }));
    },
    markSent: async (id: string, leaseId: string, redactedPayload, providerMessageId) => {
      const r = rows.get(id);
      if (!r || r.leaseId !== leaseId) return false;
      rows.set(id, { ...r, status: 'sent', sentAt: new Date(), lockedAt: null, leaseId: null, providerMessageId, payload: redactedPayload });
      return true;
    },
    markFailedExpired: async (id: string, leaseId: string, error: string, redactedPayload) => {
      const r = rows.get(id);
      if (!r || r.leaseId !== leaseId) return false;
      rows.set(id, { ...r, status: 'failed', lastError: error, payload: redactedPayload, leaseId: null });
      return true;
    },
    markFailedOrRetry: async (id: string, leaseId: string, error: string, nextAvailableAt: Date | null, redactedPayload) => {
      const r = rows.get(id);
      if (!r || r.leaseId !== leaseId) return false;
      rows.set(id, {
        ...r,
        attempts: r.attempts + 1,
        lastError: error,
        status: nextAvailableAt ? 'pending' : 'failed',
        availableAt: nextAvailableAt ?? r.availableAt,
        leaseId: null,
        ...(!nextAvailableAt && redactedPayload && { payload: redactedPayload }),
      });
      return true;
    },
    ...overrides,
  };

  return store;
}

// ---------------------------------------------------------------------------
// Mock Cache Store
// ---------------------------------------------------------------------------
export function createMockCacheStore(overrides: Partial<ICacheStore> = {}): ICacheStore {
  const store = new Map<string, string>();
  const sets = new Map<string, Set<string>>();
  const counters = new Map<string, number>();

  return {
    get: async (key: string) => store.get(key) ?? null,
    set: async (key: string, value: string) => { store.set(key, value); },
    del: async (key: string) => { store.delete(key); sets.delete(key); },
    sAdd: async (key: string, member: string) => {
      if (!sets.has(key)) sets.set(key, new Set());
      sets.get(key)!.add(member);
    },
    sMembers: async (key: string) => [...(sets.get(key) ?? [])],
    sRem: async (key: string, member: string) => { sets.get(key)?.delete(member); },
    exists: async (key: string) => store.has(key) || sets.has(key),
    incr: async (key: string) => {
      const n = (counters.get(key) ?? 0) + 1;
      counters.set(key, n);
      return n;
    },
    // Mirrors the Lua compare-and-set: only a strictly greater value wins, so
    // a test can exercise the TOTP replay guard the same way Redis enforces it.
    setIfGreater: async (key: string, value: number) => {
      const current = store.get(key);
      if (current !== undefined && Number(current) >= value) return false;
      store.set(key, value.toString());
      return true;
    },
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Test user factory
// ---------------------------------------------------------------------------
export function makeTestUser(overrides: Partial<{
  id: string;
  email: string;
  /** Pass null to represent an OAuth-only user with no local password credential. */
  passwordHash: string | null;
  firstName: string;
  lastName: string;
  emailVerified: boolean;
  isActive: boolean;
  mfaEnabled: boolean;
  pendingEmail: string | null;
}> = {}): User {
  // `undefined` means "not provided" → use the default; `null` is an explicit
  // signal that the user has no local password (OAuth-only account).
  const passwordHash = 'passwordHash' in overrides
    ? overrides.passwordHash   // null or a caller-supplied hash
    : 'hashed:password123';    // default for tests that don't care
  return {
    id: overrides.id ?? crypto.randomUUID(),
    email: overrides.email ?? 'test@example.com',
    passwordHash,
    firstName: overrides.firstName ?? 'Test',
    lastName: overrides.lastName ?? 'User',
    username: null,
    phoneNumber: null,
    phoneVerified: false,
    emailVerified: overrides.emailVerified ?? true,
    avatarUrl: null,
    isActive: overrides.isActive ?? true,
    lastLoginAt: null,
    createdAt: new Date(),
    updatedAt: new Date(),
    sessionVersion: 0,
    passwordUpgradeRequired: false,
    pendingEmail: overrides.pendingEmail ?? null,
    mfaEnabled: overrides.mfaEnabled ?? false,
    status: 'active',
    deletionScheduledAt: null,
    hardDeleteAfter: null,
    credentialResetRequired: false,
    isStaffAdmin: false,
    passwordRequiresSecondFactor: false,
    passwordChangedAt: null,
  } as unknown as User;
}

/**
 * Minimal RbacService stub for use-case tests. New users resolve to the
 * default `user` role with no platform permissions — enough to satisfy
 * signup/login which only call roleIdForNewUser + resolve.
 */
export function createMockRbacService(overrides: Partial<{
  roleIdForNewUser: (email: string, userId?: string) => Promise<string | null>;
  resolve: (roleId: string | null | undefined) => Promise<{ roleName: string; permissions: string[] }>;
  resolveForUser: (userId: string) => Promise<{ roleName: string; permissions: string[] }>;
}> = {}) {
  return {
    roleIdForNewUser: overrides.roleIdForNewUser ?? (async () => null),
    resolve: overrides.resolve ?? (async () => ({ roleName: 'user', permissions: [] })),
    resolveForUser: overrides.resolveForUser ?? (async () => ({ roleName: 'user', permissions: [] })),
  } as unknown as import('../../src/application/services/rbac.service.js').RbacService;
}
