/**
 * Priority 10: pending email change flow.
 * - Requesting a change stores pending_email only; active email/emailVerified
 *   are untouched until confirmation.
 * - The old address is notified; the OTP goes to the new address.
 * - Confirming promotes pending_email -> email and revokes other sessions.
 * - An expired, never-confirmed change leaves the active email untouched
 *   (the cleanup job clears pending_email — covered separately).
 */
import { describe, test, expect } from 'bun:test';
import { RequestEmailChangeUseCase, CompleteEmailChangeUseCase } from '../../../src/application/use-cases/profile.use-cases.js';
import type { SecurityNotification } from '../../../src/contexts/notification/domain/security-notification.js';
import {
  createMockUserRepo,
  createMockPasswordHasher,
  createMockAuditRepo,
  createMockVerificationRepo,
  createMockEmailSender,
  createMockOtpHasher,
  createMockCacheStore,
  createMockSessionStore,
  makeTestUser,
} from '../../helpers/mocks.js';
import type { User } from '../../../src/domain/entities/index.js';

function buildUserStore(user: User) {
  const store = new Map<string, User>([[user.id, user]]);
  const userRepo = createMockUserRepo({
    findById: async (id) => store.get(id) ?? null,
    existsByEmail: async (email) => [...store.values()].some((u) => u.email === email),
    update: async (id, data) => {
      const existing = store.get(id);
      if (!existing) throw new Error('not found');
      const updated = { ...existing, ...data } as User;
      store.set(id, updated);
      return updated;
    },
  });
  return { userRepo, store };
}

describe('RequestEmailChangeUseCase (Priority 10)', () => {
  test('stores pending_email only — active email and emailVerified are untouched', async () => {
    const user = makeTestUser({ email: 'old@example.com', passwordHash: 'hashed:correct-pass' });
    const { userRepo, store } = buildUserStore(user);
    const passwordHasher = createMockPasswordHasher();
    const auditRepo = createMockAuditRepo();
    const verificationRepo = createMockVerificationRepo();
    const emailSender = createMockEmailSender();
    const otpHasher = createMockOtpHasher();

    const useCase = new RequestEmailChangeUseCase(userRepo, passwordHasher, auditRepo, verificationRepo, emailSender, otpHasher);

    await useCase.execute({
      userId: user.id, newEmail: 'new@example.com', password: 'correct-pass', ipAddress: '127.0.0.1', userAgent: 'ua',
    });

    const updated = store.get(user.id)!;
    expect(updated.email).toBe('old@example.com');
    expect(updated.emailVerified).toBe(true); // unchanged from makeTestUser default
    expect(updated.pendingEmail).toBe('new@example.com');
  });

  test('sends the OTP to the NEW address and notifies the OLD address', async () => {
    const user = makeTestUser({ email: 'old@example.com', passwordHash: 'hashed:correct-pass' });
    const { userRepo } = buildUserStore(user);
    const emailSender = createMockEmailSender();
    const notices: SecurityNotification[] = [];

    const useCase = new RequestEmailChangeUseCase(
      userRepo, createMockPasswordHasher(), createMockAuditRepo(), createMockVerificationRepo(), emailSender, createMockOtpHasher(),
      { notify: async (n) => { notices.push(n); } },
    );

    await useCase.execute({
      userId: user.id, newEmail: 'new@example.com', password: 'correct-pass', ipAddress: '127.0.0.1', userAgent: 'ua',
    });

    expect(emailSender.sent.some((e) => e.to === 'new@example.com' && e.type === 'verification')).toBe(true);
    // The OLD address gets a security notification (with a report code), the new one only the OTP.
    expect(notices).toHaveLength(1);
    expect(notices[0]).toMatchObject({ type: 'email_change_requested', recipients: ['old@example.com'], details: { maskedAddress: 'n**@example.com' } });
  });

  test('rejects a new email that already belongs to a verified account', async () => {
    const user = makeTestUser({ id: 'user-1', email: 'old@example.com', passwordHash: 'hashed:correct-pass' });
    const other = makeTestUser({ id: 'user-2', email: 'taken@example.com' });
    const store = new Map([[user.id, user], [other.id, other]]);
    const userRepo = createMockUserRepo({
      findById: async (id) => store.get(id) ?? null,
      existsByEmail: async (email) => [...store.values()].some((u) => u.email === email),
    });

    const useCase = new RequestEmailChangeUseCase(
      userRepo, createMockPasswordHasher(), createMockAuditRepo(), createMockVerificationRepo(), createMockEmailSender(), createMockOtpHasher(),
    );

    await expect(
      useCase.execute({ userId: user.id, newEmail: 'taken@example.com', password: 'correct-pass', ipAddress: '127.0.0.1', userAgent: 'ua' }),
    ).rejects.toThrow(/already in use/i);
  });
});

describe('CompleteEmailChangeUseCase (Priority 10)', () => {
  test('promotes pending_email to email, sets emailVerified, clears pending_email, revokes other sessions', async () => {
    const user = makeTestUser({ email: 'old@example.com' });
    const { userRepo, store } = buildUserStore({ ...user, pendingEmail: 'new@example.com' } as User);
    const otpHasher = createMockOtpHasher({ verify: async () => true });
    const verificationRepo = createMockVerificationRepo();
    const auditRepo = createMockAuditRepo();
    const cacheStore = createMockCacheStore();
    const sessionStore = createMockSessionStore();
    const current = await sessionStore.issue({
      user: { id: user.id, email: user.email, emailVerified: true },
      sessionClass: 'standard', authEvents: [{ method: 'password' }], ipAddress: '127.0.0.1', userAgent: 'ua',
    });
    const other = await sessionStore.issue({
      user: { id: user.id, email: user.email, emailVerified: true },
      sessionClass: 'standard', authEvents: [{ method: 'password' }], ipAddress: '127.0.0.2', userAgent: 'ua',
    });

    const useCase = new CompleteEmailChangeUseCase(userRepo, verificationRepo, auditRepo, otpHasher, cacheStore, sessionStore);

    const rotated = await useCase.execute({ userId: user.id, currentSessionHandle: current.session.handle, otp: '123456', ipAddress: '127.0.0.1', userAgent: 'ua' });

    const updated = store.get(user.id)!;
    expect(updated.email).toBe('new@example.com');
    expect(updated.emailVerified).toBe(true);
    expect(updated.pendingEmail).toBeNull();
    // Every previous session ends (including the caller's); the caller gets a fresh one.
    expect((await sessionStore.validate(current.secret)).valid).toBe(false);
    expect((await sessionStore.validate(other.secret)).valid).toBe(false);
    const fresh = await sessionStore.validate(rotated.sessionSecret);
    expect(fresh.valid).toBe(true);
    expect(fresh.valid && fresh.session.email).toBe('new@example.com');
  });

  test('throws if there is no pending email change', async () => {
    const user = makeTestUser({ email: 'old@example.com' });
    const { userRepo } = buildUserStore(user);
    const useCase = new CompleteEmailChangeUseCase(
      userRepo, createMockVerificationRepo(), createMockAuditRepo(), createMockOtpHasher(), createMockCacheStore(), createMockSessionStore(),
    );

    await expect(
      useCase.execute({ userId: user.id, currentSessionHandle: 'ses_none', otp: '123456', ipAddress: '127.0.0.1', userAgent: 'ua' }),
    ).rejects.toThrow(/no email change/i);
  });
});
