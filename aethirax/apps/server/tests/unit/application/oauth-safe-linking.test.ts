/**
 * Priority 12: OAuth/OIDC hardening — safe account linking.
 * Exercises OAuthCallbackUseCase's business logic via a mock IOAuthProvider
 * (the actual Google ID-token JWKS/signature verification lives in
 * oauth-providers.ts and is provider-specific plumbing; what matters here —
 * and what carries the real account-takeover risk — is the use-case's
 * matching/linking/verified-email logic, which is provider-agnostic).
 */
import { describe, test, expect } from 'bun:test';
import { OAuthCallbackUseCase, OAuthAuthorizeUseCase } from '../../../src/application/use-cases/oauth.use-cases.js';
import {
  createMockUserRepo,
  createMockSessionStore,
  createMockAuditRepo,
  createMockCacheStore,
  makeTestUser,
} from '../../helpers/mocks.js';
import type { IOAuthAccountRepository, IOAuthProvider } from '../../../src/ports/outbound/index.js';
import type { User, OAuthAccount } from '../../../src/domain/entities/index.js';

function buildOAuthAccountRepo(): IOAuthAccountRepository & { links: OAuthAccount[] } {
  const links: OAuthAccount[] = [];
  return {
    links,
    findByProvider: async (provider, providerUserId) =>
      links.find((l) => l.provider === provider && l.providerUserId === providerUserId) ?? null,
    findByUserId: async (userId) => links.filter((l) => l.userId === userId),
    create: async (input) => {
      const link = { ...input, createdAt: new Date(), updatedAt: new Date() } as OAuthAccount;
      links.push(link);
      return link;
    },
    deleteByUserIdAndProvider: async (userId, provider) => {
      const idx = links.findIndex((l) => l.userId === userId && l.provider === provider);
      if (idx >= 0) links.splice(idx, 1);
    },
  };
}

function buildProvider(profile: Partial<Awaited<ReturnType<IOAuthProvider['getUserProfile']>>> = {}): IOAuthProvider {
  return {
    providerName: 'google',
    generateAuthorizationParams: async () => ({ authUrl: 'https://example.com', state: 's', codeVerifier: 'v', codeChallenge: 'c' }),
    exchangeCode: async () => ({ accessToken: 'tok', refreshToken: null, expiresAt: null }),
    getUserProfile: async () => ({
      providerUserId: 'pid-1', email: 'user@example.com', emailVerified: true, firstName: 'A', lastName: 'B', avatarUrl: null,
      ...profile,
    }),
  };
}

async function setupState(cacheStore: ReturnType<typeof createMockCacheStore>, extra: Record<string, unknown> = {}) {
  await cacheStore.set('oauth_state:s1', JSON.stringify({ codeVerifier: 'v', provider: 'google', flowType: 'login', ...extra }), 600);
}

describe('OAuth signup requires verified email (Priority 12)', () => {
  test('pauses account creation — no placeholder user — when email is unverified', async () => {
    const userRepo = createMockUserRepo();
    const oauthAccountRepo = buildOAuthAccountRepo();
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore);

    const provider = buildProvider({ emailVerified: false });
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    await expect(
      useCase.execute({ provider: 'google', code: 'c', state: 's1', userAgent: 'ua', ipAddress: '127.0.0.1' }),
    ).rejects.toThrow(/not verified/i);

    expect(oauthAccountRepo.links).toHaveLength(0);
  });
});

describe('OAuth login resolves by provider identity, then verified email (Priority 12)', () => {
  test('a verified OAuth email matching an existing password account requires explicit linking', async () => {
    const existingUser = makeTestUser({ id: 'existing-1', email: 'user@example.com', emailVerified: false });
    const store = new Map([[existingUser.id, existingUser]]);
    const userRepo = createMockUserRepo({
      findById: async (id) => store.get(id) ?? null,
      findByEmail: async (email) => [...store.values()].find((u) => u.email === email) ?? null,
      update: async (id, data) => {
        const existing = store.get(id)!;
        const updated = { ...existing, ...data } as User;
        store.set(id, updated);
        return updated;
      },
    });
    const oauthAccountRepo = buildOAuthAccountRepo();
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore);

    const provider = buildProvider({ email: 'user@example.com' });
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    await expect(useCase.execute({ provider: 'google', code: 'c', state: 's1', userAgent: 'ua', ipAddress: '127.0.0.1' }))
      .rejects.toMatchObject({ code: 'ACCOUNT_LINK_REQUIRED', statusCode: 409 });
    expect(oauthAccountRepo.links).toEqual([]);
  });

  test('an unverified OAuth email never auto-links to an existing account', async () => {
    const existingUser = makeTestUser({ id: 'existing-1', email: 'user@example.com' });
    const store = new Map([[existingUser.id, existingUser]]);
    const userRepo = createMockUserRepo({
      findByEmail: async (email) => [...store.values()].find((u) => u.email === email) ?? null,
    });
    const oauthAccountRepo = buildOAuthAccountRepo();
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore);

    const provider = buildProvider({ email: 'user@example.com', emailVerified: false });
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    await expect(
      useCase.execute({ provider: 'google', code: 'c', state: 's1', userAgent: 'ua', ipAddress: '127.0.0.1' }),
    ).rejects.toThrow(/not verified/i);

    expect(oauthAccountRepo.links).toHaveLength(0);
  });

  test('a returning OAuth login resolves via the (provider, provider_user_id) link, ignoring email entirely', async () => {
    const existingUser = makeTestUser({ id: 'u1', email: 'user@example.com' });
    const store = new Map([[existingUser.id, existingUser]]);
    const userRepo = createMockUserRepo({
      findById: async (id) => store.get(id) ?? null,
      findByEmail: async () => null, // even if this returned something, the link takes priority
      update: async (id, data) => {
        const existing = store.get(id)!;
        const updated = { ...existing, ...data } as User;
        store.set(id, updated);
        return updated;
      },
    });
    const oauthAccountRepo = buildOAuthAccountRepo();
    await oauthAccountRepo.create({ id: 'link-1', userId: 'u1', provider: 'google', providerUserId: 'pid-1' });
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore);

    const provider = buildProvider();
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    const result = await useCase.execute({ provider: 'google', code: 'c', state: 's1', userAgent: 'ua', ipAddress: '127.0.0.1' });
    expect(result.sessionId).toBeString();
    expect(result.isNewUser).toBe(false);
  });

  test('OAuth login rejects deactivated accounts', async () => {
    const existingUser = makeTestUser({ id: 'u1', email: 'user@example.com', isActive: false });
    const store = new Map([[existingUser.id, existingUser]]);
    const userRepo = createMockUserRepo({
      findById: async (id) => store.get(id) ?? null,
      findByEmail: async (email) => [...store.values()].find((u) => u.email === email) ?? null,
    });
    const oauthAccountRepo = buildOAuthAccountRepo();
    await oauthAccountRepo.create({ id: 'link-1', userId: 'u1', provider: 'google', providerUserId: 'pid-1' });
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore);

    const provider = buildProvider();
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    await expect(
      useCase.execute({ provider: 'google', code: 'c', state: 's1', userAgent: 'ua', ipAddress: '127.0.0.1' }),
    ).rejects.toThrow(/deactivated/i);
  });
});

describe('Explicit OAuth linking (Priority 12)', () => {
  test('links the provider to the authenticated user via the linkUserId state, never via email matching', async () => {
    const user = makeTestUser({ id: 'u1', email: 'user@example.com' });
    const userRepo = createMockUserRepo({ findById: async () => user });
    const oauthAccountRepo = buildOAuthAccountRepo();
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore, { flowType: 'link', linkUserId: 'u1' });

    const provider = buildProvider();
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    const result = await useCase.execute({ provider: 'google', code: 'c', state: 's1', currentUserId: 'u1', userAgent: 'ua', ipAddress: '127.0.0.1' });
    expect(result.linked).toBe(true);
    expect(result.sessionId).toBeNull();
    expect(oauthAccountRepo.links).toEqual([
      expect.objectContaining({ userId: 'u1', provider: 'google', providerUserId: 'pid-1' }),
    ]);
  });

  test('rejects linking a provider account already linked to a different user', async () => {
    const user = makeTestUser({ id: 'u2', email: 'other@example.com' });
    const userRepo = createMockUserRepo({ findById: async () => user });
    const oauthAccountRepo = buildOAuthAccountRepo();
    await oauthAccountRepo.create({ id: 'link-1', userId: 'someone-else', provider: 'google', providerUserId: 'pid-1' });
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore, { flowType: 'link', linkUserId: 'u2' });

    const provider = buildProvider();
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    await expect(
      useCase.execute({ provider: 'google', code: 'c', state: 's1', currentUserId: 'u2', userAgent: 'ua', ipAddress: '127.0.0.1' }),
    ).rejects.toThrow(/already linked/i);
  });

  test('OAuthAuthorizeUseCase stores linkUserId in the state for the callback to pick up', async () => {
    const cacheStore = createMockCacheStore();
    const provider = buildProvider();
    const useCase = new OAuthAuthorizeUseCase(cacheStore, () => provider);

    const { state } = await useCase.execute({ provider: 'google', linkUserId: 'u1' });
    const stored = JSON.parse((await cacheStore.get(`oauth_state:${state}`))!);
    expect(stored.linkUserId).toBe('u1');
    expect(stored.flowType).toBe('link');
  });

  test('OAuthAuthorizeUseCase stores stepUpUserId in the state for provider re-auth', async () => {
    const cacheStore = createMockCacheStore();
    const provider = buildProvider();
    const useCase = new OAuthAuthorizeUseCase(cacheStore, () => provider);

    const { state } = await useCase.execute({ provider: 'google', stepUpUserId: 'u1' });
    const stored = JSON.parse((await cacheStore.get(`oauth_state:${state}`))!);
    expect(stored.stepUpUserId).toBe('u1');
    expect(stored.flowType).toBe('step_up');
  });
});

describe('OAuth step-up (Priority 11/12)', () => {
  test('marks the current session as stepped up when the linked provider identity matches', async () => {
    const user = makeTestUser({ id: 'u1', email: 'user@example.com', passwordHash: null });
    const userRepo = createMockUserRepo({ findById: async () => user });
    const oauthAccountRepo = buildOAuthAccountRepo();
    await oauthAccountRepo.create({ id: 'link-1', userId: 'u1', provider: 'google', providerUserId: 'pid-1' });
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore, { flowType: 'step_up', stepUpUserId: 'u1' });
    let steppedUpSessionId: string | null = null;
    const sessionStore = createMockSessionStore({
      recordStepUp: async (sessionId) => { steppedUpSessionId = sessionId; },
    });

    const provider = buildProvider();
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, sessionStore, createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    const result = await useCase.execute({
      provider: 'google',
      code: 'c',
      state: 's1',
      currentUserId: 'u1',
      currentSessionId: 'sess-1',
      userAgent: 'ua',
      ipAddress: '127.0.0.1',
    });

    expect(result.stepUp).toBe(true);
    expect(result.sessionId).toBeNull();
    expect(steppedUpSessionId).not.toBeNull();
    // Non-null assertion: the not.toBeNull() above guarantees this at runtime;
    // the cast is required because Bun's expect() types don't narrow the outer variable.
    expect(steppedUpSessionId!).toBe('sess-1');
  });

  test('rejects OAuth step-up when the provider identity is linked to another user', async () => {
    const user = makeTestUser({ id: 'u1', email: 'user@example.com', passwordHash: null });
    const userRepo = createMockUserRepo({ findById: async () => user });
    const oauthAccountRepo = buildOAuthAccountRepo();
    await oauthAccountRepo.create({ id: 'link-1', userId: 'someone-else', provider: 'google', providerUserId: 'pid-1' });
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore, { flowType: 'step_up', stepUpUserId: 'u1' });

    const provider = buildProvider();
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    await expect(
      useCase.execute({
        provider: 'google',
        code: 'c',
        state: 's1',
        currentUserId: 'u1',
        currentSessionId: 'sess-1',
        userAgent: 'ua',
        ipAddress: '127.0.0.1',
      }),
    ).rejects.toThrow(/did not match/i);
  });
});

describe('Provider tokens are never persisted (Priority 12)', () => {
  test('the created OAuthAccount link has no token fields', async () => {
    const userRepo = createMockUserRepo();
    const oauthAccountRepo = buildOAuthAccountRepo();
    const cacheStore = createMockCacheStore();
    await setupState(cacheStore);

    const provider = buildProvider();
    const useCase = new OAuthCallbackUseCase(
      userRepo, oauthAccountRepo, createMockSessionStore(), createMockAuditRepo(), cacheStore, () => provider,
      { sessionTtlDays: 7 },
    );

    await useCase.execute({ provider: 'google', code: 'c', state: 's1', userAgent: 'ua', ipAddress: '127.0.0.1' });

    expect(oauthAccountRepo.links).toHaveLength(1);
    const link = oauthAccountRepo.links[0]!;
    expect('accessToken' in link).toBe(false);
    expect('refreshToken' in link).toBe(false);
    const createdUser = await userRepo.findByEmail('user@example.com');
    expect(createdUser?.emailVerified).toBe(true);
  });
});
