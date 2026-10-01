/**
 * Priority 9: OAuth `state` is one-time use — invalidated immediately on
 * first use, not just left to expire via TTL. A replayed callback with the
 * same state must be rejected.
 */
import { describe, test, expect } from 'bun:test';
import { OAuthCallbackUseCase } from '../../../src/application/use-cases/oauth.use-cases.js';
import type { OAuthCallbackResult } from '../../../src/application/use-cases/oauth.use-cases.js';
import {
  createMockUserRepo,
  createMockSessionStore,
  createMockAuditRepo,
  createMockCacheStore,
} from '../../helpers/mocks.js';
import type { IOAuthAccountRepository, IOAuthProvider } from '../../../src/ports/outbound/index.js';

function buildUseCase() {
  // No pre-existing user — this exercises the new-account creation path,
  // which requires a provider-verified email (Priority 12).
  const userRepo = createMockUserRepo({
    findByEmail: async () => null,
  });
  const oauthAccountRepo: IOAuthAccountRepository = {
    findByProvider: async () => null,
    findByUserId: async () => [],
    create: async (input) => ({ ...input, id: crypto.randomUUID(), createdAt: new Date(), updatedAt: new Date() }) as never,
    deleteByUserIdAndProvider: async () => {},
  };
  const sessionStore = createMockSessionStore();
  const auditRepo = createMockAuditRepo();
  const cacheStore = createMockCacheStore();

  const provider: IOAuthProvider = {
    providerName: 'google',
    generateAuthorizationParams: async () => ({ authUrl: 'https://example.com', state: 'state-1', codeVerifier: 'verifier', codeChallenge: 'challenge' }),
    exchangeCode: async () => ({ accessToken: 'tok', refreshToken: null, expiresAt: null }),
    getUserProfile: async () => ({
      providerUserId: 'pid-1', email: 'oauth-user@example.com', emailVerified: true, firstName: 'O', lastName: 'Auth', avatarUrl: null,
    }),
  };

  const useCase = new OAuthCallbackUseCase(
    userRepo,
    oauthAccountRepo,
    sessionStore,
    auditRepo,
    cacheStore,
    () => provider,
  );

  return { useCase, cacheStore };
}

describe('OAuth state one-time use (Priority 9)', () => {
  test('a reused state is rejected on the second callback attempt', async () => {
    const { useCase, cacheStore } = buildUseCase();
    await cacheStore.set('oauth_state:state-1', JSON.stringify({ codeVerifier: 'verifier', provider: 'google', flowType: 'login' }), 600);

    const first = (await useCase.execute({
      provider: 'google', code: 'code-1', state: 'state-1', userAgent: 'ua', ipAddress: '127.0.0.1',
    })) as OAuthCallbackResult;
    expect(first.sessionSecret).toBeString();

    await expect(
      useCase.execute({ provider: 'google', code: 'code-1', state: 'state-1', userAgent: 'ua', ipAddress: '127.0.0.1' }),
    ).rejects.toThrow(/state/i);
  });
});
