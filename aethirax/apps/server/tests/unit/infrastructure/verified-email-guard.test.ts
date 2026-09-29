import { describe, expect, it } from 'bun:test';
import { requireVerifiedEmail, type AuthContext } from '../../../src/adapters/inbound/http/middleware/session.middleware.js';
import { AuthError } from '../../../src/shared/errors/index.js';

const auth: AuthContext = {
  userId: 'user-1',
  email: 'pending@example.com',
  sessionId: 'session-1',
  emailVerified: false,
  aal: 1,
  lastStepUpAt: null,
};

describe('requireVerifiedEmail', () => {
  it('rejects authenticated but unverified users with a stable 403 code', () => {
    try {
      requireVerifiedEmail(auth);
      throw new Error('expected the guard to reject');
    } catch (error) {
      expect(error).toBeInstanceOf(AuthError);
      expect((error as AuthError).code).toBe('EMAIL_NOT_VERIFIED');
      expect((error as AuthError).statusCode).toBe(403);
    }
  });

  it('returns the authenticated context after verification', () => {
    expect(requireVerifiedEmail({ ...auth, emailVerified: true })).toEqual({ ...auth, emailVerified: true });
  });
});
