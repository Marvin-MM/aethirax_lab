/**
 * Priority 2: safe data mappers.
 * toPublicUser must never surface password_hash (or any other sensitive
 * field that may be added to User later) regardless of what the underlying
 * User entity carries.
 */
import { describe, test, expect } from 'bun:test';
import { toPublicUser } from '../../../src/application/mappers/public-user.mapper.js';
import { makeTestUser } from '../../helpers/mocks.js';

describe('toPublicUser (Priority 2: safe data mappers)', () => {
  test('never includes passwordHash in the returned shape', () => {
    const user = makeTestUser({ passwordHash: 'super-secret-hash' });
    const publicUser = toPublicUser(user);

    expect('passwordHash' in publicUser).toBe(false);
    expect(JSON.stringify(publicUser)).not.toContain('super-secret-hash');
  });

  test('passes through allowed fields and the supplied oauthProviders list', () => {
    const user = makeTestUser({ email: 'a@example.com' });
    const publicUser = toPublicUser(user, ['google']);

    expect(publicUser.email).toBe('a@example.com');
    expect(publicUser.oauthProviders).toEqual(['google']);
  });

  test('defaults oauthProviders to an empty array when omitted', () => {
    const user = makeTestUser();
    const publicUser = toPublicUser(user);
    expect(publicUser.oauthProviders).toEqual([]);
  });

  test('exposes mfaEnabled and pendingEmail (frontend needs these to render MFA/email-change state)', () => {
    const user = makeTestUser({ mfaEnabled: true, pendingEmail: 'new@example.com' });
    const publicUser = toPublicUser(user);

    expect(publicUser.mfaEnabled).toBe(true);
    expect(publicUser.pendingEmail).toBe('new@example.com');
  });

  test('exposes only whether a local password credential exists', () => {
    expect(toPublicUser(makeTestUser({ passwordHash: 'hash' })).hasPassword).toBe(true);
    expect(toPublicUser(makeTestUser({ passwordHash: null })).hasPassword).toBe(false);
  });
});
