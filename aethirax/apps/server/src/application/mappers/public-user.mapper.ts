/**
 * The only place a domain User entity is translated into something safe to
 * return from an HTTP response or gRPC call. UserProfile's field list is
 * explicit (not a spread of User), so adding a new sensitive field to the
 * User entity (a TOTP secret, a recovery-code hash, an OAuth token) can
 * never leak through this mapper without a deliberate code change here.
 */
import type { User } from '../../domain/entities/index.js';
import type { OAuthProvider, UserProfile } from '../../shared/types/index.js';

/**
 * `role`/`permissions` are resolved by the caller from the user's role_id via
 * RbacService (default `user` / no permissions). Kept as params so this mapper
 * stays a pure, leak-proof projection with no DB access.
 */
export function toPublicUser(
  user: User,
  oauthProviders: OAuthProvider[] = [],
  role: string = 'user',
  permissions: string[] = [],
): UserProfile {
  return {
    id: user.id,
    email: user.email,
    firstName: user.firstName,
    lastName: user.lastName,
    username: user.username,
    phoneNumber: user.phoneNumber,
    phoneVerified: user.phoneVerified,
    emailVerified: user.emailVerified,
    avatarUrl: user.avatarUrl,
    isActive: user.isActive,
    lastLoginAt: user.lastLoginAt,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
    oauthProviders,
    role,
    permissions,
    passwordUpgradeRequired: user.passwordUpgradeRequired,
    hasPassword: user.passwordHash !== null,
    mfaEnabled: user.mfaEnabled,
    pendingEmail: user.pendingEmail,
  };
}
