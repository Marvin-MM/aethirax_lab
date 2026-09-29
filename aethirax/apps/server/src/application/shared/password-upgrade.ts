import type { User } from '../../domain/entities/index.js';
import { AuthError } from '../../shared/errors/index.js';

export const PASSWORD_UPGRADE_GRACE_DAYS = 30;

export function passwordUpgradeGraceExpiresAt(from = new Date()): Date {
  return new Date(from.getTime() + PASSWORD_UPGRADE_GRACE_DAYS * 24 * 60 * 60 * 1000);
}

export function assertPasswordUpgradeNotBlocking(user: User): void {
  if (!user.passwordUpgradeRequired) return;

  throw new AuthError(
    'Please update your password before continuing with this sensitive action.',
    'PASSWORD_UPGRADE_REQUIRED',
    403,
  );
}

