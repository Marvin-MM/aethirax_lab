/**
 * Domain entities for the Auth Service.
 * Entities hold identity and business rules.
 * No infrastructure imports allowed.
 */
import type { OAuthProvider } from '../../shared/types/index.js';

// ---------------------------------------------------------------------------
// User Entity
// ---------------------------------------------------------------------------
export interface UserProps {
  id: string;
  email: string;
  passwordHash: string | null;
  firstName: string;
  lastName: string;
  username: string | null;
  phoneNumber: string | null;
  phoneVerified: boolean;
  emailVerified: boolean;
  avatarUrl: string | null;
  isActive: boolean;
  lastLoginAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
  /** Durable copy of the Redis-only session_version counter — see Priority 5. */
  sessionVersion: number;
  /** Priority 6: true when this user's stored password fails the current policy. */
  passwordUpgradeRequired: boolean;
  passwordUpgradeRequiredAt: Date | null;
  passwordUpgradeGraceExpiresAt: Date | null;
  /** Priority 10: new address during an in-progress email change. `email` is untouched until verified. */
  pendingEmail: string | null;
  /** Priority 11: true once a TOTP factor is active. Login requires a second factor when true. */
  mfaEnabled: boolean;
  /** LEGACY auth-level role FK (null → default `user` role, resolved via RbacService). */
  roleId?: string | null;
  /** Lifecycle status (§10.4). */
  status: UserStatus;
  deletionScheduledAt: Date | null;
  hardDeleteAfter: Date | null;
  /** Next sign-in must set a new password and review second factors (§10.2). */
  credentialResetRequired: boolean;
  /** Aethirax staff administrator (Admin API). Never exposed in tokens. */
  isStaffAdmin: boolean;
  /** Current password is shorter than the password-only minimum; it relies on an active second factor (§6.1). */
  passwordRequiresSecondFactor: boolean;
  passwordChangedAt: Date | null;
}

export type UserStatus = 'active' | 'deletion_scheduled';

export class User {
  readonly id: string;
  readonly email: string;
  readonly passwordHash: string | null;
  readonly firstName: string;
  readonly lastName: string;
  readonly username: string | null;
  readonly phoneNumber: string | null;
  readonly phoneVerified: boolean;
  readonly emailVerified: boolean;
  readonly avatarUrl: string | null;
  readonly isActive: boolean;
  readonly lastLoginAt: Date | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly sessionVersion: number;
  readonly passwordUpgradeRequired: boolean;
  readonly passwordUpgradeRequiredAt: Date | null;
  readonly passwordUpgradeGraceExpiresAt: Date | null;
  readonly pendingEmail: string | null;
  readonly mfaEnabled: boolean;
  readonly roleId: string | null;
  readonly status: UserStatus;
  readonly deletionScheduledAt: Date | null;
  readonly hardDeleteAfter: Date | null;
  readonly credentialResetRequired: boolean;
  readonly isStaffAdmin: boolean;
  readonly passwordRequiresSecondFactor: boolean;
  readonly passwordChangedAt: Date | null;

  constructor(props: UserProps) {
    this.id = props.id;
    this.email = props.email;
    this.passwordHash = props.passwordHash;
    this.firstName = props.firstName;
    this.lastName = props.lastName;
    this.username = props.username;
    this.phoneNumber = props.phoneNumber;
    this.phoneVerified = props.phoneVerified;
    this.emailVerified = props.emailVerified;
    this.avatarUrl = props.avatarUrl;
    this.isActive = props.isActive;
    this.lastLoginAt = props.lastLoginAt;
    this.createdAt = props.createdAt;
    this.updatedAt = props.updatedAt;
    this.sessionVersion = props.sessionVersion;
    this.passwordUpgradeRequired = props.passwordUpgradeRequired;
    this.passwordUpgradeRequiredAt = props.passwordUpgradeRequiredAt;
    this.passwordUpgradeGraceExpiresAt = props.passwordUpgradeGraceExpiresAt;
    this.pendingEmail = props.pendingEmail;
    this.mfaEnabled = props.mfaEnabled;
    this.roleId = props.roleId ?? null;
    this.status = props.status ?? 'active';
    this.deletionScheduledAt = props.deletionScheduledAt ?? null;
    this.hardDeleteAfter = props.hardDeleteAfter ?? null;
    this.credentialResetRequired = props.credentialResetRequired ?? false;
    this.isStaffAdmin = props.isStaffAdmin ?? false;
    this.passwordRequiresSecondFactor = props.passwordRequiresSecondFactor ?? false;
    this.passwordChangedAt = props.passwordChangedAt ?? null;
  }

  static create(
    props: Omit<
      UserProps,
      | 'createdAt' | 'updatedAt' | 'sessionVersion' | 'passwordUpgradeRequired' | 'passwordUpgradeRequiredAt'
      | 'passwordUpgradeGraceExpiresAt' | 'pendingEmail' | 'mfaEnabled' | 'status' | 'deletionScheduledAt'
      | 'hardDeleteAfter' | 'credentialResetRequired' | 'isStaffAdmin' | 'passwordRequiresSecondFactor' | 'passwordChangedAt'
    >,
  ): User {
    const now = new Date();
    return new User({
      ...props,
      createdAt: now,
      updatedAt: now,
      sessionVersion: 0,
      passwordUpgradeRequired: false,
      passwordUpgradeRequiredAt: null,
      passwordUpgradeGraceExpiresAt: null,
      pendingEmail: null,
      mfaEnabled: false,
      status: 'active',
      deletionScheduledAt: null,
      hardDeleteAfter: null,
      credentialResetRequired: false,
      isStaffAdmin: false,
      passwordRequiresSecondFactor: false,
      passwordChangedAt: null,
    });
  }

  /** True while the account is soft-deleted (only the restore interaction may sign in). */
  isDeletionScheduled(): boolean {
    return this.status === 'deletion_scheduled';
  }

  isPasswordUser(): boolean {
    return this.passwordHash !== null;
  }

  canChangeEmail(): boolean {
    // OAuth-only accounts (no password) cannot change email without first setting a password
    return this.passwordHash !== null;
  }

  fullName(): string {
    return `${this.firstName} ${this.lastName}`.trim();
  }
}

// ---------------------------------------------------------------------------
// OAuthAccount Entity
// ---------------------------------------------------------------------------
// Priority 12: no accessToken/refreshToken fields — provider tokens are
// never persisted for login-only OAuth (used in-memory during callback,
// then discarded).
export interface OAuthAccountProps {
  id: string;
  userId: string;
  provider: OAuthProvider;
  providerUserId: string;
  createdAt: Date;
  updatedAt: Date;
}

export class OAuthAccount {
  readonly id: string;
  readonly userId: string;
  readonly provider: OAuthProvider;
  readonly providerUserId: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;

  constructor(props: OAuthAccountProps) {
    this.id = props.id;
    this.userId = props.userId;
    this.provider = props.provider;
    this.providerUserId = props.providerUserId;
    this.createdAt = props.createdAt;
    this.updatedAt = props.updatedAt;
  }
}

// ---------------------------------------------------------------------------
// EmailVerification Entity
// ---------------------------------------------------------------------------
export interface EmailVerificationProps {
  id: string;
  userId: string;
  type: 'email_verification' | 'password_reset' | 'email_change';
  otpHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
  ipAddress: string;
}

export class EmailVerification {
  readonly id: string;
  readonly userId: string;
  readonly type: 'email_verification' | 'password_reset' | 'email_change';
  readonly otpHash: string;
  readonly expiresAt: Date;
  readonly usedAt: Date | null;
  readonly createdAt: Date;
  readonly ipAddress: string;

  constructor(props: EmailVerificationProps) {
    this.id = props.id;
    this.userId = props.userId;
    this.type = props.type;
    this.otpHash = props.otpHash;
    this.expiresAt = props.expiresAt;
    this.usedAt = props.usedAt;
    this.createdAt = props.createdAt;
    this.ipAddress = props.ipAddress;
  }

  isExpired(): boolean {
    return new Date() > this.expiresAt;
  }

  isUsed(): boolean {
    return this.usedAt !== null;
  }

  isValid(): boolean {
    return !this.isExpired() && !this.isUsed();
  }
}

// ---------------------------------------------------------------------------
// PhoneVerification Entity
// ---------------------------------------------------------------------------
export interface PhoneVerificationProps {
  id: string;
  userId: string;
  phoneNumber: string;
  otpHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
  ipAddress: string;
}

export class PhoneVerification {
  readonly id: string;
  readonly userId: string;
  readonly phoneNumber: string;
  readonly otpHash: string;
  readonly expiresAt: Date;
  readonly usedAt: Date | null;
  readonly createdAt: Date;
  readonly ipAddress: string;

  constructor(props: PhoneVerificationProps) {
    this.id = props.id;
    this.userId = props.userId;
    this.phoneNumber = props.phoneNumber;
    this.otpHash = props.otpHash;
    this.expiresAt = props.expiresAt;
    this.usedAt = props.usedAt;
    this.createdAt = props.createdAt;
    this.ipAddress = props.ipAddress;
  }

  isExpired(): boolean {
    return new Date() > this.expiresAt;
  }

  isUsed(): boolean {
    return this.usedAt !== null;
  }

  isValid(): boolean {
    return !this.isExpired() && !this.isUsed();
  }
}

// ---------------------------------------------------------------------------
// AuditLog Entity
// ---------------------------------------------------------------------------
export interface AuditLogProps {
  id: string;
  userId: string | null;
  eventType: string;
  ipAddress: string;
  userAgent: string;
  metadata: Record<string, unknown> | null;
  createdAt: Date;
}

export class AuditLog {
  readonly id: string;
  readonly userId: string | null;
  readonly eventType: string;
  readonly ipAddress: string;
  readonly userAgent: string;
  readonly metadata: Record<string, unknown> | null;
  readonly createdAt: Date;

  constructor(props: AuditLogProps) {
    this.id = props.id;
    this.userId = props.userId;
    this.eventType = props.eventType;
    this.ipAddress = props.ipAddress;
    this.userAgent = props.userAgent;
    this.metadata = props.metadata;
    this.createdAt = props.createdAt;
  }
}
