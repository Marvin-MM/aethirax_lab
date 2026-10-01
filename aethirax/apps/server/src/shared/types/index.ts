/**
 * Shared type definitions used across all layers.
 * These types have no dependencies on infrastructure.
 */

// ---------------------------------------------------------------------------
// Standard API response envelope
// ---------------------------------------------------------------------------
export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
    details?: unknown;
  };
  requestId?: string;
}

// ---------------------------------------------------------------------------
// OAuth Provider enum
// ---------------------------------------------------------------------------
export const OAuthProvider = {
  GOOGLE: 'google',
  GITHUB: 'github',
} as const;

export type OAuthProvider = (typeof OAuthProvider)[keyof typeof OAuthProvider];

export const OAUTH_PROVIDERS: OAuthProvider[] = [OAuthProvider.GOOGLE, OAuthProvider.GITHUB];

// ---------------------------------------------------------------------------
// Verification type enum
// ---------------------------------------------------------------------------
export const VerificationType = {
  EMAIL_VERIFICATION: 'email_verification',
  PASSWORD_RESET: 'password_reset',
  EMAIL_CHANGE: 'email_change',
  RECOVERY_EMAIL: 'recovery_email',
} as const;

export type VerificationType = (typeof VerificationType)[keyof typeof VerificationType];

// ---------------------------------------------------------------------------
// Audit event types
// ---------------------------------------------------------------------------
export const AuditEventType = {
  SIGNUP: 'signup',
  LOGIN_SUCCESS: 'login_success',
  LOGIN_FAILURE: 'login_failure',
  LOGOUT: 'logout',
  LOGOUT_ALL: 'logout_all',
  PASSWORD_RESET_REQUESTED: 'password_reset_requested',
  PASSWORD_RESET_COMPLETED: 'password_reset_completed',
  PASSWORD_CHANGED: 'password_changed',
  EMAIL_VERIFICATION_SENT: 'email_verification_sent',
  EMAIL_VERIFIED: 'email_verified',
  PHONE_VERIFICATION_SENT: 'phone_verification_sent',
  PHONE_VERIFIED: 'phone_verified',
  OAUTH_LINKED: 'oauth_linked',
  OAUTH_LOGIN: 'oauth_login',
  SESSION_REVOKED: 'session_revoked',
  ALL_SESSIONS_REVOKED: 'all_sessions_revoked',
  PROFILE_UPDATED: 'profile_updated',
  ACCOUNT_DEACTIVATED: 'account_deactivated',
  EMAIL_CHANGE_REQUESTED: 'email_change_requested',
  PHONE_UPDATED: 'phone_updated',
  // --- Priority 3/10/11/12 additions ---
  MFA_ENABLED: 'mfa_enabled',
  MFA_ACTIVATED: 'mfa_activated',
  MFA_DISABLED: 'mfa_disabled',
  MFA_VERIFIED: 'mfa_verified',
  RECOVERY_CODE_USED: 'recovery_code_used',
  RECOVERY_CODES_REGENERATED: 'recovery_codes_regenerated',
  STEP_UP_COMPLETED: 'step_up_completed',
  OAUTH_LINK_ADDED: 'oauth_link_added',
  OAUTH_LINK_REMOVED: 'oauth_link_removed',
  EMAIL_CHANGE_COMPLETED: 'email_change_completed',
  PHONE_CHANGE_COMPLETED: 'phone_change_completed',
  SESSION_VERSION_INCREMENTED: 'session_version_incremented',
  PASSWORD_BREACH_CHECK_UNAVAILABLE: 'password_breach_check_unavailable',
  ADMIN_ROLE_CREATED: 'admin_role_created',
  ADMIN_ROLE_UPDATED: 'admin_role_updated',
  ADMIN_ROLE_DELETED: 'admin_role_deleted',
  ADMIN_USER_ROLE_CHANGED: 'admin_user_role_changed',
  ADMIN_USER_STATUS_CHANGED: 'admin_user_status_changed',
  // --- Phase 2: identity & credentials ---
  RECOVERY_EMAIL_CHANGE_REQUESTED: 'recovery_email_change_requested',
  RECOVERY_EMAIL_CHANGED: 'recovery_email_changed',
  RECOVERY_EMAIL_REMOVED: 'recovery_email_removed',
  TERMS_ACCEPTED: 'terms_accepted',
  LEGAL_DOCUMENT_PUBLISHED: 'legal_document_published',
  STAFF_ADMIN_GRANTED: 'staff_admin_granted',
  SECOND_FACTOR_REMOVAL_BLOCKED: 'second_factor_removal_blocked',
  // --- Phase 4: OIDC provider ---
  OAUTH_AUTHORIZATION_GRANTED: 'oauth_authorization_granted',
  OAUTH_GRANT_REVOKED: 'oauth_grant_revoked',
  OAUTH_TOKEN_ISSUED: 'oauth_token_issued',
  OAUTH_CODE_REPLAY: 'oauth_code_replay',
  REFRESH_TOKEN_REUSE: 'security.refresh_token_reuse',
  REFRESH_TOKEN_GRACE_REPLAY: 'refresh_token_grace_replay',
  OIDC_LOGOUT: 'oidc_logout',
  SIGNING_KEY_STAGED: 'signing_key_staged',
  SIGNING_KEY_PROMOTED: 'signing_key_promoted',
  SIGNING_KEY_RETIRED: 'signing_key_retired',
  SIGNING_KEY_EMERGENCY_ROTATION: 'signing_key_emergency_rotation',
  // --- Phase 5: passkeys ---
  PASSKEY_ADDED: 'passkey_added',
  PASSKEY_RENAMED: 'passkey_renamed',
  PASSKEY_REMOVED: 'passkey_removed',
  PASSKEY_AUTHENTICATION_FAILED: 'passkey_authentication_failed',
  PASSKEY_COUNTER_ANOMALY: 'security.passkey_counter_anomaly',
  TOTP_REMOVED: 'totp_removed',
  // --- Phase 6: account lifecycle ---
  SECURITY_LOCKDOWN: 'security.lockdown',
  SECURITY_REPORT_FAILED: 'security_report_failed',
  EMAIL_CHANGE_REVERTED: 'security.email_change_reverted',
  RECOVERY_REQUEST_STARTED: 'account_recovery_started',
  RECOVERY_REQUEST_READY: 'account_recovery_ready',
  RECOVERY_REQUEST_COMPLETED: 'security.account_recovery_completed',
  RECOVERY_REQUEST_CANCELLED: 'account_recovery_cancelled',
  RECOVERY_REQUEST_EXPIRED: 'account_recovery_expired',
  RECOVERY_VERIFICATION_FAILED: 'account_recovery_verification_failed',
  SENSITIVE_CHANGE_BLOCKED: 'sensitive_change_blocked',
  CREDENTIAL_RESET_COMPLETED: 'credential_reset_completed',
  ACCOUNT_DELETION_SCHEDULED: 'account_deletion_scheduled',
  ACCOUNT_RESTORED: 'account_restored',
  ACCOUNT_HARD_DELETED: 'account_hard_deleted',
  PRODUCT_EVENT_EMITTED: 'product_event_emitted',
  // --- Phase 8: events ---
  EVENT_DELIVERY_DEAD_LETTERED: 'event_delivery_dead_lettered',
  WEBHOOK_SUBSCRIPTION_CHANGED: 'webhook_subscription_changed',
  // --- Phase 9: gRPC v1 ---
  GRPC_USER_LOOKUP_BY_EMAIL: 'grpc_user_lookup_by_email',
  GRPC_USER_GRANTS_REVOKED: 'grpc_user_grants_revoked',
  // --- Phase 10: platform ---
  AUDIT_CHAIN_VERIFIED: 'audit_chain_verified',
  AUDIT_CHAIN_BROKEN: 'security.audit_chain_broken',
  KILL_SWITCH_CHANGED: 'kill_switch_changed',
  CHALLENGE_FAILED: 'challenge_failed',
  ADMIN_ACTION: 'admin_action',
  ADMIN_ACCESS_DENIED: 'admin_access_denied',
} as const;

export type AuditEventType = (typeof AuditEventType)[keyof typeof AuditEventType];

const AUDIT_EVENT_TYPE_VALUES: ReadonlySet<string> = new Set(Object.values(AuditEventType));

export function isAuditEventType(value: unknown): value is AuditEventType {
  return typeof value === 'string' && AUDIT_EVENT_TYPE_VALUES.has(value);
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------
export interface PaginationParams {
  page: number;
  pageSize: number;
}

export interface PaginatedResult<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  hasMore: boolean;
}

// ---------------------------------------------------------------------------
// User public profile (safe to return to client — no sensitive fields)
// ---------------------------------------------------------------------------
export interface UserProfile {
  id: string;
  email: string;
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
  oauthProviders: OAuthProvider[];
  /** Auth-level role name (default `user`). Distinct from org-level roles in downstream services. */
  role: string;
  /** Effective auth-level permission keys granted by the user's role. */
  permissions: string[];
  /** Priority 6: true when the stored password fails the current policy — prompt a change, never block login. */
  passwordUpgradeRequired: boolean;
  /** True when the user has a local password credential in addition to any linked providers. */
  hasPassword: boolean;
  /** Priority 11: true once an MFA factor has been activated. */
  mfaEnabled: boolean;
  /** Priority 10: the unverified new address mid-change, or null. `email` stays untouched until this is confirmed. */
  pendingEmail: string | null;
}

// ---------------------------------------------------------------------------
// Session info (safe to return to client)
// ---------------------------------------------------------------------------
export interface SessionInfo {
  /** Public session handle (legacy field name). Never the cookie secret. */
  sessionId: string;
  userAgent: string;
  /** Masked (legacy field name kept for compatibility). */
  ipAddress: string;
  maskedIp: string;
  device: string;
  sessionClass: string;
  createdAt: Date;
  lastSeenAt: Date;
  expiresAt: Date;
  isCurrent: boolean;
}
