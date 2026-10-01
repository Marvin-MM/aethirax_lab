/**
 * Interactions (§7.4): an in-progress sign-in or authorization that needs
 * the user to do something (log in, verify e-mail, complete MFA, step up,
 * accept terms, link an account…).
 *
 * - Stored in Redis under a random id with a 15-minute TTL.
 * - Bound to ONE browser by the `__Host-aethirax_interaction` cookie: the
 *   record keeps only SHA-256(cookie value). An interaction id presented
 *   without the matching cookie is rejected (prevents interaction injection).
 * - The backend decides every state transition; the web app only renders
 *   the step it is told to render.
 */
import type { Acr, AuthenticationEvent } from '../../credential/domain/assurance.js';

export type InteractionPurpose = 'sign_in' | 'authorize' | 'admin_sign_in' | 'logout' | 'recovery';

/** Requirements the completed sign-in must satisfy (from acr_values / max_age / prompt). */
export interface InteractionRequirements {
  acr: Acr | null;
  maxAgeSeconds: number | null;
  forceLogin: boolean;
}

export interface InteractionState {
  id: string;
  bindingHash: string;
  purpose: InteractionPurpose;
  createdAt: string;
  expiresAt: string;
  clientId: string | null;
  /** Validated post-completion target for standalone (non-OIDC) sign-in. */
  returnTo: string | null;
  /** Validated OIDC authorization request (Phase 4); resumed on completion. */
  authorization: Record<string, unknown> | null;
  requirements: InteractionRequirements;
  rememberMe: boolean;
  /** Set once a primary factor identified the user. */
  subject: { userId: string; email: string } | null;
  /** Factors satisfied during this interaction (drive acr/amr). */
  factors: AuthenticationEvent[];
  /**
   * Evidence already recorded on the reused SSO session (`sessionHandle`).
   * Counts when deciding the next step, but is not re-recorded as fresh
   * authentication (it must not move auth_time).
   */
  inheritedFactors: AuthenticationEvent[];
  /** Existing SSO session being reused/stepped up, if any (public handle). */
  sessionHandle: string | null;
  /** A verification code was already sent during this interaction. */
  emailCodeSent: boolean;
  /** Forced credential reset progress (§10.2): e-mail re-verified, new password set. */
  reset?: { codeSent: boolean; emailVerified: boolean; passwordSet: boolean };
  /** Path B recovery progress (§10.1); purpose `recovery` only. */
  recovery?: RecoveryInteractionData;
  /**
   * A provider identity whose verified e-mail belongs to an existing account
   * (§6.6): it is linked only after the user proves that account with its own
   * sign-in method, never on the e-mail match alone.
   */
  pendingLink?: { provider: string; providerUserId: string; email: string };
}

export type RecoveryStage = 'email' | 'verify_primary' | 'verify_recovery_email' | 'waiting' | 'support' | 'set_password';

export interface RecoveryInteractionData {
  stage: RecoveryStage;
  /** Null when the address matched no eligible account (the flow looks identical). */
  userId: string | null;
  maskedEmail: string | null;
  maskedRecoveryEmail: string | null;
  availableAt: string | null;
  /** Primary address re-verified in THIS interaction (required to complete). */
  primaryVerified: boolean;
}

/** Everything proven for this interaction's subject: reused session evidence + fresh factors. */
export function effectiveFactors(state: Pick<InteractionState, 'factors' | 'inheritedFactors'>): AuthenticationEvent[] {
  return [...(state.inheritedFactors ?? []), ...state.factors];
}

export function hasSecondFactor(factors: readonly AuthenticationEvent[]): boolean {
  return factors.some((f) => f.method === 'totp' || f.method === 'recovery_code' || f.method === 'passkey');
}

/**
 * The user is identified (a sign-in method succeeded). A passkey signs in on
 * its own: with user verification it is AAL2, without it AAL1 (`pop`).
 */
export function hasPrimaryFactor(factors: readonly AuthenticationEvent[]): boolean {
  return factors.some((f) => f.method === 'password' || f.method === 'federated' || f.method === 'passkey');
}
