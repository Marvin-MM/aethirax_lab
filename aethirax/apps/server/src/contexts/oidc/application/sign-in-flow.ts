/**
 * Hosted sign-in state machine (§7.4, §6.3, §6.5). The backend decides every
 * transition; the web app renders the step it is told to render.
 *
 *   show_login ──password / passkey / social──▶ [email unverified?] show_verify_email
 *              ──social, e-mail of an existing account──▶ show_link_account
 *                            [second factor needed?] show_mfa
 *                            [material legal change?] show_terms
 *                            [credential reset required?] show_password_change
 *                            complete ──▶ SSO session + redirect
 *
 * Rules:
 * - An account whose e-mail is unverified never completes sign-in (or an
 *   OIDC authorization): it pauses at `show_verify_email` and receives a
 *   6-digit code. Unauthenticated failures stay generic and never reveal
 *   verification status (§6.3).
 * - A second factor is required when the account has one, when AAL2 is
 *   requested, or for staff administrator sign-in. If AAL2 is requested and
 *   the account has no second factor → UNMET_AUTHENTICATION_REQUIREMENTS.
 * - E-mail codes verify the address; they never count as a factor.
 * - Hosted signup is enumeration-safe: an existing address gets a
 *   notification e-mail and the browser sees the same verify step.
 */
import type { IAuditLogRepository, IPasswordHasher, IUserRepository, IAuditSubjectMapRepository, IBreachChecker, IRecoveryCodeRepository, IOAuthAccountRepository, OAuthUserProfile } from '../../../ports/outbound/index.js';
import type { OAuthProvider } from '../../../shared/types/index.js';
import type { InteractionState } from '../domain/interaction.js';
import { effectiveFactors, hasPrimaryFactor, hasSecondFactor } from '../domain/interaction.js';
import type { InteractionService } from './interaction.service.js';
import type { PasswordAuthenticator } from '../../credential/application/password-authenticator.js';
import type { SecondFactorVerifier } from '../../credential/application/second-factor-verifier.js';
import type { PasskeyService } from '../../credential/application/passkey.service.js';
import { PasskeyVerificationError } from '../../credential/application/passkey.service.js';
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import type { ISecondFactorInventory } from '../../credential/ports/second-factor-inventory.port.js';
import type { LegalService } from '../../legal/application/legal.service.js';
import type { SessionService } from '../../session/application/session.service.js';
import type { SocialProviderRegistry } from '../../identity/application/social-provider-registry.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import { maskEmail } from '../../notification/domain/security-notification.js';
import { ACR_AAL2 } from '../../credential/domain/assurance.js';
import { acceptNewPassword, assertSecondFactorRemovalAllowed } from '../../credential/domain/password-policy.js';
import { contextWordsFromEmail } from '../../../domain/value-objects/password-blocklist.js';
import { Email } from '../../../domain/value-objects/email.js';
import type { SendEmailVerificationUseCase, ConfirmEmailVerificationUseCase } from '../../../application/use-cases/email-verification.use-cases.js';
import { assertPasswordNotBreached } from '../../../application/shared/breach-check.js';
import { AuthError, InvalidCredentialsError, OtpError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import type { InteractionStep, LegalDocumentSummary, SecondFactorMethod } from '@aethirax/contracts';
import type { RotatedSession } from '../../session/application/rotated-session.js';
import type { IFeatureGate } from '../../platform/ports/feature-gate.port.js';
import type { IBotProtection } from '../../platform/ports/bot-protection.port.js';

export interface RequestContext {
  ipAddress: string;
  userAgent: string;
  /** Secret of the SSO session this browser already has, if any (rotated on completion). */
  currentSessionSecret: string | null;
}

export type FlowOutcome =
  | { kind: 'step'; step: InteractionStep }
  | { kind: 'complete'; step: InteractionStep; session: RotatedSession };

/** OIDC authorization hooks for `authorize` interactions (installed by the container). */
export interface AuthorizationCompletion {
  /** Issues the authorization code; returns the client redirect. */
  complete(state: InteractionState, sessionHandle: string): Promise<string>;
  /** Client redirect carrying an OAuth error, when the request cannot be satisfied. */
  errorRedirect(state: InteractionState, error: string, description: string): string | null;
}

/** Account-lifecycle hooks (Phase 6), installed by the container. */
export interface SignInLifecycle {
  /** "Restore my account" for an account scheduled for deletion. */
  restoreAccount(userId: string, meta: { ipAddress: string; userAgent: string }): Promise<void>;
  /** A successful second-factor sign-in cancels a pending Path B recovery. */
  onSecondFactorSignIn(userId: string, meta: { ipAddress: string; userAgent: string }): Promise<void>;
  /** 6-digit code proving control of the primary address during a forced credential reset. */
  sendResetCode(userId: string, email: string, meta: { ipAddress: string; userAgent: string }): Promise<void>;
  verifyResetCode(userId: string, code: string): Promise<void>;
  /** Removes the second factors the user chose not to keep during the security review. */
  removeFactors(userId: string, input: { passkeyIds: string[]; totp: boolean }, meta: { ipAddress: string; userAgent: string }): Promise<void>;
  listFactors(userId: string): Promise<{ passkeys: { id: string; device_name: string; synced: boolean }[]; totp: boolean }>;
}

export class SignInFlow {
  private authorization: AuthorizationCompletion | null = null;
  private lifecycle: SignInLifecycle | null = null;

  constructor(
    private readonly deps: {
      interactions: InteractionService;
      users: IUserRepository;
      passwordAuth: PasswordAuthenticator;
      passwordHasher: IPasswordHasher;
      breachChecker: IBreachChecker;
      secondFactors: SecondFactorVerifier;
      passkeys: PasskeyService;
      inventory: ISecondFactorInventory;
      recoveryCodes: IRecoveryCodeRepository;
      legal: LegalService;
      sessions: SessionService;
      socialProviders: SocialProviderRegistry;
      oauthAccounts: IOAuthAccountRepository;
      notifier: ISecurityNotifier;
      audit: IAuditLogRepository;
      auditSubjects: IAuditSubjectMapRepository;
      sendEmailCode: SendEmailVerificationUseCase;
      confirmEmailCode: ConfirmEmailVerificationUseCase;
      publicOrigin: string;
      signupEnabled: () => Promise<boolean>;
      /** Kill switches (§14.5); the hosted UI hides disabled options. */
      features?: IFeatureGate;
      /** Adaptive Turnstile challenge (§14.1). */
      bot?: IBotProtection;
    },
  ) {}

  setAuthorizationCompletion(handler: AuthorizationCompletion): void {
    this.authorization = handler;
  }

  setLifecycle(lifecycle: SignInLifecycle): void {
    this.lifecycle = lifecycle;
  }

  // ---------------------------------------------------------------------------
  // Transitions
  // ---------------------------------------------------------------------------

  async passwordLogin(state: InteractionState, input: { email: string; password: string; rememberMe: boolean; turnstileToken?: string }, ctx: RequestContext): Promise<FlowOutcome> {
    await this.deps.features?.assertAvailable('password_login', 'Password sign-in is temporarily unavailable.');
    await this.deps.bot?.guard('login', { ip: ctx.ipAddress, account: input.email, token: input.turnstileToken ?? null });
    let user;
    try {
      user = await this.deps.passwordAuth.authenticate({ email: input.email, password: input.password, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent });
    } catch (err) {
      if (err instanceof InvalidCredentialsError) await this.deps.bot?.recordFailure('login', ctx.ipAddress, input.email);
      throw err;
    }
    if (state.subject && state.subject.userId !== user.id) {
      // A different account than the one this interaction was bound to (e.g. a re-authentication).
      throw new InvalidCredentialsError();
    }
    state.subject = { userId: user.id, email: user.email };
    state.factors = [...state.factors.filter((f) => f.method !== 'password'), { method: 'password' }];
    state.rememberMe = input.rememberMe;
    await this.completePendingLink(state, user.id, user.email, ctx);
    return this.advance(state, ctx);
  }

  /**
   * Social sign-in (§6.6) after the provider callback. Accounts are matched
   * on (provider, provider user id) only:
   * - a linked identity signs its account in (`fed`);
   * - an unknown identity with a provider-verified e-mail that no account
   *   uses creates an account (terms acceptance follows as a step);
   * - an unknown identity whose e-mail belongs to an existing account is
   *   held as a pending link until the user proves that account
   *   (`show_link_account`); it is never merged on the e-mail alone.
   */
  async federatedLogin(state: InteractionState, provider: OAuthProvider, profile: OAuthUserProfile, ctx: RequestContext): Promise<FlowOutcome> {
    const link = await this.deps.oauthAccounts.findByProvider(provider, profile.providerUserId);
    if (link) {
      const user = await this.deps.users.findById(link.userId);
      if (!user || !user.isActive) throw new InvalidCredentialsError();
      if (state.subject && state.subject.userId !== user.id) throw new InvalidCredentialsError();
      state.subject = { userId: user.id, email: user.email };
      state.factors = [...state.factors.filter((f) => f.method !== 'federated'), { method: 'federated', provider }];
      delete state.pendingLink;
      void this.deps.audit.create({ id: crypto.randomUUID(), userId: user.id, eventType: AuditEventType.OAUTH_LOGIN, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, metadata: { provider, channel: 'hosted' } });
      return this.advance(state, ctx);
    }

    if (!profile.emailVerified) {
      throw new AuthError('Your account with this provider has no verified e-mail address. Verify it there, or sign up with your e-mail address.', 'OAUTH_EMAIL_NOT_VERIFIED', 400);
    }
    const email = Email.create(profile.email);
    const owner = await this.deps.users.findByEmail(email.value);
    if (owner) {
      state.pendingLink = { provider, providerUserId: profile.providerUserId, email: owner.email };
      state.subject = null;
      state.factors = [];
      await this.deps.interactions.save(state);
      return { kind: 'step', step: { type: 'show_link_account', provider, masked_email: maskEmail(owner.email) } };
    }

    if (!(await this.deps.signupEnabled())) throw new AuthError('Sign-up is temporarily unavailable.', 'FEATURE_DISABLED', 503);
    const userId = crypto.randomUUID();
    const newUser = {
      id: userId,
      email: email.value,
      passwordHash: null,
      firstName: profile.firstName.trim() || 'User',
      lastName: profile.lastName.trim(),
      avatarUrl: profile.avatarUrl,
      emailVerified: true,
    };
    const account = { id: crypto.randomUUID(), userId, provider, providerUserId: profile.providerUserId };
    if (this.deps.oauthAccounts.createUserAndAccount) {
      await this.deps.oauthAccounts.createUserAndAccount(newUser, account);
    } else {
      await this.deps.users.create(newUser);
      await this.deps.oauthAccounts.create(account);
    }
    await this.deps.auditSubjects.upsert(userId, email.value, ctx.ipAddress).catch(() => undefined);
    void this.deps.audit.create({ id: crypto.randomUUID(), userId, eventType: AuditEventType.SIGNUP, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, metadata: { channel: 'hosted', provider } });

    state.subject = { userId, email: email.value };
    state.factors = [{ method: 'federated', provider }];
    return this.advance(state, ctx);
  }

  /**
   * The signup form for this interaction (§6.5): the documents to accept and
   * whether a challenge is needed. Only offered before anyone signed in.
   */
  async signupStep(state: InteractionState, ctx: RequestContext): Promise<InteractionStep> {
    if (state.subject && hasPrimaryFactor(effectiveFactors(state))) throw new AuthError('Unexpected step.', 'INTERACTION_STEP_INVALID', 409);
    if (!(await this.deps.signupEnabled())) throw new AuthError('Sign-up is temporarily unavailable.', 'FEATURE_DISABLED', 503);
    const documents = await this.deps.legal.current();
    return {
      type: 'show_signup',
      documents: documents.map(toLegalSummary),
      // Sign-up with a provider creates the account, then asks for the terms (show_terms).
      social: await this.deps.socialProviders.listEnabled(),
      turnstile_required: this.deps.bot ? await this.deps.bot.challengeRequired('signup', ctx.ipAddress) : false,
    };
  }

  /** "Use a different account": drops the pending provider link. */
  async cancelPendingLink(state: InteractionState, ctx: RequestContext): Promise<FlowOutcome> {
    delete state.pendingLink;
    return this.advance(state, ctx);
  }

  /** The user proved the account a pending provider identity matched by e-mail: link it now. */
  private async completePendingLink(state: InteractionState, userId: string, email: string, ctx: RequestContext): Promise<void> {
    const pending = state.pendingLink;
    if (!pending) return;
    delete state.pendingLink;
    if (pending.email.toLowerCase() !== email.toLowerCase()) return;
    const existing = await this.deps.oauthAccounts.findByProvider(pending.provider as OAuthProvider, pending.providerUserId);
    if (existing) return;
    await this.deps.oauthAccounts.create({ id: crypto.randomUUID(), userId, provider: pending.provider as OAuthProvider, providerUserId: pending.providerUserId });
    void this.deps.audit.create({ id: crypto.randomUUID(), userId, eventType: AuditEventType.OAUTH_LINK_ADDED, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, metadata: { provider: pending.provider, channel: 'hosted' } });
  }

  /**
   * WebAuthn options for this interaction: the usernameless login ceremony
   * (also used for conditional UI) before the user is known, the MFA
   * ceremony (the user's credentials) once a first factor identified them.
   */
  async passkeyOptions(state: InteractionState): Promise<PublicKeyCredentialRequestOptionsJSON> {
    const identified = state.subject && hasPrimaryFactor(effectiveFactors(state));
    return identified
      ? this.deps.passkeys.authenticationOptions('mfa', state.id, state.subject!.userId)
      : this.deps.passkeys.authenticationOptions('login', state.id, null);
  }

  /** Usernameless passkey sign-in. Every failure is the same generic error. */
  async passkeyLogin(state: InteractionState, response: AuthenticationResponseJSON, rememberMe: boolean, ctx: RequestContext): Promise<FlowOutcome> {
    const verified = await this.deps.passkeys.verifyAuthentication('login', state.id, response, ctx);
    const user = await this.deps.users.findById(verified.userId);
    if (!user || !user.isActive) throw new PasskeyVerificationError();
    if (state.subject && state.subject.userId !== user.id) throw new PasskeyVerificationError();
    state.subject = { userId: user.id, email: user.email };
    state.factors = [...state.factors.filter((f) => f.method !== 'passkey'), { method: 'passkey', userVerified: verified.userVerified }];
    state.rememberMe = rememberMe;
    await this.completePendingLink(state, user.id, user.email, ctx);
    void this.deps.audit.create({ id: crypto.randomUUID(), userId: user.id, eventType: AuditEventType.MFA_VERIFIED, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, metadata: { method: 'passkey', stage: 'sign_in', userVerified: verified.userVerified } });
    return this.advance(state, ctx);
  }

  /** Passkey as the second factor after a password or social sign-in. */
  async passkeySecondFactor(state: InteractionState, response: AuthenticationResponseJSON, ctx: RequestContext): Promise<FlowOutcome> {
    if (!state.subject || !hasPrimaryFactor(effectiveFactors(state))) throw new AuthError('Sign in first.', 'INTERACTION_STEP_INVALID', 409);
    const verified = await this.deps.passkeys.verifyAuthentication('mfa', state.id, response, ctx);
    if (verified.userId !== state.subject.userId) throw new PasskeyVerificationError();
    state.factors.push({ method: 'passkey', userVerified: verified.userVerified });
    return this.advance(state, ctx);
  }

  async signup(
    state: InteractionState,
    input: { email: string; password: string; firstName: string; lastName: string; acceptedDocumentIds: string[]; rememberMe: boolean; turnstileToken?: string },
    ctx: RequestContext,
  ): Promise<FlowOutcome> {
    if (!(await this.deps.signupEnabled())) throw new AuthError('Sign-up is temporarily unavailable.', 'FEATURE_DISABLED', 503);
    await this.deps.bot?.guard('signup', { ip: ctx.ipAddress, account: input.email, token: input.turnstileToken ?? null });
    const email = Email.create(input.email);
    const accepted = await this.deps.legal.assertSignupAcceptance(input.acceptedDocumentIds);
    const decision = acceptNewPassword(input.password, false);
    await assertPasswordNotBreached({
      breachChecker: this.deps.breachChecker,
      auditRepo: this.deps.audit,
      password: decision.password.rawValue,
      userId: null,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      contextWords: [...contextWordsFromEmail(email.value), input.firstName, input.lastName],
    });

    const existing = await this.deps.users.findByEmail(email.value);
    if (existing) {
      // Enumeration-safe: tell the real owner, show the browser the same step.
      await this.deps.notifier.notify({
        type: 'signup_attempt_existing_account',
        userId: existing.id,
        recipients: [existing.email],
        occurredAt: new Date(),
        eventId: crypto.randomUUID(),
        details: { ipAddress: ctx.ipAddress },
      });
      state.subject = null;
      state.factors = [];
      state.inheritedFactors = [];
      state.emailCodeSent = true;
      await this.deps.interactions.save(state);
      return { kind: 'step', step: { type: 'show_verify_email', masked_email: maskEmail(email.value) } };
    }

    const userId = crypto.randomUUID();
    const user = await this.deps.users.create({
      id: userId,
      email: email.value,
      passwordHash: await this.deps.passwordHasher.hash(decision.password.rawValue),
      firstName: input.firstName.trim(),
      lastName: input.lastName.trim(),
    });
    await this.deps.legal.accept(user.id, accepted, ctx);
    await this.deps.auditSubjects.upsert(user.id, user.email, ctx.ipAddress).catch(() => undefined);
    void this.deps.audit.create({ id: crypto.randomUUID(), userId: user.id, eventType: AuditEventType.SIGNUP, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, metadata: { channel: 'hosted' } });

    state.subject = { userId: user.id, email: user.email };
    state.factors = [{ method: 'password' }];
    state.rememberMe = input.rememberMe;
    return this.advance(state, ctx);
  }

  async resendEmailCode(state: InteractionState, ctx: RequestContext, turnstileToken?: string): Promise<FlowOutcome> {
    await this.deps.bot?.guard('otp_resend', { ip: ctx.ipAddress, account: state.subject?.email ?? null, token: turnstileToken ?? null });
    if (state.subject) {
      await this.deps.sendEmailCode.execute({ userId: state.subject.userId, email: state.subject.email, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent });
    }
    return this.advance(state, ctx);
  }

  async verifyEmail(state: InteractionState, code: string, ctx: RequestContext): Promise<FlowOutcome> {
    if (!state.subject || !hasPrimaryFactor(effectiveFactors(state))) {
      // Generic: the same failure a wrong code produces.
      throw new OtpError('Invalid verification code.', 'OTP_INVALID');
    }
    if (state.reset?.codeSent && !state.reset.emailVerified && this.lifecycle) {
      // Forced credential reset: re-proving control of the primary address.
      await this.lifecycle.verifyResetCode(state.subject.userId, code);
      state.reset.emailVerified = true;
      return this.advance(state, ctx);
    }
    await this.deps.confirmEmailCode.execute({ userId: state.subject.userId, otp: code, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent });
    return this.advance(state, ctx);
  }

  /** "Restore my account" (§10.4): offered only after credentials + second factor. */
  async restoreAccount(state: InteractionState, ctx: RequestContext): Promise<FlowOutcome> {
    const step = await this.nextStep(state, ctx);
    if (step?.type !== 'show_restore_account' || !state.subject || !this.lifecycle) throw new AuthError('Unexpected step.', 'INTERACTION_STEP_INVALID', 409);
    await this.lifecycle.restoreAccount(state.subject.userId, ctx);
    return this.advance(state, ctx);
  }

  /** New password during a forced credential reset (§10.2). */
  async setNewPassword(state: InteractionState, newPassword: string, ctx: RequestContext): Promise<FlowOutcome> {
    const step = await this.nextStep(state, ctx);
    if (step?.type !== 'show_password_change' || !state.subject) throw new AuthError('Unexpected step.', 'INTERACTION_STEP_INVALID', 409);
    const user = await this.deps.users.findById(state.subject.userId);
    if (!user) throw new InvalidCredentialsError();
    const counts = await this.deps.inventory.count(user.id);
    const decision = acceptNewPassword(newPassword, counts.totp + counts.passkeys > 0);
    await assertPasswordNotBreached({
      breachChecker: this.deps.breachChecker,
      auditRepo: this.deps.audit,
      password: decision.password.rawValue,
      userId: user.id,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      contextWords: [...contextWordsFromEmail(user.email), user.firstName, user.lastName],
    });
    if (user.passwordHash && await this.deps.passwordHasher.verify(user.passwordHash, decision.password.rawValue)) {
      throw new AuthError('Choose a password you have not used for this account.', 'VALIDATION_ERROR', 400);
    }
    await this.deps.users.update(user.id, {
      passwordHash: await this.deps.passwordHasher.hash(decision.password.rawValue),
      passwordRequiresSecondFactor: decision.requiresSecondFactor,
      passwordChangedAt: new Date(),
      passwordUpgradeRequired: false,
    });
    state.reset = { ...(state.reset ?? { codeSent: false, emailVerified: false }), passwordSet: true };
    const eventId = crypto.randomUUID();
    void this.deps.audit.create({ id: eventId, userId: user.id, eventType: AuditEventType.PASSWORD_CHANGED, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, metadata: { context: 'credential_reset' } });
    await this.deps.notifier.notify({ type: 'password_changed', userId: user.id, recipients: [user.email], occurredAt: new Date(), eventId, details: { ipAddress: ctx.ipAddress } });
    return this.advance(state, ctx);
  }

  /** Second-factor review that ends a forced credential reset (§10.2). */
  async reviewFactors(state: InteractionState, input: { removePasskeyIds: string[]; removeTotp: boolean }, ctx: RequestContext): Promise<FlowOutcome> {
    const step = await this.nextStep(state, ctx);
    if (step?.type !== 'show_factor_review' || !state.subject || !this.lifecycle) throw new AuthError('Unexpected step.', 'INTERACTION_STEP_INVALID', 409);
    const userId = state.subject.userId;
    const user = await this.deps.users.findById(userId);
    if (!user) throw new InvalidCredentialsError();
    const current = await this.lifecycle.listFactors(userId);
    const removePasskeys = input.removePasskeyIds.filter((id) => current.passkeys.some((p) => p.id === id));
    const remaining = current.passkeys.length - removePasskeys.length + (current.totp && !input.removeTotp ? 1 : 0);
    assertSecondFactorRemovalAllowed({ hasPassword: user.passwordHash !== null, passwordRequiresSecondFactor: user.passwordRequiresSecondFactor, remainingSecondFactorsAfterRemoval: remaining });
    if (removePasskeys.length > 0 || (input.removeTotp && current.totp)) {
      await this.lifecycle.removeFactors(userId, { passkeyIds: removePasskeys, totp: input.removeTotp && current.totp }, ctx);
    }
    await this.deps.users.update(userId, { credentialResetRequired: false });
    void this.deps.audit.create({ id: crypto.randomUUID(), userId, eventType: AuditEventType.CREDENTIAL_RESET_COMPLETED, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, severity: 'warning', metadata: { removedPasskeys: removePasskeys.length, removedTotp: input.removeTotp && current.totp } });
    return this.advance(state, ctx);
  }

  async secondFactor(state: InteractionState, input: { method: 'totp' | 'recovery_code'; code: string }, ctx: RequestContext): Promise<FlowOutcome> {
    if (!state.subject || !hasPrimaryFactor(effectiveFactors(state))) throw new AuthError('Sign in first.', 'INTERACTION_STEP_INVALID', 409);
    const verified = await this.deps.secondFactors.verify(state.subject.userId, input.code, 'signin', input.method);
    if (!verified) throw new OtpError('Invalid authentication code.', 'OTP_INVALID');
    state.factors.push({ method: verified });
    if (verified === 'recovery_code') {
      const eventId = crypto.randomUUID();
      void this.deps.audit.create({ id: eventId, userId: state.subject.userId, eventType: AuditEventType.RECOVERY_CODE_USED, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent, severity: 'warning' });
      await this.deps.notifier.notify({ type: 'recovery_code_used', userId: state.subject.userId, recipients: [state.subject.email], occurredAt: new Date(), eventId, details: { ipAddress: ctx.ipAddress } });
    }
    return this.advance(state, ctx);
  }

  async acceptTerms(state: InteractionState, documentIds: string[], ctx: RequestContext): Promise<FlowOutcome> {
    if (!state.subject || !hasPrimaryFactor(effectiveFactors(state))) throw new AuthError('Sign in first.', 'INTERACTION_STEP_INVALID', 409);
    await this.deps.legal.accept(state.subject.userId, documentIds, ctx);
    return this.advance(state, ctx);
  }

  /** Re-evaluates the interaction and either returns the next step or completes it. */
  async advance(state: InteractionState, ctx: RequestContext): Promise<FlowOutcome> {
    let step: InteractionStep | null;
    try {
      step = await this.nextStep(state, ctx);
    } catch (err) {
      // An authorization that can never be satisfied goes back to the client
      // as an OAuth error (e.g. acr_values=aal2 without an enrolled factor).
      const location = err instanceof AuthError && err.code === 'UNMET_AUTHENTICATION_REQUIREMENTS' && state.purpose === 'authorize'
        ? this.authorization?.errorRedirect(state, 'unmet_authentication_requirements', 'The requested authentication level cannot be met for this account.')
        : null;
      if (!location) throw err;
      await this.deps.interactions.finish(state.id);
      return { kind: 'step', step: { type: 'redirect', location } };
    }
    if (step) {
      await this.deps.interactions.save(state);
      return { kind: 'step', step };
    }
    return this.complete(state, ctx);
  }

  /** The step the user must perform next, or null when the interaction can complete. */
  async nextStep(state: InteractionState, ctx: RequestContext): Promise<InteractionStep | null> {
    if (!state.subject || !hasPrimaryFactor(effectiveFactors(state))) {
      if (state.pendingLink) return { type: 'show_link_account', provider: state.pendingLink.provider, masked_email: maskEmail(state.pendingLink.email) };
      return this.loginStep(state, ctx);
    }

    const user = await this.deps.users.findById(state.subject.userId);
    if (!user || !user.isActive) throw new InvalidCredentialsError();

    if (!user.emailVerified) {
      if (!state.emailCodeSent) {
        await this.deps.sendEmailCode.execute({ userId: user.id, email: user.email, ipAddress: ctx.ipAddress, userAgent: ctx.userAgent });
        state.emailCodeSent = true;
      }
      return { type: 'show_verify_email', masked_email: maskEmail(user.email) };
    }

    const methods = await this.secondFactorMethods(user.id);
    const aal2Requested = state.requirements.acr === ACR_AAL2 || state.purpose === 'admin_sign_in';
    const secondFactorNeeded = methods.length > 0 || aal2Requested;
    const proven = effectiveFactors(state);
    const uvPasskey = proven.some((f) => f.method === 'passkey' && f.userVerified);
    if (secondFactorNeeded && !hasSecondFactor(proven) && !uvPasskey) {
      if (methods.length === 0) {
        throw new AuthError('This account has no second factor, which this sign-in requires.', 'UNMET_AUTHENTICATION_REQUIREMENTS', 403);
      }
      return { type: 'show_mfa', methods };
    }

    if (state.purpose === 'admin_sign_in' && !user.isStaffAdmin) throw new InvalidCredentialsError();

    // §10.4: a scheduled deletion blocks sign-in except for the restore choice.
    if (user.status === 'deletion_scheduled') {
      return { type: 'show_restore_account', hard_delete_after: (user.hardDeleteAfter ?? new Date()).toISOString() };
    }

    const legal = await this.deps.legal.required(user.id);
    if (legal.length > 0) return { type: 'show_terms', documents: legal.map(toLegalSummary) };

    if (user.credentialResetRequired) return this.credentialResetStep(state, user.id, user.email, ctx);
    return null;
  }

  /**
   * Forced credential reset (§10.2): the password may be known to an
   * attacker, so control of the primary address is proven again, then a new
   * password is set and the second factors are reviewed.
   */
  private async credentialResetStep(state: InteractionState, userId: string, email: string, ctx: RequestContext): Promise<InteractionStep> {
    state.reset ??= { codeSent: false, emailVerified: false, passwordSet: false };
    if (!state.reset.emailVerified && this.lifecycle) {
      if (!state.reset.codeSent) {
        await this.lifecycle.sendResetCode(userId, email, ctx);
        state.reset.codeSent = true;
      }
      return { type: 'show_verify_email', masked_email: maskEmail(email) };
    }
    if (!state.reset.passwordSet) return { type: 'show_password_change', reason: 'credential_reset_required' };
    const factors = this.lifecycle ? await this.lifecycle.listFactors(userId) : { passkeys: [], totp: false };
    return { type: 'show_factor_review', passkeys: factors.passkeys, totp: factors.totp };
  }

  private async complete(state: InteractionState, ctx: RequestContext): Promise<FlowOutcome> {
    const subject = state.subject!;
    const user = await this.deps.users.findById(subject.userId);
    if (!user) throw new InvalidCredentialsError();
    const issued = (await this.reauthenticateExisting(state, ctx)) ?? await this.deps.sessions.issue({
      user: { id: user.id, email: user.email, emailVerified: user.emailVerified },
      sessionClass: state.purpose === 'admin_sign_in' ? 'admin' : state.rememberMe ? 'remembered' : 'standard',
      authEvents: state.factors,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      // An admin session sits beside the SSO session; it never rotates it out.
      replaceSecret: state.purpose === 'admin_sign_in' ? null : ctx.currentSessionSecret,
    });
    const authn = issued.session.authentication;
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: user.id,
      eventType: AuditEventType.LOGIN_SUCCESS,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { channel: 'hosted', acr: authn.acr, amr: authn.amr, sessionHandle: issued.session.handle, sessionClass: issued.session.sessionClass },
    });
    const session = { sessionSecret: issued.secret, sessionHandle: issued.session.handle, sessionClass: issued.session.sessionClass };
    const location = state.purpose === 'authorize' && this.authorization
      ? await this.authorization.complete(state, issued.session.handle)
      : this.standaloneTarget(state);
    await this.deps.interactions.finish(state.id);
    return { kind: 'complete', step: { type: 'redirect', location }, session };
  }

  /**
   * The browser already holds an SSO session of the same user (OIDC step-up,
   * prompt=login, max_age): record the new factors on it and rotate its
   * secret, keeping the handle so `sid` and the grants bound to it survive.
   */
  private async reauthenticateExisting(state: InteractionState, ctx: RequestContext) {
    if (!ctx.currentSessionSecret || state.purpose === 'admin_sign_in') return null;
    const current = await this.deps.sessions.validate(ctx.currentSessionSecret);
    if (!current.valid || current.session.userId !== state.subject?.userId) return null;
    const result = await this.deps.sessions.reauthenticate(ctx.currentSessionSecret, state.factors);
    if (result && hasSecondFactor(state.factors)) await this.lifecycle?.onSecondFactorSignIn(result.session.userId, ctx).catch(() => undefined);
    return result;
  }

  private async loginStep(state: InteractionState, ctx?: RequestContext): Promise<InteractionStep> {
    const request = state.authorization?.['request'] as { loginHint?: unknown } | undefined;
    return {
      type: 'show_login',
      login_hint: typeof request?.loginHint === 'string' ? request.loginHint : null,
      methods: {
        password: (await this.deps.features?.isAvailable('password_login')) ?? true,
        passkey: true,
        social: await this.deps.socialProviders.listEnabled(),
      },
      signup_allowed: state.purpose === 'sign_in' || state.purpose === 'authorize' ? await this.deps.signupEnabled() : false,
      turnstile_required: ctx && this.deps.bot ? await this.deps.bot.challengeRequired('login', ctx.ipAddress) : false,
    };
  }

  private async secondFactorMethods(userId: string): Promise<SecondFactorMethod[]> {
    const counts = await this.deps.inventory.count(userId);
    const methods: SecondFactorMethod[] = [];
    if (counts.passkeys > 0) methods.push('passkey');
    if (counts.totp > 0) methods.push('totp');
    if (methods.length > 0 && (await this.deps.recoveryCodes.countRemaining(userId)) > 0) methods.push('recovery_code');
    return methods;
  }

  /** Standalone sign-in: back to a same-origin path (open redirects are impossible). */
  private standaloneTarget(state: InteractionState): string {
    const fallback = `${this.deps.publicOrigin}${state.purpose === 'admin_sign_in' ? '/admin' : '/account'}`;
    if (!state.returnTo) return fallback;
    try {
      const target = new URL(state.returnTo, this.deps.publicOrigin);
      return target.origin === this.deps.publicOrigin ? target.toString() : fallback;
    } catch {
      return fallback;
    }
  }
}

function toLegalSummary(doc: { id: string; type: 'terms_of_service' | 'privacy_policy'; version: string; contentUrl: string; isMaterialChange: boolean }): LegalDocumentSummary {
  return { id: doc.id, type: doc.type, version: doc.version, content_url: doc.contentUrl, is_material_change: doc.isMaterialChange };
}
