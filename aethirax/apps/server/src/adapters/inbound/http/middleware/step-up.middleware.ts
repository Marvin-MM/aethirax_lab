/**
 * Step-up authentication (Priority 11).
 *
 * A step-up is a fresh re-auth (password, or MFA code if enabled) within
 * the last STEP_UP_FRESHNESS_MINUTES, tracked as lastStepUpAt on the
 * session. Required before: change email, change password, activate/add/
 * remove/disable MFA, regenerate recovery codes, revoke all sessions.
 *
 * This is a plain guard function (mirroring requireAuth), not an Elysia
 * plugin — called explicitly at the top of each sensitive route handler,
 * after requireAuth(), so the requirement is visible at the call site
 * rather than buried in global middleware.
 */
import { StepUpRequiredError } from '../../../../shared/errors/index.js';
import { STEP_UP_FRESHNESS_MINUTES } from '../../../../shared/constants.js';
import type { AuthContext } from './session.middleware.js';

export function requireStepUp(auth: AuthContext): AuthContext {
  if (!auth.lastStepUpAt) {
    throw new StepUpRequiredError();
  }

  const ageMs = Date.now() - auth.lastStepUpAt.getTime();
  if (ageMs > STEP_UP_FRESHNESS_MINUTES * 60 * 1000) {
    throw new StepUpRequiredError();
  }

  return auth;
}
