/**
 * The backend decides the next step (§17.3); each step has one page.
 */
import type { InteractionStepType } from '@aethirax/contracts';

export const STEP_PATHS: Record<Exclude<InteractionStepType, 'redirect' | 'error'>, string> = {
  show_login: '/login',
  show_signup: '/signup',
  show_verify_email: '/verify-email',
  show_mfa: '/mfa',
  show_terms: '/terms',
  show_link_account: '/link-account',
  show_password_change: '/new-password',
  show_restore_account: '/restore-account',
  show_logout_confirmation: '/logout',
  show_factor_review: '/review-security',
  show_recovery: '/recover',
};

export function stepPath(type: InteractionStepType, interactionId: string): string {
  if (type === 'redirect' || type === 'error') return `/error?interaction=${encodeURIComponent(interactionId)}`;
  return `${STEP_PATHS[type]}?interaction=${encodeURIComponent(interactionId)}`;
}

/** A same-origin path to return to after a standalone sign-in, or null. */
export function safeReturnTo(value: string | null, publicOrigin: string): string | null {
  if (!value || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return null;
  try {
    const url = new URL(value, publicOrigin);
    return url.origin === publicOrigin ? `${url.pathname}${url.search}` : null;
  } catch {
    return null;
  }
}

/** True when a location leaves this origin (POST responses must not redirect there: CSP form-action). */
export function isCrossOrigin(location: string, publicOrigin: string): boolean {
  try {
    return new URL(location, publicOrigin).origin !== publicOrigin;
  } catch {
    return true;
  }
}
