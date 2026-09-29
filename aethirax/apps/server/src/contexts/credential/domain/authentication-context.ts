/**
 * AuthenticationContext (§6.2): what is known about how the user proved who
 * they are in the current SSO session. Recorded on every session and updated
 * by every step-up; its acr/amr/auth_time are reflected in ID and access
 * tokens.
 *
 *   auth_time       — last PRIMARY authentication (password, social login,
 *                      or a UV passkey). Drives OIDC `max_age`.
 *   amr / acr       — computed from the factors presented in this session.
 *   last_step_up_at — last time the user re-proved possession of a factor.
 */
import {
  computeAssurance,
  isPrimaryAuthentication,
  type Acr,
  type AmrValue,
  type AuthenticationEvent,
  type AuthenticationMethod,
} from './assurance.js';

export interface AuthenticationContextData {
  authTime: string;
  acr: Acr;
  amr: AmrValue[];
  lastStepUpAt: string | null;
  /** Factor evidence gathered in this session (never secrets, just which methods). */
  events: AuthenticationEvent[];
}

export class AuthenticationContext {
  private constructor(private readonly data: AuthenticationContextData) {}

  /** A fresh sign-in. `at` is the time the ceremony completed. */
  static fromSignIn(events: readonly AuthenticationEvent[], at: Date = new Date()): AuthenticationContext {
    const assurance = computeAssurance(events);
    return new AuthenticationContext({
      authTime: at.toISOString(),
      acr: assurance.acr,
      amr: assurance.amr,
      // A sign-in is itself a fresh proof of the factors it used.
      lastStepUpAt: at.toISOString(),
      events: dedupe(events),
    });
  }

  static fromData(data: AuthenticationContextData): AuthenticationContext {
    return new AuthenticationContext({ ...data, events: [...data.events], amr: [...data.amr] });
  }

  /**
   * Records a step-up. Evidence accumulates for the session (a password
   * session that steps up with TOTP becomes AAL2). `auth_time` moves only
   * when the step-up included a primary authentication.
   */
  withStepUp(events: readonly AuthenticationEvent[], at: Date = new Date()): AuthenticationContext {
    const merged = dedupe([...this.data.events, ...events]);
    const assurance = computeAssurance(merged);
    return new AuthenticationContext({
      authTime: events.some(isPrimaryAuthentication) ? at.toISOString() : this.data.authTime,
      acr: assurance.acr,
      amr: assurance.amr,
      lastStepUpAt: at.toISOString(),
      events: merged,
    });
  }

  get authTime(): Date { return new Date(this.data.authTime); }
  get acr(): Acr { return this.data.acr; }
  get amr(): AmrValue[] { return [...this.data.amr]; }
  get aal(): 1 | 2 { return computeAssurance(this.data.events).aal; }
  get lastStepUpAt(): Date | null { return this.data.lastStepUpAt ? new Date(this.data.lastStepUpAt) : null; }
  get methods(): AuthenticationMethod[] { return this.data.events.map((e) => e.method); }

  toData(): AuthenticationContextData {
    return { ...this.data, events: [...this.data.events], amr: [...this.data.amr] };
  }
}

function dedupe(events: readonly AuthenticationEvent[]): AuthenticationEvent[] {
  const seen = new Set<string>();
  const out: AuthenticationEvent[] = [];
  for (const event of events) {
    const key = JSON.stringify(event);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(event);
  }
  return out;
}
