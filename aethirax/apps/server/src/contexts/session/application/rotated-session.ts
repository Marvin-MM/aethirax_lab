import type { SsoSession } from '../domain/sso-session.js';
import type { SessionClass } from '../domain/session-class.js';

/** What a route needs to set cookies for a newly issued/rotated session. */
export interface RotatedSession {
  sessionSecret: string;
  sessionHandle: string;
  sessionClass: SessionClass;
}

export function toRotatedSession(secret: string, session: SsoSession): RotatedSession {
  return { sessionSecret: secret, sessionHandle: session.handle, sessionClass: session.sessionClass };
}
