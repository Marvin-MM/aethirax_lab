/**
 * SSO session classes (§7.2). Lifetimes are configuration-driven.
 *
 * | class      | when                         | idle | absolute | cookie            |
 * |------------|------------------------------|------|----------|-------------------|
 * | standard   | default sign-in              | 24 h | 7 d      | session cookie    |
 * | remembered | "keep me signed in"          | 7 d  | 30 d     | persistent        |
 * | admin      | Aethirax staff admin access  | 15 m | 4 h      | session cookie, AAL2 required |
 *
 * The SSO session lives on the Aethirax origin only and is independent of
 * every product's own session.
 */
export type SessionClass = 'standard' | 'remembered' | 'admin';

export interface SessionLifetimes {
  idleSeconds: number;
  absoluteSeconds: number;
}

export type SessionClassPolicy = Record<SessionClass, SessionLifetimes>;

export const DEFAULT_SESSION_CLASS_POLICY: SessionClassPolicy = {
  standard: { idleSeconds: 24 * 3600, absoluteSeconds: 7 * 24 * 3600 },
  remembered: { idleSeconds: 7 * 24 * 3600, absoluteSeconds: 30 * 24 * 3600 },
  admin: { idleSeconds: 15 * 60, absoluteSeconds: 4 * 3600 },
};

/** Only "remembered" sessions get a persistent cookie; others end with the browser session. */
export function hasPersistentCookie(sessionClass: SessionClass): boolean {
  return sessionClass === 'remembered';
}

export function isSessionClass(value: unknown): value is SessionClass {
  return value === 'standard' || value === 'remembered' || value === 'admin';
}
