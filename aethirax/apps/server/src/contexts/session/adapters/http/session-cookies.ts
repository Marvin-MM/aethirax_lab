/**
 * Every cookie Aethirax sets for a browser session (§7.3).
 *
 * Hosted cookies (the SSO session on the Aethirax origin):
 *   __Host-aethirax_session      HttpOnly; Secure; Path=/; no Domain; SameSite=Lax
 *                                value = 256-bit session secret
 *   __Host-aethirax_csrf         readable; Secure; Path=/; SameSite=Lax
 *                                value = signed CSRF token bound to the session handle
 *   __Host-aethirax_interaction  HttpOnly; Secure; Path=/; SameSite=Lax (see interaction cookies)
 *
 * SameSite=Lax is deliberate (decision D11): products send users to
 * /oauth/authorize with a cross-site top-level GET, and Strict would drop the
 * cookie on exactly that navigation. CSRF on state-changing requests is
 * handled by the signed double-submit token plus Origin checks.
 *
 * Legacy cookies (legacy direct-auth API only, decision D12, deprecated):
 *   COOKIE_NAME (+ Domain=COOKIE_DOMAIN when set) = HMAC-signed session secret,
 *   and the legacy readable CSRF cookie. Existing consumers keep working.
 *
 * Session cookies are persistent (Max-Age) only for the "remembered" class.
 * The __Host- prefix requires Secure, which browsers only honour over HTTPS
 * or on localhost; on any other plain-HTTP origin (unusual development
 * setups) the prefix and Secure are dropped.
 */
import { signCookie } from '../../../../shared/crypto/cookie-signer.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';
import { generateCsrfToken, CSRF_ANONYMOUS_BINDING } from '../../../../shared/crypto/csrf-signer.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';
import { hasPersistentCookie, type SessionClass, type SessionClassPolicy } from '../../domain/session-class.js';

export type CookieSameSite = 'lax' | 'strict' | 'none';
type HeaderBag = { headers: Record<string, unknown> };

export interface SessionCookieConfig {
  publicOrigin: string;
  classPolicy: SessionClassPolicy;
  cookieKeyRing: KeyLike;
  csrfKeyRing: KeyLike;
  legacy: {
    enabled: boolean;
    name: string;
    domain: string;
    sameSite: CookieSameSite;
    secure: boolean;
  };
}

export interface IssuedSessionCookies {
  sessionSecret: string;
  sessionHandle: string;
  sessionClass: SessionClass;
}

const ANONYMOUS_CSRF_TTL_SECONDS = 3600;

function isSecureOrigin(origin: string): boolean {
  const url = new URL(origin);
  return url.protocol === 'https:' || url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
}

export class SessionCookies {
  readonly hostedSecure: boolean;
  readonly sessionCookieName: string;
  readonly csrfCookieName: string;
  readonly interactionCookieName: string;
  /** Staff administrator session (§14.6): separate from the SSO session, SameSite=Strict. */
  readonly adminCookieName: string;
  readonly legacyCsrfCookieName: string;

  constructor(private readonly config: SessionCookieConfig) {
    this.hostedSecure = isSecureOrigin(config.publicOrigin);
    const prefix = this.hostedSecure ? '__Host-' : '';
    this.sessionCookieName = `${prefix}aethirax_session`;
    this.csrfCookieName = `${prefix}aethirax_csrf`;
    this.interactionCookieName = `${prefix}aethirax_interaction`;
    this.adminCookieName = `${prefix}aethirax_admin`;
    // Legacy readable CSRF cookie: a shared Domain forbids __Host-.
    this.legacyCsrfCookieName = config.legacy.domain ? 'csrf' : config.legacy.secure ? '__Host-csrf' : 'csrf';
  }

  get legacyEnabled(): boolean { return this.config.legacy.enabled; }
  get legacyCookieName(): string { return this.config.legacy.name; }
  get csrfKeyRing(): KeyLike { return this.config.csrfKeyRing; }

  /** Sets the hosted session + CSRF cookies (and the legacy pair when `legacy` is true). */
  async issue(set: HeaderBag, session: IssuedSessionCookies, options: { legacy: boolean }): Promise<string> {
    const maxAge = hasPersistentCookie(session.sessionClass) ? this.config.classPolicy[session.sessionClass].absoluteSeconds : null;
    appendSetCookie(set, this.hostedCookie(this.sessionCookieName, session.sessionSecret, { httpOnly: true, maxAge }));
    const csrf = generateCsrfToken(session.sessionHandle, this.config.csrfKeyRing);
    appendSetCookie(set, this.hostedCookie(this.csrfCookieName, csrf, { httpOnly: false, maxAge }));

    if (options.legacy && this.config.legacy.enabled) {
      const signed = await signCookie(session.sessionSecret, this.config.cookieKeyRing);
      appendSetCookie(set, this.legacyCookie(this.config.legacy.name, signed, { httpOnly: true, maxAge }));
      appendSetCookie(set, this.legacyCookie(this.legacyCsrfCookieName, csrf, { httpOnly: false, maxAge }));
    }
    return csrf;
  }

  /** Re-issues only the hosted session cookie (legacy → hosted transition on validation). */
  reissueHostedSession(set: HeaderBag, secret: string, sessionClass: SessionClass): void {
    const maxAge = hasPersistentCookie(sessionClass) ? this.config.classPolicy[sessionClass].absoluteSeconds : null;
    appendSetCookie(set, this.hostedCookie(this.sessionCookieName, secret, { httpOnly: true, maxAge }));
  }

  clearHosted(set: HeaderBag): void {
    appendSetCookie(set, this.hostedCookie(this.sessionCookieName, '', { httpOnly: true, maxAge: 0 }));
    appendSetCookie(set, this.hostedCookie(this.csrfCookieName, '', { httpOnly: false, maxAge: 0 }));
  }

  /** The admin-class session cookie (never persistent, never shared with the SSO session). */
  issueAdmin(set: HeaderBag, secret: string): void {
    appendSetCookie(set, this.hostedCookie(this.adminCookieName, secret, { httpOnly: true, maxAge: null, sameSite: 'Strict' }));
  }

  clearAdmin(set: HeaderBag): void {
    appendSetCookie(set, this.hostedCookie(this.adminCookieName, '', { httpOnly: true, maxAge: 0, sameSite: 'Strict' }));
  }

  clearLegacy(set: HeaderBag): void {
    appendSetCookie(set, this.legacyCookie(this.config.legacy.name, '', { httpOnly: true, maxAge: 0 }));
  }

  clearAll(set: HeaderBag): void {
    this.clearHosted(set);
    this.clearLegacy(set);
  }

  /** A CSRF token for the current session (or an anonymous one), set on both CSRF cookies. */
  issueCsrf(set: HeaderBag, sessionHandle: string | null): string {
    const token = generateCsrfToken(sessionHandle ?? CSRF_ANONYMOUS_BINDING, this.config.csrfKeyRing);
    const maxAge = sessionHandle ? null : ANONYMOUS_CSRF_TTL_SECONDS;
    appendSetCookie(set, this.hostedCookie(this.csrfCookieName, token, { httpOnly: false, maxAge }));
    if (this.config.legacy.enabled) {
      appendSetCookie(set, this.legacyCookie(this.legacyCsrfCookieName, token, { httpOnly: false, maxAge }));
    }
    return token;
  }

  hostedCookie(name: string, value: string, options: { httpOnly: boolean; maxAge: number | null; sameSite?: 'Lax' | 'Strict' }): string {
    return [
      `${name}=${value}`,
      options.httpOnly ? 'HttpOnly' : '',
      this.hostedSecure ? 'Secure' : '',
      'Path=/',
      `SameSite=${options.sameSite ?? 'Lax'}`,
      options.maxAge !== null ? `Max-Age=${options.maxAge}` : '',
    ].filter(Boolean).join('; ');
  }

  private legacyCookie(name: string, value: string, options: { httpOnly: boolean; maxAge: number | null }): string {
    const legacy = this.config.legacy;
    const secure = legacy.secure || legacy.sameSite === 'none';
    const sameSite = legacy.sameSite === 'none' ? 'None' : legacy.sameSite === 'strict' ? 'Strict' : 'Lax';
    return [
      `${name}=${value}`,
      options.httpOnly ? 'HttpOnly' : '',
      secure ? 'Secure' : '',
      `SameSite=${sameSite}`,
      'Path=/',
      legacy.domain ? `Domain=${legacy.domain}` : '',
      options.maxAge !== null ? `Max-Age=${options.maxAge}` : '',
    ].filter(Boolean).join('; ');
  }
}
