/**
 * RP-initiated logout (§8.11, OIDC RP-Initiated Logout 1.0).
 *
 *   /oauth/end_session ─▶ identify the client (client_id and/or id_token_hint)
 *                      ─▶ post_logout_redirect_uri must match EXACTLY a
 *                         registered value, otherwise an error page (never a
 *                         redirect to an unvalidated URI)
 *                      ─▶ id_token_hint proves the request came from a client
 *                         of the CURRENT session (sid + sub match)?
 *                            yes → end the session now
 *                            no  → hosted-UI confirmation (logout interaction)
 *
 * Ending the session revokes the grants under it for the initiating client
 * only; the "sign out of all apps" choice (confirmation page) revokes every
 * grant under the session. Revoked grants trigger back-channel logout.
 */
import type { OAuthClient } from '../domain/client.js';
import type { IClientRepository, ITokenSigner } from '../ports/oidc.ports.js';
import type { InteractionState } from '../domain/interaction.js';
import type { InteractionService } from './interaction.service.js';
import type { GrantRevocationService } from './grant-revocation.service.js';
import type { SessionService } from '../../session/application/session.service.js';
import type { SsoSession } from '../../session/domain/sso-session.js';
import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import { AuthError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export type EndSessionOutcome =
  | { kind: 'error_page'; error: string; description: string }
  /** Session ended (or there was none): clear cookies and redirect. */
  | { kind: 'logged_out'; location: string }
  /** Confirmation needed: set the interaction cookie and redirect to the hosted UI. */
  | { kind: 'confirm'; location: string; interactionCookie: { secret: string; maxAgeSeconds: number } };

interface StoredLogout {
  clientInternalId: string | null;
  postLogoutRedirectUri: string | null;
  state: string | null;
}

export interface LogoutConfig {
  publicOrigin: string;
  interactionTtlSeconds: number;
}

export class LogoutService {
  constructor(
    private readonly deps: {
      clients: IClientRepository;
      signer: ITokenSigner;
      sessions: SessionService;
      interactions: InteractionService;
      revocation: GrantRevocationService;
      audit: IAuditLogRepository;
      config: LogoutConfig;
    },
  ) {}

  async endSession(params: URLSearchParams, browser: { currentSessionSecret: string | null; ipAddress: string; userAgent: string }): Promise<EndSessionOutcome> {
    const page = (description: string): EndSessionOutcome => ({ kind: 'error_page', error: 'invalid_request', description });

    // ---- The id_token_hint (expired hints are fine: OIDC RP-Initiated Logout §2) ----
    const hintRaw = params.get('id_token_hint');
    let hint: { sub: string; sid: string | null; aud: string } | null = null;
    if (hintRaw) {
      try {
        const claims = await this.deps.signer.verify(hintRaw, { allowExpired: true });
        const aud = Array.isArray(claims['aud']) ? claims['aud'][0] : claims['aud'];
        if (typeof claims['sub'] !== 'string' || typeof aud !== 'string') throw new Error('malformed');
        hint = { sub: claims['sub'], sid: typeof claims['sid'] === 'string' ? claims['sid'] : null, aud };
      } catch {
        return page('The id_token_hint is not valid.');
      }
    }

    // ---- The client ----
    const clientIdParam = params.get('client_id');
    if (clientIdParam && hint && clientIdParam !== hint.aud) return page('client_id does not match the id_token_hint.');
    const clientId = clientIdParam ?? hint?.aud ?? null;
    const client = clientId ? await this.deps.clients.findByClientId(clientId) : null;
    if (clientId && (!client || client.status !== 'active')) return page('Unknown client.');

    // ---- post_logout_redirect_uri: exact match against the client's registrations ----
    const postLogout = params.get('post_logout_redirect_uri');
    if (postLogout && (!client || !client.postLogoutRedirectUris.includes(postLogout))) {
      return page('The post_logout_redirect_uri is not registered for this client.');
    }
    const returnTo = this.returnLocation(postLogout, params.get('state'));

    const session = await this.currentSession(browser.currentSessionSecret);
    if (!session) return { kind: 'logged_out', location: returnTo };

    // ---- Proof that a client of THIS session asked: end it without asking ----
    if (hint && client && hint.sub === session.userId && hint.sid === session.handle) {
      await this.terminate(session, client, false, browser);
      return { kind: 'logged_out', location: returnTo };
    }

    // ---- Otherwise the user confirms in the hosted UI ----
    const { state, bindingSecret } = await this.deps.interactions.start({
      purpose: 'logout',
      clientId: client?.clientId ?? null,
      sessionHandle: session.handle,
      subject: { userId: session.userId, email: session.email },
      authorization: { clientInternalId: client?.id ?? null, postLogoutRedirectUri: postLogout, state: params.get('state') } satisfies StoredLogout as unknown as Record<string, unknown>,
    });
    return {
      kind: 'confirm',
      location: `${this.deps.config.publicOrigin}/logout?interaction=${encodeURIComponent(state.id)}`,
      interactionCookie: { secret: bindingSecret, maxAgeSeconds: this.deps.config.interactionTtlSeconds },
    };
  }

  /** The user confirmed on the hosted page. Returns where to send the browser. */
  async confirm(state: InteractionState, allApps: boolean, browser: { currentSessionSecret: string | null; ipAddress: string; userAgent: string }): Promise<string> {
    if (state.purpose !== 'logout') throw new AuthError('Not a logout request.', 'INTERACTION_STEP_INVALID', 409);
    const stored = state.authorization as unknown as StoredLogout;
    const session = await this.currentSession(browser.currentSessionSecret);
    // Only the browser that holds the session can end it through this page.
    if (session && session.handle === state.sessionHandle) {
      const client = stored.clientInternalId ? await this.deps.clients.findById(stored.clientInternalId) : null;
      await this.terminate(session, client, allApps, browser);
    }
    await this.deps.interactions.finish(state.id);
    return this.returnLocation(stored.postLogoutRedirectUri, stored.state);
  }

  clientFor(state: InteractionState): Promise<OAuthClient | null> {
    const stored = state.authorization as unknown as StoredLogout | null;
    return stored?.clientInternalId ? this.deps.clients.findById(stored.clientInternalId) : Promise.resolve(null);
  }

  // ---------------------------------------------------------------------------
  private async terminate(session: SsoSession, client: OAuthClient | null, allApps: boolean, browser: { ipAddress: string; userAgent: string }): Promise<void> {
    // Grants first (the session hook skips rp_logout: the choice is made here).
    if (allApps) {
      await this.deps.revocation.revokeForSessions([session.handle], 'logout');
    } else if (client) {
      await this.deps.revocation.revokeForSessions([session.handle], 'rp_logout', client.id);
    }
    await this.deps.sessions.revoke(session.handle, 'rp_logout');
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: session.userId,
      eventType: AuditEventType.OIDC_LOGOUT,
      ipAddress: browser.ipAddress,
      userAgent: browser.userAgent,
      metadata: { sessionHandle: session.handle, clientId: client?.clientId ?? null, allApps },
    });
  }

  private async currentSession(secret: string | null): Promise<SsoSession | null> {
    if (!secret) return null;
    const result = await this.deps.sessions.validate(secret);
    return result.valid ? result.session : null;
  }

  private returnLocation(postLogout: string | null, state: string | null): string {
    if (!postLogout) return `${this.deps.config.publicOrigin}/logged-out`;
    const url = new URL(postLogout);
    if (state) url.searchParams.set('state', state);
    return url.toString();
  }
}
