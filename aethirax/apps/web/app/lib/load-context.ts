/**
 * Per-request values the production server (server.ts) and the dev server
 * hand to loaders and actions.
 */
export interface WebLoadContext {
  /** CSP nonce for this response's scripts and styles. */
  nonce: string;
  /** End user's IP (trusted-proxy aware), forwarded to the Interaction API. */
  clientIp: string;
  /** Correlates web and server logs. */
  requestId: string;
  /** True when the page must allow the Turnstile script (set by the route). */
  allowTurnstile: { value: boolean };
  /**
   * Set by an action whose answer is the Continue page (the browser leaves
   * this origin). A document POST re-runs the page's loader afterwards; the
   * interaction is already finished, so the loader must not load it.
   */
  leaving: { value: string | null };
}

declare module 'react-router' {
  interface AppLoadContext extends WebLoadContext {}
}

/**
 * The load context with safe defaults: `react-router dev` (Vite) passes none,
 * and there the dev server, not server.ts, answers the browser.
 */
export function webContext(context: Partial<WebLoadContext> | undefined): WebLoadContext {
  return {
    nonce: context?.nonce ?? '',
    clientIp: context?.clientIp ?? 'unknown',
    requestId: context?.requestId ?? crypto.randomUUID(),
    allowTurnstile: context?.allowTurnstile ?? { value: false },
    leaving: context?.leaving ?? { value: null },
  };
}
