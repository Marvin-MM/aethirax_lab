/**
 * Response security headers (§17.4).
 *
 * - CSP: scripts only from this origin with the per-request nonce (no
 *   'unsafe-inline' / 'unsafe-eval'); Trusted Types required; no plugins,
 *   no <base>, no framing; forms post only to this origin.
 * - Cloudflare Turnstile is the only third party, and only on pages that
 *   render the challenge.
 */
export const TURNSTILE_ORIGIN = 'https://challenges.cloudflare.com';

export interface CspOptions {
  nonce: string;
  /** Allow the Turnstile script, frame and API calls. */
  turnstile: boolean;
  /** HTTPS origins client logos may load from. */
  logoOrigins: readonly string[];
  /** Vite dev server (HMR websocket); development only. */
  development: boolean;
}

export function contentSecurityPolicy(options: CspOptions): string {
  const nonce = `'nonce-${options.nonce}'`;
  const turnstile = options.turnstile ? [TURNSTILE_ORIGIN] : [];
  const directives: Record<string, string[]> = {
    'default-src': ["'none'"],
    'script-src': ["'self'", nonce, "'strict-dynamic'", ...turnstile],
    'style-src': ["'self'", nonce],
    'img-src': ["'self'", 'data:', ...options.logoOrigins],
    'font-src': ["'self'"],
    'connect-src': ["'self'", ...turnstile, ...(options.development ? ['ws:', 'wss:'] : [])],
    'frame-src': turnstile.length > 0 ? turnstile : ["'none'"],
    'manifest-src': ["'self'"],
    'object-src': ["'none'"],
    'base-uri': ["'none'"],
    'form-action': ["'self'"],
    'frame-ancestors': ["'none'"],
    'require-trusted-types-for': ["'script'"],
    // Only the app's own policy (`aethirax`) may create trusted values; nothing
    // in the app assigns HTML or script to a DOM sink without one.
    'trusted-types': ['aethirax'],
  };
  if (!options.development) directives['upgrade-insecure-requests'] = [];
  return Object.entries(directives)
    .map(([name, values]) => (values.length > 0 ? `${name} ${values.join(' ')}` : name))
    .join('; ');
}

export function securityHeaders(headers: Headers, options: CspOptions & { hsts: boolean }): void {
  headers.set('Content-Security-Policy', contentSecurityPolicy(options));
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Cross-Origin-Opener-Policy', 'same-origin');
  headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  headers.set(
    'Permissions-Policy',
    [
      'publickey-credentials-get=(self)',
      'publickey-credentials-create=(self)',
      'camera=()',
      'microphone=()',
      'geolocation=()',
      'payment=()',
      'usb=()',
      'interest-cohort=()',
      'browsing-topics=()',
    ].join(', '),
  );
  if (options.hsts) headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
}
