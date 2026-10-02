import { describe, expect, test } from 'vitest';
import { contentSecurityPolicy, securityHeaders, TURNSTILE_ORIGIN } from '../app/lib/security-headers.server';

const base = { nonce: 'abc123', turnstile: false, logoOrigins: [], development: false };

function directive(csp: string, name: string): string {
  return csp.split('; ').find((d) => d.startsWith(`${name} `) || d === name) ?? '';
}

describe('Content-Security-Policy (§17.4)', () => {
  test('scripts: self + per-request nonce, never unsafe-inline or unsafe-eval', () => {
    const csp = contentSecurityPolicy(base);
    expect(directive(csp, 'script-src')).toContain("'nonce-abc123'");
    expect(csp).not.toContain('unsafe-inline');
    expect(csp).not.toContain('unsafe-eval');
  });

  test('framing, plugins, base and forms are locked down; Trusted Types required', () => {
    const csp = contentSecurityPolicy(base);
    expect(directive(csp, 'frame-ancestors')).toBe("frame-ancestors 'none'");
    expect(directive(csp, 'object-src')).toBe("object-src 'none'");
    expect(directive(csp, 'base-uri')).toBe("base-uri 'none'");
    expect(directive(csp, 'form-action')).toBe("form-action 'self'");
    expect(directive(csp, 'require-trusted-types-for')).toBe("require-trusted-types-for 'script'");
    expect(directive(csp, 'connect-src')).toBe("connect-src 'self'");
  });

  test('Turnstile is allowed only on pages that render the challenge', () => {
    expect(contentSecurityPolicy(base)).not.toContain(TURNSTILE_ORIGIN);
    const csp = contentSecurityPolicy({ ...base, turnstile: true });
    expect(directive(csp, 'script-src')).toContain(TURNSTILE_ORIGIN);
    expect(directive(csp, 'frame-src')).toContain(TURNSTILE_ORIGIN);
  });

  test('client logos only from allowlisted origins', () => {
    expect(directive(contentSecurityPolicy({ ...base, logoOrigins: ['https://cdn.example.com'] }), 'img-src')).toContain('https://cdn.example.com');
  });

  test('other headers', () => {
    const headers = new Headers();
    securityHeaders(headers, { ...base, hsts: true });
    expect(headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(headers.get('Referrer-Policy')).toBe('strict-origin-when-cross-origin');
    expect(headers.get('Permissions-Policy')).toContain('publickey-credentials-get=(self)');
    expect(headers.get('Permissions-Policy')).toContain('camera=()');
    expect(headers.get('Strict-Transport-Security')).toContain('max-age=');
  });
});
