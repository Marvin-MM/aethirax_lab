/**
 * Appends a Set-Cookie value without clobbering any other Set-Cookie
 * already staged on this response (e.g. the session cookie and the CSRF
 * cookie are both set on login — a plain `set.headers['set-cookie'] = x`
 * assignment from each would make the second call silently overwrite the
 * first). Elysia accepts `set.headers['set-cookie']` as an array and
 * serializes each entry into its own header line.
 */
export function appendSetCookie(set: { headers: Record<string, unknown> }, cookieString: string): void {
  const existing = set.headers['set-cookie'];

  if (Array.isArray(existing)) {
    existing.push(cookieString);
    return;
  }

  if (typeof existing === 'string' && existing.length > 0) {
    set.headers['set-cookie'] = [existing, cookieString];
    return;
  }

  set.headers['set-cookie'] = [cookieString];
}
