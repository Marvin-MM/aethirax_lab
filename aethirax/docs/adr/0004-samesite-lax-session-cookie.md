# ADR 0004 — The SSO session cookie uses SameSite=Lax

- **Status:** Accepted (2026-09-29). Supersedes `SameSite=Strict` for the Aethirax session cookie.
- **Decision:** D11

## Context

Products send users to Aethirax with a cross-site, top-level GET to `/oauth/authorize`. Browsers do not send `SameSite=Strict` cookies on that navigation. Aethirax would see no session, so every product redirect would demand a new sign-in and SSO would silently break.

## Decision

`__Host-aethirax_session` uses `SameSite=Lax`, together with `HttpOnly`, `Secure`, `Path=/` and no `Domain`. `Lax` cookies are sent on top-level cross-site GET navigations and withheld from cross-site sub-requests and POSTs.

Compensating CSRF controls on state-changing requests:
- a signed double-submit CSRF token bound to the session handle (`__Host-aethirax_csrf`);
- an `Origin` (falling back to `Referer`) allowlist check;
- per-interaction CSRF tokens on every Interaction API form;
- `state` and PKCE on OAuth flows.

The **admin** session uses its own cookie, `__Host-aethirax_admin`, with `SameSite=Strict`. The admin console is first-party only and never reached by cross-site navigation.

## Consequences

- SSO works across products on different registrable domains. The integration tests prove that a cross-site top-level GET to `/oauth/authorize` carries the session and returns a code under `prompt=none`.
- CSRF defence relies on the token and Origin checks, not on the cookie attribute alone. Both are enforced centrally (the CSRF plugin and the Interaction API), and the endpoints that use other credentials (OIDC token endpoints, bearer APIs) are exempt by design.
