# ADR 0001 — Aethirax becomes a minimal OpenID Connect Provider

- **Status:** Accepted (2026-09-29). Supersedes "Option A: internal session authority only".
- **Decision:** D1, with D2, D3 and D4.

## Context

Aethirax was built as an internal session authority. Products shared a session cookie on a common parent domain (`COOKIE_DOMAIN`) and asked Aethirax over gRPC whether that cookie was valid (`ValidateSessionCookie`).

That model only works while every product sits under one registrable domain, and the products no longer do. A cookie cannot be shared across registrable domains, so signing in on one product cannot carry over to another. A redirect-based identity hand-off is needed.

## Decision

Aethirax becomes a **minimal, standards-compliant OpenID Provider**. The surface is limited to:
- Authorization Code + PKCE (S256 only), discovery and JWKS
- token, userinfo, revocation and introspection
- RP-initiated logout and back-channel logout
- refresh token rotation with reuse detection

Integration patterns:
- **Web products** are confidential clients using the Backend-for-Frontend pattern (D3). Tokens never reach browser JavaScript, and there are no browser public clients in v1.
- **Native apps** are public clients per RFC 8252 (D4): system browser, PKCE, claimed HTTPS redirects preferred, loopback allowed.

Everything else is deferred or rejected: PAR, JAR, DPoP (a nullable `cnf` and a `require_dpop` flag keep it possible), token exchange, the device grant, dynamic client registration and front-channel logout.

## Consequences

- A standard protocol, so products use ordinary OIDC libraries rather than a bespoke handshake. The OpenID conformance suite becomes a release gate (ADR 0005).
- Products own their sessions and tenancy. Aethirax tokens carry identity and assurance (`acr`, `amr`, `auth_time`) and no tenant claim (D7).
- The legacy cookie-validation path keeps working during migration (D12). It is deprecated and metered, and the integration guide describes the move to the BFF pattern.
- Aethirax gains new obligations: signing-key lifecycle, refresh-token security, back-channel logout delivery, and client registration through the Admin API.
