# ADR 0003 — The backend owns all authentication; the web app calls a private Interaction API

- **Status:** Accepted (2026-09-29)
- **Decision:** D6

## Context

With the hosted UI in its own application (ADR 0002), each piece of authentication logic could live in either process: credential checks, session issuance, state transitions such as "this account must verify its e-mail before continuing", and cookie handling. Splitting that logic would create two trust boundaries for credentials and invite inconsistent rules.

## Decision

**The backend owns all authentication logic, sessions and cookies.** The web app is a presentation layer.

- The backend exposes a **private Interaction API** (`/internal/interaction/v1/*`) on a separate listener (`INTERNAL_API_PORT`) that is never routed publicly.
- The web app authenticates to it with a rotatable shared secret (`INTERNAL_API_SECRET`, optionally mTLS). It forwards the user's cookies, plus the real client IP and user agent in trusted headers that the backend honours only from the web app.
- Every response describes the **next step** to render, for example `show_login`, `show_mfa`, `show_verify_email`, `show_terms`, `show_factor_review`, `show_recovery` or `redirect`. It carries the data the page needs and a per-interaction CSRF token.
- Interactions live in Redis for 15 minutes. Each is bound to one browser by the `__Host-aethirax_interaction` cookie (only its hash is stored), so an interaction ID used without that cookie is rejected.
- Request and response schemas are defined once in `@aethirax/contracts` (Zod).

## Consequences

- One trust boundary for credentials. The web app never verifies passwords, never sees session secrets, and never holds tokens beyond passing form fields through.
- The state machine is testable without a browser. The integration suites drive full OIDC flows through the Interaction API.
- The web app is deliberately thin: rendering, accessibility and progressive enhancement.
- The internal secret is a high-value credential. It is rotated through a key ring and must never be exposed publicly (see operations).
