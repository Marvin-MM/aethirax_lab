# gRPC v2 Contract Design (Priority 4)

This document freezes the design for the v2 gRPC contract before it is
implemented (Priority 14) and consumed by the first downstream caller (Priority 16). It
exists because session hardening (Priority 5) and MFA/step-up (Priority 11)
both need to know the exact shape they're producing ahead of time.

## Method rename: `ValidateSession` → `ValidateSessionCookie`

`ValidateSession(session_id)` required every downstream caller to extract
the raw session ID from the signed cookie itself — meaning every caller had
to know the cookie's internal format. the first downstream caller's middleware did
exactly this with a hand-rolled `.split('.')`, which is fragile and means
cookie-format changes (e.g. the `__Host-` prefix work in Priority 5) ripple
into every consumer.

`ValidateSessionCookie(signed_cookie_value)` takes the **entire** signed
cookie value, unmodified. This service is the only component that ever
verifies the HMAC signature and resolves the session — callers are not
expected to (and after this change, cannot) parse cookie internals.

`ValidateSession` stays in the proto and keeps working, marked deprecated,
for the transition window described in Priority 14/16. It is removed only
after the first downstream caller has cut over.

## Enriched response

`ValidateSessionCookieResponse` adds, beyond the original
`valid`/`user_id`/`email`/`email_verified`:

| Field | Meaning |
|---|---|
| `aal` | Authenticator Assurance Level: `1` = password-only, `2` = MFA-satisfied. |
| `mfa_satisfied` | Whether the current session completed a second factor. |
| `auth_time` | When the session's primary authentication happened (ISO 8601). |
| `session_created_at` / `session_expires_at` | Absolute session lifetime bounds (Priority 5). |
| `last_step_up_at` | When step-up (fresh re-auth) last happened on this session — drives the first downstream caller's `STEP_UP_REQUIRED` guards (Priority 16) without a second round trip. |
| `error_code` | Now includes `SESSION_STORE_UNAVAILABLE` (Priority 1: Redis circuit open, fails closed) alongside the existing session error codes. |

All timestamps are ISO 8601 strings (empty when not applicable), matching
the existing convention used by `UserData` in this proto — not
`google.protobuf.Timestamp`, to avoid pulling in the well-known-types
include path for `@grpc/proto-loader` for a single message.

## Authorization model

**Primary: mTLS caller identity.** Both ends present certificates; the
server checks the peer certificate's CN/SAN against a static allowlist of
permitted caller identities (e.g. `the first downstream caller`). There is no real PKI in
this environment yet, so Priority 14/15 implement this as an **interim
CN/SAN allowlist with manually-issued, long-lived certs** — config-driven
(`GRPC_TLS_CERT_PATH` / `GRPC_TLS_KEY_PATH` / `GRPC_TLS_CA_PATH` /
`GRPC_ALLOWED_CALLER_IDENTITIES`), deliberately shaped so swapping to
cert-manager-issued short-lived certs later is a config change, not a code
change.

**Defense-in-depth: rotatable shared secret.** The existing
`x-service-secret` metadata header stays as a second factor, not the primary
control. It becomes rotatable: the server accepts either `SERVICE_SECRET` or
an optional `SERVICE_SECRET_PREVIOUS` during a rotation window, so rotating
the secret never requires a simultaneous deploy of both services.

## Per-method scopes

Scopes are **not** a proto change — they're enforced from a config-driven
caller-identity → allowed-method-names map (e.g.
`{ "the first downstream caller": ["ValidateSessionCookie"] }`). This is deliberately
simpler than OAuth-style scopes with audiences: per Priority 0's commitment
to being an internal session authority (not a general-purpose IdP), a static
allowlist per caller identity is sufficient. The enumeration-prone
`GetUserByEmail` method is the concrete motivating case — a caller with only
`ValidateSessionCookie` in its scope list cannot call it.

## Reliability

- Every method has a deadline; the server terminates calls that exceed it.
- `grpc.max_receive_message_length` / `grpc.max_send_message_length` are
  enforced on the server (already partially present via
  `GRPC_MAX_RECEIVE_MESSAGE_LENGTH`; Priority 14 confirms it's wired into the
  actual server options, not just defined).
- Errors use the existing structured `error_code` string convention rather
  than relying on gRPC status codes alone, so callers get a stable,
  documented vocabulary (`SESSION_STORE_UNAVAILABLE`, `SESSION_EXPIRED`,
  etc.) independent of transport-level status semantics.

## What's deferred to Priority 14

This document fixes the *shape* of the contract. The actual server-side
verification logic (resolving the signed cookie via the shared
`cookie-signer.ts`, reading Redis through the Priority 1 circuit breaker,
computing `aal`/`mfa_satisfied`/`last_step_up_at` from session state) is
implemented once the Priority 5 session model and Priority 11 MFA/step-up
fields exist to read from.
