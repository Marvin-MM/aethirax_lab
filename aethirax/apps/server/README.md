# Auth Service

**Aethirax** server (`@aethirax/server`): the first-party authentication service. It handles identity, session and credential concerns for first-party products over HTTP and gRPC.

> This README is being rewritten as part of the remediation (`docs/remediation/gap-report.md`). Sections that describe superseded behaviour are updated phase by phase.

## Governing Architecture Decision

> This service is the internal session authority for first-party platform products only. All consuming products run under approved platform domains and validate sessions through private gRPC over mTLS. This service is NOT a public OAuth/OIDC authorization server and does not issue third-party access tokens. A future phase may add a full OIDC Provider; until then, no external client integrates directly.

This is a deliberate commitment (Option A: Internal Platform Session Authority), not an accident of scope. It rules out building a half-finished general-purpose identity protocol. Concretely, this phase does **not** build: an OIDC provider, a JWKS endpoint, third-party client registration, or third-party token issuance.

## Scope-outs (explicitly deferred, not open-ended TODOs)

- **Full OIDC/OAuth authorization server** (third-party clients, JWKS, token issuance/introspection) — would be required only if/when this service starts serving external, non-platform clients.
- **WebAuthn/passkeys ceremony** — schema is scaffolded (`user_mfa_factors.type = 'webauthn'`, `webauthn_credential`); this is the committed next security phase, the preferred phishing-resistant factor for this financial-adjacent platform.
- **Audit hash chain** — append-only rows + DB-level immutability trigger + subject-map pseudonymization are sufficient for now; tamper-evident chaining is a future hardening step.
- **HIBP breached-password rejection** — the password policy enforces length/Unicode/Argon2id rules now; breach-checking (HaveIBeenPwned k-anonymity lookup + local fallback blocklist) is deferred until the platform goes live to the public. The port/use-case shape (`IBreachChecker`, `PASSWORD_CHECK_TEMPORARILY_UNAVAILABLE`, `password_breach_check_unavailable` audit event) is already wired so enabling a real check later is additive.
- **CI security gates and infra** (SAST, SCA/dependency scanning, secret scanning, image scanning, SBOM generation, Redis HA, DB backup/restore drills, k8s probes/resource limits, TLS termination) — required before this system is production-ready, but implemented at the pipeline/infrastructure layer, not in this codebase.

## Features

- **Full auth lifecycle**: Signup, login, logout, session refresh, logout-all
- **Email & phone verification**: OTP-based with ACID transaction guarantees and race-condition protection
- **Email delivery (Priority 13)**: Resend only — one provider, one path, dev and production. All email goes through an outbox table delivered by a background worker (retry + backoff, `SELECT ... FOR UPDATE SKIP LOCKED` so concurrent workers never double-send, idempotency-key dedup, raw OTPs redacted from the payload once sent)
- **Password management**: Argon2id hashing, strength enforcement, reset flow, change flow
- **OAuth 2.0 + PKCE**: Google and GitHub (manual implementation, no Passport.js). Google validates the ID token in full (signature against Google's JWKS, `iss`, `aud`, `exp`, `iat`, `nonce`) rather than trusting an unsigned userinfo response; GitHub always resolves the verified primary email from `/user/emails`. Accounts are matched strictly on `(provider, provider_user_id)` — **never** auto-linked by email. Linking a new provider to an existing account requires being authenticated and stepped-up, via `POST /oauth/:provider/link`. Provider access/refresh tokens are used only in-memory during the callback and are never persisted. `redirect_uri` is always the single server-configured value — never accepted from the caller, so there is nothing to mismatch.
- **Session management**: Redis-backed, signed HTTP-only cookies, per-user session listing and revocation
- **MFA (TOTP + recovery codes)**: RFC 6238 TOTP as a true second factor, ≥128-bit recovery codes, step-up re-auth for sensitive operations
- **gRPC API**: 7 methods for service-to-service communication with shared service secret
- **Circuit breakers**: Opossum-based Redis and DB circuit breakers — Redis unavailable fails closed (503), there is no fallback authentication path
- **Graceful shutdown**: SIGTERM/SIGINT with ordered teardown
- **Structured logging**: Pino with sensitive field redaction

## Architecture

```
src/
├── domain/               # Value objects, entities — zero dependencies
├── application/          # Use cases — only import ports
├── ports/outbound/       # Interface definitions
├── adapters/
│   ├── inbound/
│   │   ├── http/         # Elysia routes + middleware
│   │   └── grpc/         # grpc-js server + handlers
│   └── outbound/
│       ├── persistence/  # Prisma repositories
│       ├── cache/        # Redis session store, rate limiter
│       ├── notification/ # Resend (via email_outbox), Africa's Talking
│       ├── oauth/        # Google + GitHub providers
│       └── security/     # Argon2 hashers
├── infrastructure/
│   ├── config/env.ts     # Zod-validated environment
│   ├── container.ts      # DI wiring
│   ├── circuit-breaker/  # Opossum — Redis/DB resilience, fails closed
│   ├── jobs/             # OTP cleanup cron job
│   └── logger.ts         # Pino logger
└── main.ts               # Boot sequence
```

## Prerequisites

- [Bun](https://bun.sh/) >= 1.1
- PostgreSQL 16+
- Redis 7+

## Quick Start

### 1. Clone and install

```bash
git clone <repo-url>
cd aethirax && bun install && cd apps/server
bun install
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env — see comments for each variable
```

**Mandatory setup steps:**

#### Generate a cookie secret (32+ random bytes)
```bash
openssl rand -hex 32   # → COOKIE_SECRET
```

#### Generate AES-256 encryption key
```bash
openssl rand -hex 32   # → ENCRYPTION_KEY
```

### 3. Start infrastructure

```bash
bun run docker:up:infra   # starts postgres + redis
```

### 4. Run database migrations

```bash
bun run db:migrate        # apply migrations (one-off job; never on app start)
# or
bun run db:migrate        # prod: apply migrations
```

### 5. Start the service

```bash
bun run dev               # development (hot reload)
bun run start             # production
```

HTTP: `http://localhost:5000`
gRPC: `localhost:50051`

## Environment Variables

See [`.env.example`](.env.example) for the full list with descriptions.

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | ✅ | PostgreSQL connection string |
| `REDIS_URL` | ✅ | Redis connection URL — hard dependency, no fallback |
| `COOKIE_SECRET` | ✅ | HMAC signing secret for session cookies |
| `ENCRYPTION_KEY` | ✅ | 64-char hex AES-256 key for OAuth token encryption |
| `SERVICE_SECRET` | ✅ | Shared secret for gRPC service-to-service calls |
| `ALLOW_DEGRADED_MODE` | ✅ | `true` to allow process startup without Redis reachable at boot (auth still fails closed until Redis recovers) |

## HTTP API

All routes are prefixed with `/api/v1/auth`.

### Authentication

| Method | Path | Description |
|---|---|---|
| `POST` | `/signup` | Register a new user |
| `POST` | `/login` | Login with email + password |
| `POST` | `/logout` | Logout current session |
| `POST` | `/logout-all` | Logout all sessions |
| `POST` | `/refresh` | Refresh current session |

### OAuth

| Method | Path | Description |
|---|---|---|
| `GET` | `/oauth/:provider/authorize` | Redirect to OAuth provider |
| `GET` | `/oauth/:provider/callback` | OAuth callback — login (or link completion, see below) |
| `POST` | `/oauth/:provider/link` | **Step-up required.** Explicitly link a new provider to the current account |

Providers: `google`, `github`

### Verification

| Method | Path | Description |
|---|---|---|
| `POST` | `/email/send-verification` | Send email OTP |
| `POST` | `/email/verify` | Confirm email OTP |
| `POST` | `/phone/send-verification` | Send SMS OTP |
| `POST` | `/phone/verify` | Confirm SMS OTP |

### Password

| Method | Path | Description |
|---|---|---|
| `POST` | `/password/request-reset` | Send password reset OTP |
| `POST` | `/password/confirm-reset` | Confirm reset with OTP + new password |
| `POST` | `/password/change` | Change password (authenticated) |

### Profile & Sessions

| Method | Path | Description |
|---|---|---|
| `GET` | `/profile` | Get current user profile |
| `PATCH` | `/profile` | Update profile |
| `PATCH` | `/profile/phone` | Begin phone verification (does not change the active number until confirmed) |
| `PATCH` | `/profile/email` | Request an email change — stores `pending_email`, sends an OTP to the new address, notifies the old one |
| `POST` | `/profile/email/confirm` | Confirm the pending email change with the OTP; promotes `pending_email` to `email` and revokes other sessions |
| `GET` | `/sessions` | List active sessions |
| `DELETE` | `/sessions/:sessionId` | Revoke a session |

### MFA & Step-up

| Method | Path | Description |
|---|---|---|
| `POST` | `/auth/step-up` | Re-verify password (+ MFA code if enabled) to refresh `lastStepUpAt` on the current session |
| `POST` | `/auth/mfa/verify` | Complete an MFA login using the pre-auth token from `/login` and a TOTP or recovery code |
| `POST` | `/mfa/totp/setup` | Begin TOTP enrollment — returns the secret + `otpauth://` URI for a QR code |
| `POST` | `/mfa/totp/activate` | **Step-up required.** Verify the first TOTP code, activate MFA, return recovery codes once |
| `POST` | `/mfa/disable` | **Step-up required.** Disable MFA, revoke all factors and recovery codes |
| `POST` | `/mfa/recovery-codes/regenerate` | **Step-up required.** Invalidate and reissue recovery codes |

### Health

| Method | Path | Description |
|---|---|---|
| `GET` | `/health/live` | Liveness probe |
| `GET` | `/health/ready` | Readiness probe |
| `GET` | `/health/status` | Detailed status (requires `X-Service-Secret` header) |

## gRPC API

Service: `auth.AuthService` — defined in [`packages/proto/auth.proto`](../../packages/proto/auth.proto).
The v2 contract (`ValidateSessionCookie` and its mTLS/scope authorization
model) is designed in [`docs/legacy/grpc-v2-design.md`](../../docs/legacy/grpc-v2-design.md) and
fully implemented as of Priority 14.

### Authorization layers (Priority 14)

Every unary call is checked in this order — see `authorize()` in
[`src/adapters/inbound/grpc/grpc-server.ts`](src/adapters/inbound/grpc/grpc-server.ts):

1. **mTLS caller-identity allowlist** (primary, once configured). Set
   `GRPC_TLS_CERT_PATH`/`GRPC_TLS_KEY_PATH`/`GRPC_TLS_CA_PATH` (all three
   together) to require and verify client certs, and
   `GRPC_ALLOWED_CALLER_IDENTITIES` (comma-separated cert CNs/SANs) to gate
   which callers may connect at all. This is an interim static allowlist
   with manually-issued certs — no real PKI exists yet — but the contract
   is designed so swapping to cert-manager-issued certs later needs no
   code change. When the TLS env vars are unset, the server falls back to
   plaintext + shared-secret-only auth (pre-P14 behavior), and per-method
   scope enforcement is skipped since there is no verified caller identity
   to key it by.
2. **Shared service secret** (`x-service-secret` metadata header), checked
   regardless of mTLS. Rotatable: set `SERVICE_SECRET_PREVIOUS` alongside
   `SERVICE_SECRET` during a rotation window — either is accepted.
3. **Per-method scopes**, keyed by the verified mTLS caller identity (see
   `METHOD_SCOPES` in `grpc-server.ts`) — e.g. a product service may call
   `ValidateSession`/`ValidateSessionCookie`/`HealthCheck` but not the
   enumeration-prone `GetUserByEmail`/`GetUserById`/`BatchGetUsers`. Only
   enforced once mTLS supplies a verified identity to key the scope by.

Every call also has a deadline (set by the client; grpc-js auto-cancels —
handlers check `call.cancelled` before doing work or replying) and a
request size limit (`grpc.max_receive_message_length`).

| Method | Description |
|---|---|
| `ValidateSession` | **Deprecated.** Validate a session ID, return user context. Kept working during the transition window. |
| `ValidateSessionCookie` | v2 — validate the whole signed cookie value, return enriched claims (`aal`, `mfa_satisfied`, `last_step_up_at`, ...). |
| `GetUserById` | Fetch user by UUID |
| `GetUserByEmail` | Fetch user by email |
| `BatchGetUsers` | Fetch multiple users by UUID |
| `InvalidateSession` | Revoke a specific session |
| `InvalidateAllUserSessions` | Revoke all sessions for a user |
| `HealthCheck` | Service health status |

All gRPC calls require the `x-service-secret` metadata header.

**Example (grpcurl):**
```bash
grpcurl -plaintext \
  -H "x-service-secret: your-secret" \
  -d '{"session_id": "abc123"}' \
  localhost:50051 auth.AuthService/ValidateSession
```

## Development

```bash
bun run typecheck          # TypeScript check (zero errors expected)
bun run lint               # ESLint
bun run test:unit          # Unit tests (no infra required)
bun run test:integration   # Integration tests (requires Docker infra)
bun run test               # All tests
```

## Docker

```bash
bun run docker:up          # Build and start everything
bun run docker:down        # Tear down
bun run docker:logs        # Stream server logs
```

## Circuit Breaker and Redis Availability

Sessions live only in Redis. There is no fallback authentication path — a
fallback would defeat the entire reason sessions are revocable.

When Redis is unavailable:
1. The Redis circuit breaker opens after `CB_FAILURE_THRESHOLD` consecutive failures.
2. Every call that depends on Redis (session create/validate/refresh/revoke) fails closed immediately with `AuthSessionStoreUnavailableError` instead of waiting out Redis's own timeout.
3. HTTP requests needing a session return `503 AUTH_SESSION_STORE_UNAVAILABLE`. Both gRPC `ValidateSession` and `ValidateSessionCookie` return `valid: false`, `error_code: SESSION_STORE_UNAVAILABLE`.
4. `/health/ready` returns 503 so the load balancer stops routing traffic.
5. No new logins, signups, or session validations succeed until Redis recovers and the circuit closes.

Set `ALLOW_DEGRADED_MODE=true` only to let the process boot without Redis reachable at startup (e.g. while infra comes up) — it does not change runtime fail-closed behavior.
Set `ALLOW_DEGRADED_MODE=false` (default) to enforce Redis connectivity at startup.

**Production MUST run Redis in HA** (Sentinel, Cluster, or a managed HA offering). Session store availability is a hard dependency of this service.

## Security

- Passwords hashed with **Argon2id** (memory: 64MB, time: 3, parallelism: 1 by default), benchmarked in CI (`bun run bench:argon2`) so the cost stays a deliberate slowdown, not a DoS vector
- Password policy follows **NIST SP 800-63B-4**: 15-char minimum (8 with MFA enabled), 128-char max, no composition rules, all printable Unicode + spaces allowed, NFKC-normalized. Existing users are never forced to reset — a password failing the new policy is flagged `password_upgrade_required` on next login and the client prompts a change at a convenient time. Breach-checking (HIBP) is deferred to the "going public" phase (see Scope-outs); the port is wired so adding it later is additive.
- Session cookies are **HMAC-SHA256 signed**, HttpOnly, Secure, SameSite=Lax, `Path=/`, with a **`Domain` attribute** (`COOKIE_DOMAIN`, e.g. `.example.com`) — deliberately **not** the `__Host-` prefix (Priority 16 revision of an earlier Priority 5 decision): this is a platform-wide SSO cookie, and `__Host-` forbids a `Domain` attribute and restricts the cookie to the exact host that set it, which would mean logging into the auth service wouldn't carry over to other first-party subdomains without a separate login. (Superseded by the OIDC design: see decisions D1 and D11.) Lax is required for OAuth top-level redirects; state-changing cross-site requests remain blocked by signed CSRF tokens plus Origin/Referer checks. CSRF's own cookie (`csrf.middleware.ts`) is single-service and still uses the `__Host-` prefix.
- Sessions enforce **two independent lifetimes**: a sliding idle timeout and a hard absolute lifetime from creation. Either expiring invalidates the session.
- **Cheap revoke-all** via a per-user `session_version` counter held in Redis (durable copy on `users.session_version` for cold-start recovery only) — incrementing it invalidates every session for that user in one write, with zero Postgres reads on the validation hot path.
- **Production deliverability**: configure SPF, DKIM, and DMARC for `EMAIL_FROM_ADDRESS`'s sending domain in Resend before going live — outbound mail will land in spam (or be rejected outright) without them.
- OAuth provider tokens are **never persisted** (Priority 12) — used only in-memory during the callback, then discarded. `oauth_accounts` is a pure link record. TOTP secrets (Priority 11) ARE encrypted at rest with AES-256-GCM.
- Login is layered across three throttles — per-IP, per-account (progressive backoff, never a permanent lock so an attacker can't lock out a victim), and per-(IP, account) pair — applying whichever is strictest. Failures, throttling, and nonexistent accounts all return the **same** generic "invalid credentials" response (401), with timing equalized by always running exactly one Argon2 verify (real hash or a fixed dummy hash), not an artificial delay.
- Auth endpoints (login/signup/password-reset/OTP) **never fail open** on a Redis outage — when the Redis-backed rate limiter is unreachable, checks fall back to a stricter per-instance in-memory limiter rather than disabling rate limiting. `/api/v1/auth/*` also has a global per-IP app-level limiter keyed through trusted client-IP resolution; ingress/API-gateway throttling is still the primary production layer, with this as defense in depth. Duplicate-email signup remains an explicit `EMAIL_ALREADY_IN_USE` UX tradeoff, protected by per-IP, per-email, and per-(IP,email) throttles plus warning audit metadata. `/health/ready` reports degraded while Redis limiter fallback is active.
- OTPs are 6-digit codes generated with `crypto.randomInt` and stored **HMAC-SHA256 hashed** (not Argon2id — see Priority 7 rationale: a 6-digit space gains nothing from memory-hard hashing, and brute-force protection comes from rate limiting, attempt caps, one-time use, and 10-minute expiry). Compared with `crypto.timingSafeEqual`. Requesting a new OTP immediately supersedes the previous one; the failed-attempt counter is keyed by user+type and is **not** reset by regenerating, so the cap can't be bypassed that way.
- All sensitive fields are **redacted from logs** (password, token, otp, session_id, authorization)
- Security headers via `elysia-helmet` (CSP, HSTS, X-Frame-Options, etc.)
- **Pending email/phone changes (Priority 10)**: changing your email never touches the active `email` column until the new address is verified — the new address goes into `pending_email`, an OTP is sent there, and the old address is notified of the request. Confirming promotes `pending_email` → `email` and revokes every other session. An abandoned (expired, unconfirmed) change is cleared by a background job, leaving the original email untouched throughout. Phone numbers follow the same untouched-until-verified principle: starting verification for a number never writes it to `users.phone_number`, so it can't be used to squat a number and block its real owner — only a successfully confirmed verification claims it (and a confirmed claim by someone else is still rejected).
- **MFA (Priority 11)**: TOTP (RFC 6238, 30s step, ±1 window, replay-protected via a persisted last-accepted time step) is the real second factor — SMS/email OTP are verification/recovery mechanisms only, not MFA. `POST /mfa/totp/setup` creates a pending factor (10-minute expiry, only one pending at a time); `POST /mfa/totp/activate` requires step-up and, on success, flips `users.mfa_enabled` and issues 10 recovery codes (≥128-bit entropy, HMAC-hashed, single-use, shown once). Once `mfa_enabled` is true, password verification at login does **not** create a session — it issues an opaque pre-auth token (hashed in Redis, 5-minute TTL, single-use, its own attempt cap, in a Redis namespace the session middleware never reads) that `POST /mfa/verify` exchanges for a real session with `aal=2`. Step-up (`POST /auth/step-up`, fresh password + MFA re-entry within 5 minutes) gates: change email, change password, activate/disable MFA, regenerate recovery codes, and revoke-all-sessions. WebAuthn is schema-scaffolded only — see Scope-outs.
- **CSRF defense (signed double-submit, Priority 9)**: every state-changing request (POST/PATCH/PUT/DELETE — the OAuth callback's GET is exempt, protected by its one-time `state` instead) must carry an `X-CSRF-Token` header matching the `csrf` (or `__Host-csrf` when Secure) cookie, where the cookie value is `HMAC-SHA256(CSRF_SIGNING_KEY, nonce + sessionId)` — not a naive unsigned double-submit cookie, which is vulnerable to subdomain cookie injection. Bound to `'anonymous'` before login. The token rotates whenever the session does (login/signup/OAuth callback). `Origin` (falling back to `Referer`) is also checked against `CORS_ORIGINS` on every state-changing request. This is intentionally a browser-first API mode; future native/mobile/service clients need a separate non-cookie authentication mode instead of relaxed CSRF rules.
- **Trust-proxy client IP (Priority 15)**: every route resolves the client IP via `shared/utils/client-ip.ts`, which trusts `X-Forwarded-For` **only** when the immediate TCP socket peer (resolved via `server.requestIP()`, never spoofable) is itself on the `TRUSTED_PROXY_CIDRS` allowlist. With that unset (default), the header is never honored and the raw socket address is used everywhere IP matters: per-IP rate limiting, audit logs, OTP rows. Without this check, any client could set the header to bypass throttling or forge the IP in the audit trail.
- **Secret rotation (Priority 15)**: `SERVICE_SECRET` (Priority 14), `COOKIE_SECRET`, and `CSRF_SIGNING_KEY` each accept an optional `*_PREVIOUS` value. During a rotation window, set the new value as the primary and the old value as `*_PREVIOUS`; both verify until the window closes (then drop `*_PREVIOUS`). `OTP_HMAC_SECRET` and `RECOVERY_CODE_HMAC_SECRET` already carry a `kid` column per row instead, since OTPs/recovery codes are short-lived enough that no live rotation window is needed.

## Deployment & CI/CD (Priority 15)

- Dependencies are pinned to exact versions in `package.json` (no `^`/`~`/`latest` ranges) with `bun.lock` committed; both CI (`bun install --frozen-lockfile`) and the Docker build install from the locked set only.
- CI (planned in Phase 10) gates the build on `typecheck` + `lint` + unit tests passing, then builds/pushes the image, runs the schema migration as a **separate one-off `Job`** (the `migrate` image target, `bun run db:migrate` = `prisma migrate deploy`) and waits for it to complete, and only then rolls the `Deployment`. Migrations never run per-replica or in an init-container.
- `RUN_MIGRATIONS_ON_START` defaults to `false` everywhere except local dev convenience — production always uses the migration Job above.
- **Not production-ready until the following exist** (intentionally out of scope for this round — tracked here so the gap isn't silently assumed away): SAST/SCA/secret-scanning/container-image-scanning/SBOM generation in CI; a real mTLS PKI (cert-manager-issued certs) replacing the interim `GRPC_ALLOWED_CALLER_IDENTITIES` static allowlist; documented DB backup/restore drills; a populated `TRUSTED_PROXY_CIDRS` matching the actual ingress/LB CIDR (left empty by default — X-Forwarded-For is not trusted until an operator sets this); Redis HA (Sentinel/Cluster/managed) in the actual deployed topology, not just documented as a requirement.

## License

Private — proprietary.
