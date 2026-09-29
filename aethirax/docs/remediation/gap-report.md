# Aethirax Remediation — Gap Report

Status legend: **present** (implemented and tested) · **partial** (exists but incomplete or non-compliant) · **missing**.

This report is a living document. The "Status" column reflects the state at the
end of the most recent completed phase (see the change log at the bottom).
Paths are relative to `apps/server/` unless they start with `packages/`, `infra/` or `docs/`.

---

## 1. Current flow map (pre-remediation baseline)

### 1.1 Signup (`POST /api/v1/auth/signup`, `application/use-cases/signup.use-case.ts`)
1. Rate limits: per IP, per email, per IP+email (fixed window, Redis).
2. `Email.create`, `Password.create` (NFKC, min 15, max 128), HIBP breach check.
3. Existing email → **409 `EMAIL_ALREADY_IN_USE`** (account enumeration).
4. Argon2id hash, user row, session created immediately (the user is logged in before verifying email). The session is not stamped with the Redis session version.
5. Verification OTP sent in the background through the outbox. Response: public user (`toPublicUser`) + legacy session cookie + CSRF cookie.

### 1.2 Email verification (`/verify-email/send|confirm`, `email-verification.use-cases.ts`)
6-digit `crypto.randomInt` code, HMAC-SHA256 with key id, 10 min expiry, supersedes earlier codes. Confirmation runs in a Serializable transaction with `SELECT … FOR UPDATE`. A Redis attempt counter (5 attempts) survives regeneration. It sets `email_verified`, then patches every live session.

### 1.3 Password login (`POST /api/v1/auth/login`, `login.use-case.ts`)
Three rate-limit layers (IP, account backoff, IP+account), always one Argon2 verify (dummy hash for unknown accounts), and a generic 401 for every failure.
- MFA-enabled accounts get a pre-auth token (5 min, 5 attempts, bound to user only); otherwise a new session is created.
- `password_upgrade_required` is set for non-compliant legacy passwords.
- **Bug:** the password is verified without NFKC normalisation, while signup/reset/change store the NFKC hash.

### 1.4 Social login (`/api/v1/auth/oauth/:provider/*`, `oauth.use-cases.ts`, `adapters/outbound/oauth/oauth-providers.ts`)
- **Authorize:** PKCE verifier and challenge, 16-byte `state`, Google `nonce`, all stored in Redis for 600 s. `return_to` is exact-matched against an allowlist.
- **Callback:** one-time `state` (GETDEL); provider must match; code exchanged with a fixed redirect URI.
- **Google:** ID token verified with `jose` (sig, iss, aud, exp). The nonce is checked only if one was stored. `email_verified` is required.
- **GitHub:** verified primary email. **PKCE is not sent to GitHub.**
- **Linking:** an existing link logs in. A new identity with a verified email creates an account. If the email belongs to an existing account → 409 `ACCOUNT_LINK_REQUIRED` (never auto-merge). Explicit linking goes through the step-up-gated `/link`.
- Provider tokens are never persisted.

### 1.5 MFA (`/api/v1/auth/mfa/*`, `mfa.use-cases.ts`)
- **TOTP setup:** requires step-up; one pending factor with 10 min expiry; secret encrypted with AES-GCM (key ring).
- **Activation:** replay-protected (`setIfGreater` on the time step) and issues 10 recovery codes (HMAC, own key).
- **Challenge:** by pre-auth token (password path) or `oauth_pre_auth` cookie (social path).
- **Step-up:** password (+ TOTP/recovery code when MFA is on) refreshes `lastStepUpAt`.
- **Gaps:** re-enrolment does not revoke the previous active factor; enable/disable neither rotates the session nor bumps the version.

### 1.6 Password reset / change (`password.use-cases.ts`)
- **Reset request:** always generic.
- **Reset confirm:** strict 15-char policy, breach check before the account lookup, row-locked OTP transaction, version bump, and all sessions revoked.
- **Change:** requires step-up and the current password; 8-char minimum only with MFA; revokes all sessions and issues a new session.
- **Gap:** no "password changed" notification is ever sent.

### 1.7 Email / phone change (`profile.use-cases.ts`, `phone-verification.use-cases.ts`)
- **Email:** `pending_email` + OTP to the new address; the old address is notified; completion swaps the address and revokes all sessions.
- **Phone:** the pending number lives only in the OTP row (no squatting); SMS goes via Africa's Talking.
- **Gaps:** phone change sends no notification and needs no step-up.

### 1.8 Sessions (`adapters/outbound/cache/redis-session.store.ts`, `session.middleware.ts`)
- **Session ID:** 32 random bytes. The Redis key is `session:{id}`. The cookie carries `kid.b64(id).HMAC`: **the cookie value encodes the Redis key**.
- **Lifetimes:** idle is `SESSION_TTL_DAYS` (7 d). Absolute is hard-coded to 30 d. Remember-me collapses to the idle window on the first refresh.
- **Revocation and indexing:** revoke-all uses a Redis `user_session_version` counter. The check is skipped if the key is missing, and signup does not seed it. Sorted-set index `user_sessions:{userId}`.
- **Cookie:** `COOKIE_NAME` (legacy `__hy_sid`), `Domain=COOKIE_DOMAIN` for shared-domain SSO, `SameSite=COOKIE_SAMESITE`.
- **`GET /sessions`:** returns every session's **raw session ID** (the authenticating secret) and full IP.
- **Fail-closed:** a Redis outage fails closed (503) via the circuit breaker; there is no JWT fallback.

### 1.9 CSRF (`csrf.middleware.ts`, `shared/crypto/csrf-signer.ts`)
Signed double-submit token `kid.nonce.HMAC(nonce:sessionId|anonymous)`, plus an Origin/Referer allowlist (`CORS_ORIGINS`) on every mutation. The token is rotated with the session on login, signup and callbacks.

### 1.10 Logout
- `/logout` deletes the session and clears the cookie.
- `/logout-all` (step-up) revokes all sessions, bumps the version and audits the event.

### 1.11 gRPC (`adapters/inbound/grpc/*`, `packages/proto/auth.proto`, package `auth`, service `AuthService`)

| Method | Semantics | Typical caller need |
|---|---|---|
| `ValidateSession(session_id)` *(deprecated)* | raw session id → valid, user_id, email, email_verified | legacy cookie parsing callers |
| `ValidateSessionCookie(signed_cookie_value)` | whole cookie → valid + aal, mfa_satisfied, auth_time, session timestamps, last_step_up_at, role, permissions | product backends validating a shared-domain cookie |
| `GetUserById`, `GetUserByEmail`, `BatchGetUsers` | public profile fields | user lookups |
| `InvalidateSession(session_id)`, `InvalidateAllUserSessions(user_id)` | revoke | product-initiated sign-out |
| `HealthCheck` | redis/db/breaker states | probes |

Authorization: shared secret (rotatable key ring), then mTLS CN allowlist, then per-method scopes. **Callers missing from the scope map may call every method.** The scope map defaults to a hard-coded caller name.

### 1.12 Email outbox (`prisma-email-outbox.repository.ts`, `infrastructure/jobs/email-outbox.worker.ts`)
- **Enqueue:** synchronous insert; the OTP is encrypted in the payload.
- **Worker:** polls every 5 s and claims via `SELECT … FOR UPDATE SKIP LOCKED`; 5 attempts with exponential backoff; Resend `Idempotency-Key`; OTP redacted on `sent`/expired.
- **Gaps:** permanently failed rows keep the encrypted OTP; `mark*` updates don't check lease ownership; templates don't HTML-escape.

---

## 2. Requirement status

### 2.0 Repository layout (§3)
| Requirement | Status | Where |
|---|---|---|
| Bun workspace `apps/*`, `packages/*`, root lockfile, `tsconfig.base.json` | present | `package.json`, `bun.lock`, `tsconfig.base.json` |
| `@aethirax/proto` with legacy + v1 protos | partial (legacy only; v1 in Phase 9) | `packages/proto` |
| `@aethirax/contracts` (types/Zod only) | partial (error codes; schemas added per phase) | `packages/contracts` |
| `infra/docker` compose (server, postgres, redis, migrate job) | present | `infra/docker/docker-compose.yml` |
| `infra/proxy`, `apps/web` | missing (Phase 12) | — |
| Bounded contexts under `src/contexts/*` | partial (lint rules in place; contexts added as touched) | `eslint.config.js` |

### 2.1 Phase 1: prior remediation baseline (§5)
| Requirement | Status | Where / gap |
|---|---|---|
| Redis down → session validation fails closed; no JWT fallback; `/health/ready` unhealthy | present | one shared breaker for every Redis adapter (`circuit-breaker-session.store.ts` `withBreaker`, wired in `container.ts`); fails closed with 503 |
| Safe mappers (`toPublicUser`), no Prisma `$use`, no secrets in responses | partial | `application/mappers/public-user.mapper.ts`; **`GET /sessions` returns raw session IDs** |
| Append-only audit (trigger), no row modification, subject map pseudonymisation, no cascade users→audit | partial | UPDATE/DELETE/TRUNCATE triggers; `audit_logs.user_id` FK dropped (migration `…p1_baseline_hardening`); `pseudonymize()` wired in Phase 6 (deletion) |
| Session rotation after login / OAuth / sensitive changes | present | `SessionService.issue(replaceSecret)` (login, MFA completion, social, hosted sign-in) and `rotateAfterSensitiveChange` (password, e-mail) |
| Idle + absolute lifetimes | present | per session class, atomic sliding refresh capped by the absolute expiry |
| Revoke-all via Redis `user_session_version`; DB copy recovery-only; sorted-set index with pruning | present | `version-recovering-session.store.ts` re-seeds from the DB copy only on a Redis miss; RBAC deactivation/role change bumps the Redis counter; account state cached (`account-state.service.ts`) so Postgres stays off the hot path |
| NIST password policy, HIBP k-anonymity, local blocklist fallback, `password_upgrade_required` | present | NFKC at every verify site (`Password.fromRaw`); `domain/value-objects/password-blocklist.ts` always checked and the outage fallback (`application/shared/breach-check.ts`) |
| OTP: 6-digit, randomInt, HMAC+kid, constant-time, supersede, attempt counter, one-time, row lock | present | `shared/crypto/otp-generator.ts`, `hmac-otp.hasher.ts`, `prisma-verification.repository.ts` |
| Layered rate limiting, progressive backoff, generic responses, dummy hash, stricter in-memory fallback | partial | in-memory fallback bounded (sweep + fail-closed key cap); all Redis limiters behind the breaker; sliding windows in Phase 10; legacy signup 409 kept deliberately (see R5) |
| Signed double-submit CSRF bound to the session, rotated; Origin/Referer allowlist | present | `csrf.middleware.ts` |
| Pending email/phone change; old email notified | partial | no phone-change notification |
| TOTP + recovery codes; step-up for activation; single pending factor; bound single-use pre-auth token | present | pre-auth token bound to an HttpOnly browser-binding cookie + User-Agent hash (`auth.routes.ts`, `mfa.use-cases.ts`); activation atomically revokes the previous active factor |
| Google ID token (sig, iss, aud, exp, nonce); GitHub verified primary email; OAuth signup requires verified email; no link by email; no provider tokens; exact redirect; one-time state | present | nonce mandatory; GitHub PKCE S256; no offline/consent; provider error bodies no longer logged |
| Resend-only outbox, `SKIP LOCKED`, OTPs cleared after send | present | lease-owned writes (`lease_id`), redaction on every terminal state, HTML-escaped templates |
| gRPC mTLS allowlist, rotatable secret, per-method scopes, deadlines, enriched `ValidateSessionCookie` | present | CN + DNS/URI SAN identities; default-deny scopes validated at startup; graceful shutdown; `BatchGetUsers` capped at 100; service actor audited |
| Pinned deps, frozen lockfile in CI, migrations as a one-off job, trusted proxy, rotatable keys | partial | pins, one-off migrate target and trusted proxy present; CI missing (Phase 10) |
| Log redaction of every secret field | present | deep, case-insensitive key redaction on every record (`infrastructure/observability/redaction.ts`); automated log scan at the gate |

### 2.2 Phase 2: identity and credentials (§6)
| Requirement | Status | Where |
|---|---|---|
| Max 128 after NFKC; 8-char minimum only while TOTP/passkey active; removing the last factor forces a 15-char password | present | `contexts/credential/domain/password-policy.ts`; `users.password_requires_second_factor`; enforced in TOTP disable (`mfa.use-cases.ts`); passkey removal joins in Phase 5 |
| `AuthenticationContext` (`auth_time`, `amr`, `acr`, `last_step_up_at`); AAL1/AAL2 only; email/SMS OTP never a factor; RFC 8176 AMR + `fed` (+ documented `rc`) | present | `contexts/credential/domain/{assurance,authentication-context}.ts`; recorded on every session and step-up; legacy numeric `aal` derived from `acr` |
| Unverified login → `verify_email_required` interaction; generic unauthenticated errors | present | hosted sign-in pauses at `show_verify_email` (`sign-in-flow.ts`); OIDC authorization reuses it (Phase 4); legacy direct login unchanged (D12) |
| Recovery email (`user_recovery_emails`), step-up + verification, primary notified | present | `contexts/identity/application/recovery-email.use-cases.ts`; pending until verified; frozen during Path B via `ISensitiveChangeGuard` (Phase 6) |
| `legal_documents`, `terms_acceptances` (append-only, retained); acceptance at signup; material change interrupts authorization | partial | `contexts/legal/*` (rules, publish, accept, required; append-only trigger); signup/authorization steps wired in Phases 3–4 |
| Social provider registry with kill-switch hook; Apple-ready port | present | `contexts/identity/application/social-provider-registry.ts` |
| Staff administrator flag (not a product role) | present | `users.is_staff_admin`, `staff-admin-bootstrap.ts` (promote-only, audited) |
| Security notification foundation (§10.5 set completed in Phase 6) | partial | `contexts/notification/*` (outbox-backed, idempotent, no secrets/action links) |

### 2.3 Phase 3: sessions and SSO (§7)
| Requirement | Status | Where |
|---|---|---|
| Cookie carries a 256-bit secret; Redis key = SHA-256(secret); separate public handle that never authenticates | present | `contexts/session/application/session.service.ts`, `adapters/persistence/redis-sso-session.store.ts` |
| Session classes standard/remembered/admin with config-driven lifetimes; idle capped by absolute | present | `domain/session-class.ts`, `SESSION_*_SECONDS`, atomic Lua touch |
| `__Host-aethirax_session` / `_csrf` / `_interaction`, SameSite=Lax (D11); legacy cookie accepted and hosted cookie re-issued | present | `adapters/http/session-cookies.ts`, `session.middleware.ts` |
| Interactions in Redis (15 min), bound to the interaction cookie (injection rejected) | present | `contexts/oidc/{domain/interaction.ts,application/interaction.service.ts}` |
| Private Interaction API on a separate listener; internal secret; trusted IP/UA headers only from the web app | present | `contexts/oidc/adapters/http/interaction-api.ts`, `INTERNAL_API_*` |
| Hosted sign-in state machine (password, verify e-mail, MFA, terms, credential-reset gate); enumeration-safe hosted signup | present | `contexts/oidc/application/sign-in-flow.ts` |
| Session records: device info, coarse geo (optional GeoIP), masked IP in output, acr/amr/auth_time/last_step_up_at | present | `domain/device.ts`, `adapters/device-parser.ts`, `adapters/geoip.ts` |
| Session rotation after login (prior session revoked) and after sensitive changes (class + evidence carried) | present | `SessionService.issue(replaceSecret)`, `rotateAfterSensitiveChange` |
| Pre-remediation session records migrated on use (transition window, flag-gated) | present | `SessionService.migrateLegacyRecord`, `SESSION_LEGACY_RECORD_MIGRATION` |
| Cross-site top-level GET to `/oauth/authorize` carries the session cookie | partial | cookie attributes proven (Lax, no Domain); authorize-endpoint test in Phase 4 |

### 2.4 Phase 4: OIDC provider (§8)
All missing: library gate/ADR, discovery, JWKS, authorize, token, userinfo, revoke, introspect, end_session, client registry tables, codes, ES256 tokens, refresh families with reuse detection and grace window, signing-key lifecycle, step-up via `acr_values`/`max_age`, back-channel logout token, native-client rules.

### 2.5 Phase 5: passkeys (§9)
Missing (only a `webauthn` enum value and a JSON column were scaffolded).

### 2.6 Phase 6: account lifecycle (§10)
| Requirement | Status |
|---|---|
| Path A recovery (6-digit email code reset) | present |
| Path B recovery with waiting period, notifications, cancel code, auto-cancel, blocked changes | missing |
| "This wasn't me" with 12-digit report codes | missing |
| Email change revert window (`email_change_history`) | missing |
| Soft delete / restore / hard delete; FK-free audit and terms user IDs | missing |
| Complete security notification set (§10.5) | partial (email-change notice only) |

### 2.7 Phases 7–11
| Area | Status |
|---|---|
| Account API `/api/account/v1/*` (§11) | missing |
| Event outbox generalisation, signed webhooks, back-channel delivery, SSRF guard (§12) | missing (email outbox only) |
| gRPC `aethirax.identity.v1` (`UserDirectory`, `TokenService`) (§13) | missing |
| Turnstile, sliding-window limiter, idempotency keys, audit hash chain, kill switches, Admin API v1, OTel, load test, security headers (§14) | missing (helmet headers partially present) |
| Integration guide, ADRs, threat model, playbooks, operations, OpenAPI (§15) | missing |

### 2.8 Configuration (§20)
All §20 keys are missing from the env schema: `PUBLIC_ORIGIN`, `ACCOUNT_API_RESOURCE`, `INTERNAL_API_PORT`, `INTERNAL_API_SECRET`, `WEB_APP_IDENTITY`, `SIGNING_KEY_ENCRYPTION_KEY`, `JWKS_CACHE_MAX_AGE`, `ACCESS_TOKEN_DEFAULT_TTL`, session class lifetimes, `RECOVERY_WAIT_DAYS`, `REPORT_CODE_HMAC_SECRET`, `TURNSTILE_SECRET_KEY`, `GEOIP_DB_PATH`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `LEGACY_DIRECT_AUTH_API_ENABLED` and `WEBHOOK_ALLOW_PRIVATE_TARGETS`.

---

## 3. Risk list (ranked)

| # | Severity | Risk | Contradicts | Resolution |
|---|---|---|---|---|
| R1 | Critical | `GET /api/v1/auth/sessions` returns every session's raw session ID (the bearer secret usable with `ValidateSession`/cookie forging) and full IP | §5 (no token material in responses), §7.1 | **Fixed in Phase 3**: public handles only; masked IPs |
| R2 | High | Cookie value encodes the Redis key; no handle/secret separation | §7.1 | **Fixed in Phase 3** |
| R3 | High | gRPC callers absent from the scope map can call every method, including enumeration-prone lookups | §5, §13.2 | **Fixed in Phase 1** (default-deny, validated scope config) |
| R4 | High | Login/step-up/change/email-change verify the raw (non-NFKC) password; compatibility-form passwords can't log in | §5, §6.1 | **Fixed in Phase 1** |
| R5 | High | Legacy `POST /api/v1/auth/signup` returns 409 for existing emails (account enumeration) | §5, §6.3 vs D12 | Legacy contract kept (D12; deprecated, rate-limited per IP/email/IP+email). The hosted signup (Interaction API, Phase 3+) is enumeration-safe: it always proceeds to `show_verify_email` and e-mails the existing owner instead |
| R6 | High | No migration created the base schema (`migrate deploy` on an empty DB failed) | §2 operating rules | **Fixed in Step W** (baseline migration) |
| R7 | High | Redis `allkeys-lru` in compose could evict sessions and security counters | §5 fail-closed intent | **Fixed in Step W** (`noeviction` + AOF); production requirement in `docs/operations.md` |
| R8 | High | `audit_logs.user_id` FK to `users` makes hard delete impossible; `pseudonymize()` never called | §5, §10.4 | FK **removed in Phase 1**; pseudonymisation in Phase 6 (deletion) |
| R9 | Medium | RBAC catalogue holds product permissions (`payment.*`, `financial.*`) returned by `ValidateSessionCookie` | D7 | Frozen as legacy for D12 compatibility; deprecated; never in OIDC tokens; staff admin via `is_staff_admin` |
| R10 | Medium | Remember-me collapses to 7 d idle; absolute lifetime hard-coded | §5, §7.2 | **Fixed in Phase 3** (session classes) |
| R11 | Medium | GitHub OAuth without PKCE; Google nonce conditional | §5 | **Fixed in Phase 1** |
| R12 | Medium | Outbox: encrypted OTP retained on permanent failure; no lease-ownership check; unescaped templates | §5, §12.1 | **Fixed in Phase 1** |
| R13 | Medium | Non-session Redis stores bypass the breaker (500 instead of degrade); in-memory limiter unbounded | §5 | **Fixed in Phase 1** |
| R14 | Medium | Logger redaction misses several secret-carrying keys | §2 operating rules | **Fixed in Phase 1** |
| R15 | Medium | Legacy shared-domain cookie (`COOKIE_DOMAIN`) remains necessary for existing consumers | D11/§7.3 vs D12 | Keep for the legacy direct-auth API only (flagged, metered, deprecated); hosted flows use `__Host-` cookies |
| R16 | Low | Pre-auth MFA token bound only to the user | §5 | **Fixed in Phase 1** |
| R17 | Low | No notifications for password change/reset, new device, phone change | §10.5 | Phase 6 (full notification set with report codes) |

---

## 4. Migration and transition plan

The user confirmed that no production users exist. The migration history was therefore squashed into a single baseline (`prisma/migrations/20260929000000_baseline`), and dead transitional shims (argon2id OTP rows) were removed. Each later phase adds its own forward migration.

| Phase | Migration(s) | Transition window |
|---|---|---|
| W | `20260929000000_baseline` | none (fresh databases) |
| 1 | `20260929010000_p1_baseline_hardening`: drop `audit_logs.user_id` FK; `email_outbox.lease_id` | none |
| 2 | `20260929020000_p2_identity_legal`: users lifecycle columns (`status`, `credential_reset_required`, `deletion_scheduled_at`, `hard_delete_after`, `is_staff_admin`, `password_requires_second_factor`, `password_changed_at`); `user_recovery_emails`, `legal_documents`, `terms_acceptances` (append-only); `audit_logs.event_type` converted in place to VARCHAR | none |
| 3 | none (Redis-only session model; keys `sess:{sha256}`, `sess_h:{handle}`) | Legacy cookie name/format accepted and re-issued; legacy `session:{id}` records migrated on use (`SESSION_LEGACY_RECORD_MIGRATION`, remove after one absolute lifetime, 30 d) |
| 4 | OAuth client registry, grants, refresh tokens, signing keys | none |
| 5 | `webauthn_credentials`; drop `user_mfa_factors.webauthn_credential` | none |
| 6 | `account_recovery_requests`, `security_reports`, `security_report_codes`, `email_change_history` | none |
| 8 | `email_outbox` → `outbox_events` (kind), `webhook_subscriptions`, `webhook_deliveries` | none |
| 10 | `idempotency_keys`, `kill_switches`, audit `seq`/`prev_hash`/`entry_hash` | none |

The legacy direct-auth HTTP API stays enabled (`LEGACY_DIRECT_AUTH_API_ENABLED=true`) until consumers migrate using the integration guide (§15.1 item 12).

**Regression guard (D12):** `tests/regression/legacy-*.test.ts` pins every legacy HTTP endpoint and gRPC method. It runs unchanged at the end of every phase. The only contract changes allowed are the security fixes listed in §3, and each is recorded in the change log below.

---

## Change log
| Date | Phase | Summary |
|---|---|---|
| 2026-09-29 | W | Workspace repaired (proto path, Docker, compose, lockfile, Prisma client location), baseline migration, test isolation (`aethirax_test`, Redis db 15), leftovers removed |
| 2026-09-29 | 0 | This report; legacy regression suite (53 tests: 40 HTTP, 13 gRPC) |
| 2026-09-30 | 3 | Session v2 (secret/handle split, classes, `__Host-` Lax cookies, device/geo, rotation, legacy record migration), interactions bound to the browser, private Interaction API with the hosted sign-in state machine, shared PasswordAuthenticator/SecondFactorVerifier, legacy API deprecation headers + usage metering + `LEGACY_DIRECT_AUTH_API_ENABLED`. Legacy contract notes: `GET /sessions` now returns public handles and masked IPs; legacy session cookies are browser-session cookies unless "remember me" |
| 2026-09-29 | 2 | Identity/credential model: assurance (acr/amr) domain, second-factor-aware password policy, recovery e-mail, legal documents, provider registry, staff-admin flag, security-notification foundation. Migration drift check added (`bun run db:check-drift`) |
| 2026-09-29 | 1 | Baseline gaps closed (see §2.1). Intentional legacy contract changes: `BatchGetUsers` rejects >100 ids (`INVALID_ARGUMENT`); the legacy MFA step now requires the browser-binding cookie set by `/login`; with mTLS enabled, gRPC scopes are default-deny (configure `GRPC_METHOD_SCOPES_JSON`); all Redis keys are prefixed `aethirax:` |
