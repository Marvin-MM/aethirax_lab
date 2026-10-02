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
| `@aethirax/proto` with legacy + v1 protos | present | `packages/proto` (`auth.proto`, `aethirax/identity/v1/*`) |
| `@aethirax/contracts` (types/Zod only) | present | `packages/contracts` (error codes, Interaction API schemas) |
| `infra/docker` compose (server, postgres, redis, migrate job) | present | `infra/docker/docker-compose.yml` |
| `infra/proxy`, `apps/web` | present | Caddy (`infra/proxy/Caddyfile`), hosted UI (`apps/web`), mock product and mail sink (`apps/mock-client`, test fixture) |
| Bounded contexts under `src/contexts/*` | present | 12 contexts; layering enforced by `import/no-restricted-paths` with the TypeScript resolver; pre-context code moves when substantially changed (D13) |

### 2.1 Phase 1: prior remediation baseline (§5)
| Requirement | Status | Where / gap |
|---|---|---|
| Redis down → session validation fails closed; no JWT fallback; `/health/ready` unhealthy | present | one shared breaker for every Redis adapter (`circuit-breaker-session.store.ts` `withBreaker`, wired in `container.ts`); fails closed with 503 |
| Safe mappers (`toPublicUser`), no Prisma `$use`, no secrets in responses | present | `application/mappers/public-user.mapper.ts`; `GET /sessions` returns public handles and masked IPs (Phase 3, R1) |
| Append-only audit (trigger), no row modification, subject map pseudonymisation, no cascade users→audit | present | UPDATE/DELETE/TRUNCATE triggers; FK-free `audit_logs.user_id`; `pseudonymize()` on hard delete (Phase 6); hash chain (Phase 10) |
| Session rotation after login / OAuth / sensitive changes | present | `SessionService.issue(replaceSecret)` (login, MFA completion, social, hosted sign-in) and `rotateAfterSensitiveChange` (password, e-mail) |
| Idle + absolute lifetimes | present | per session class, atomic sliding refresh capped by the absolute expiry |
| Revoke-all via Redis `user_session_version`; DB copy recovery-only; sorted-set index with pruning | present | `version-recovering-session.store.ts` re-seeds from the DB copy only on a Redis miss; RBAC deactivation/role change bumps the Redis counter; account state cached (`account-state.service.ts`) so Postgres stays off the hot path |
| NIST password policy, HIBP k-anonymity, local blocklist fallback, `password_upgrade_required` | present | NFKC at every verify site (`Password.fromRaw`); `domain/value-objects/password-blocklist.ts` always checked and the outage fallback (`application/shared/breach-check.ts`) |
| OTP: 6-digit, randomInt, HMAC+kid, constant-time, supersede, attempt counter, one-time, row lock | present | `shared/crypto/otp-generator.ts`, `hmac-otp.hasher.ts`, `prisma-verification.repository.ts` |
| Layered rate limiting, progressive backoff, generic responses, dummy hash, stricter in-memory fallback | present | sliding-window Lua limiter (Phase 10) behind the breaker; bounded in-memory fallback; the deprecated legacy signup keeps its 409 deliberately (R5, accepted) |
| Signed double-submit CSRF bound to the session, rotated; Origin/Referer allowlist | present | `csrf.middleware.ts` |
| Pending email/phone change; old email notified | present | e-mail: request + completion notices with revert code (Phase 6); phone: `phone_changed` notice to the account e-mail when a verified number is replaced (`ConfirmPhoneVerificationUseCase`, `phone-change-notice.test.ts`) |
| TOTP + recovery codes; step-up for activation; single pending factor; bound single-use pre-auth token | present | pre-auth token bound to an HttpOnly browser-binding cookie + User-Agent hash (`auth.routes.ts`, `mfa.use-cases.ts`); activation atomically revokes the previous active factor |
| Google ID token (sig, iss, aud, exp, nonce); GitHub verified primary email; OAuth signup requires verified email; no link by email; no provider tokens; exact redirect; one-time state | present | nonce mandatory; GitHub PKCE S256; no offline/consent; provider error bodies no longer logged |
| Resend-only outbox, `SKIP LOCKED`, OTPs cleared after send | present | lease-owned writes (`lease_id`), redaction on every terminal state, HTML-escaped templates |
| gRPC mTLS allowlist, rotatable secret, per-method scopes, deadlines, enriched `ValidateSessionCookie` | present | CN + DNS/URI SAN identities; default-deny scopes validated at startup; graceful shutdown; `BatchGetUsers` capped at 100; service actor audited |
| Pinned deps, frozen lockfile in CI, migrations as a one-off job, trusted proxy, rotatable keys | present | exact pins; `.github/workflows/aethirax-ci.yml` (frozen install, SHA-pinned actions); `migrate` image target; key rings everywhere |
| Log redaction of every secret field | present | deep, case-insensitive key redaction on every record (`infrastructure/observability/redaction.ts`); automated log scan at the gate |

### 2.2 Phase 2: identity and credentials (§6)
| Requirement | Status | Where |
|---|---|---|
| Max 128 after NFKC; 8-char minimum only while TOTP/passkey active; removing the last factor forces a 15-char password | present | `contexts/credential/domain/password-policy.ts`; `users.password_requires_second_factor`; enforced in TOTP disable (`mfa.use-cases.ts`); passkey removal joins in Phase 5 |
| `AuthenticationContext` (`auth_time`, `amr`, `acr`, `last_step_up_at`); AAL1/AAL2 only; email/SMS OTP never a factor; RFC 8176 AMR + `fed` (+ documented `rc`) | present | `contexts/credential/domain/{assurance,authentication-context}.ts`; recorded on every session and step-up; legacy numeric `aal` derived from `acr` |
| Unverified login → `verify_email_required` interaction; generic unauthenticated errors | present | hosted sign-in pauses at `show_verify_email` (`sign-in-flow.ts`); OIDC authorization reuses it (Phase 4); legacy direct login unchanged (D12) |
| Recovery email (`user_recovery_emails`), step-up + verification, primary notified | present | `contexts/identity/application/recovery-email.use-cases.ts`; pending until verified; frozen during Path B via `ISensitiveChangeGuard` (Phase 6) |
| `legal_documents`, `terms_acceptances` (append-only, retained); acceptance at signup; material change interrupts authorization | present | `contexts/legal/*`; hosted signup acceptance and the `show_terms` step (`sign-in-flow.ts`) on the next authorization |
| Social provider registry with kill-switch hook; Apple-ready port | present | `contexts/identity/application/social-provider-registry.ts` |
| Staff administrator flag (not a product role) | present | `users.is_staff_admin`, `staff-admin-bootstrap.ts` (promote-only, audited) |
| Security notification foundation (§10.5 set completed in Phase 6) | present | `contexts/notification/*` (outbox-backed, idempotent, no secrets/action links) |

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
| Cross-site top-level GET to `/oauth/authorize` carries the session cookie | present | cookie attributes (Lax, no Domain) + `phase4-oidc.test.ts` (`Sec-Fetch-Site: cross-site` + `prompt=none` returns a code) |

### 2.4 Phase 4: OIDC provider (§8)
| Requirement | Status | Where |
|---|---|---|
| Library gate with ADR (oidc-provider evaluated, failed grace-window + SSO-session criteria → `jose`; conformance suite is a hard release gate) | present | `docs/adr/0005-oidc-implementation.md` |
| Client registry: clients, ≤2 active keyed-HMAC secrets, exact redirect / post-logout / return-URL tables, `require_dpop`, extensible auth method | present | migration `20260930010000_p4_oidc_provider`, `contexts/oidc/domain/client.ts`, `application/client-registration.service.ts` |
| Discovery (both well-knowns), `/jwks.json` with `Cache-Control: public, max-age` | present | `contexts/oidc/adapters/http/oidc-routes.ts` |
| Authorize: code + query only, PKCE S256 required, state + nonce required, prompt none/login, max_age, acr_values, login_hint, ui_locales, id_token_hint, resource; error page (never a redirect) for unknown client / redirect URI; `iss` response parameter (RFC 9207) | present | `domain/authorization-request.ts`, `application/authorization.service.ts`, `adapters/http/error-page.ts` |
| Implicit first-party grant (no consent screen); "new app authorized" notification on the first grant for a client | present | `AuthorizationService.issueCode` |
| Codes: 256-bit, hashed in Redis, 60 s, GETDEL single use, bound to client/redirect/PKCE/nonce/sid/acr/amr/auth_time/scopes/resource; replay revokes the grant | present | `adapters/persistence/redis-oidc.stores.ts`, `application/token.service.ts` |
| Access tokens RFC 9068 `at+jwt` (ES256, one audience, no tenant claim, ≥5 min); ID tokens with sid/acr/amr/auth_time/nonce/at_hash + scope claims, signed with the client's `id_token_signed_response_alg` (ES256 default; RS256, mandatory to implement per OIDC Core §15.1) | present | `application/token-issuer.ts`, migration `20261002000000_p13_id_token_signing_alg` |
| Refresh: rotation under `FOR UPDATE`, 10 s grace window replays the already-issued successor (encrypted cache), reuse → family + grant revoked, critical audit, user notified, back-channel logout; user status re-checked; lifetimes per client type | present | `PrismaRefreshTokenRepository.rotate`, `TokenService.refresh` |
| Client auth `client_secret_basic` (constant time) or `none`; `client_secret_post`/assertions rejected (post only for conformance-test clients, R23) | present | `application/client-authenticator.ts` |
| Userinfo (GET/POST; header or RFC 6750 form-body token); introspection (owner/audience only; denylist, grant and user status); revocation (refresh → family, access → `jti` denylist) | present | `application/token-query.service.ts`, `adapters/http/oidc-routes.ts` |
| Signing keys: next → active → retiring → retired per algorithm (ES256, RS256), encrypted at rest (KMS-ready port), advisory-locked bootstrap, emergency rotation, retirement job | present | `application/signing-key.service.ts`, `adapters/security/local-key-encryption.ts`, `main.ts` |
| Step-up via `acr_values`/`max_age`: AAL1 session stepped up in place (same `sid`, secret rotated); no factor → `unmet_authentication_requirements` | present | `SignInFlow.reauthenticateExisting`, `SessionService.reauthenticate` |
| RP-initiated logout: exact post-logout match, `id_token_hint` proof or hosted confirmation, initiating-client vs all-apps revocation | present | `application/logout.service.ts`, Interaction API `POST /interactions/:id/logout` |
| Back-channel logout token (`logout+jwt`, no nonce) enqueued in the outbox, encrypted at rest | present (delivery worker: Phase 8) | `application/grant-revocation.service.ts` |
| SSO session revocation (any reason) revokes the grants created under it | present | `infrastructure/wiring/oidc.ts` (session hook) |
| Native clients: loopback port may vary, reverse-domain private-use schemes, public client + PKCE + rotation; nullable `cnf` | present | `domain/client.ts` |
| Dev clients seed (confidential mock web + native loopback) | present | `scripts/seed-dev-clients.ts` (`bun run db:seed:clients`) |
| §8.13 test list | present | `tests/integration/phase4-oidc.test.ts`, `tests/unit/contexts/oidc-domain.test.ts` |

### 2.5 Phase 5: passkeys (§9)
| Requirement | Status | Where |
|---|---|---|
| `@simplewebauthn/server` pinned (13.3.3), verified on Bun | present | `apps/server/package.json` |
| `webauthn_credentials` table (credential ID, COSE key, counter, transports, AAGUID, backup flags, device name, last used, revoked); scaffold removed from `user_mfa_factors` | present | migration `20260930020000_p5_passkeys` |
| RP ID = exact Aethirax host, expected origin = public origin; challenges in Redis (5 min, GETDEL), bound to interaction/session and user | present | `contexts/credential/application/passkey.service.ts`, `adapters/persistence/redis-webauthn-challenge.store.ts` |
| Registration: step-up (or a fresh post-signup session), `residentKey: required`, UV preferred, attestation none, existing credentials excluded | present | account portal `POST /account/passkeys/registration[/options]` |
| Usernameless login (empty `allowCredentials`, conditional-UI capable), generic failures | present | `SignInFlow.passkeyOptions/passkeyLogin`, Interaction API `/passkey/options`, `/login/passkey` |
| Passkey as second factor; step-up with UV required | present | `/mfa/passkey`, portal `/step-up/passkey` |
| UV → AAL2 (`pop`,`mfa`); no UV → AAL1 (`pop`) | present | `credential/domain/assurance.ts` |
| Sign counter recorded; no hard failure; anomaly only when an increasing counter goes backwards | present | `credential/domain/passkey.ts` (`evaluateSignCount`) |
| Passkeys count as second factors (§6.1/6.2); last-factor rule on revoke | present | `PrismaSecondFactorInventory`, `PasskeyService.revoke` |
| Management: list (synced vs device-bound), rename, revoke (step-up); TOTP setup (server-rendered QR) / remove; recovery codes regenerate (step-up, shown once); all audited + notified | present | `contexts/account/adapters/http/account-portal-api.ts`, `mfa.use-cases.ts` |
| Legacy password API cannot downgrade passkey-only accounts | present | `credential/application/legacy-second-factor-guard.ts` (`PASSKEY_SIGN_IN_REQUIRED`) |
| §9.4 tests (software authenticator: UV required vs preferred, wrong origin / RP ID, challenge reuse, counter, enumeration safety) | present | `tests/helpers/soft-authenticator.ts`, `tests/integration/phase5-passkeys.test.ts`, `tests/unit/contexts/passkey-domain.test.ts` |

### 2.6 Phase 6: account lifecycle (§10)
| Requirement | Status | Where |
|---|---|---|
| Path A recovery (6-digit e-mail code reset) | present | `password.use-cases.ts` (unchanged) |
| Path B: `account_recovery_requests`; primary + recovery-address codes; support channel without a recovery address; waiting period (`RECOVERY_WAIT_DAYS` 3–7, default 5); notices at start / halfway / T-24 h to both addresses with 12-digit cancellation codes; auto-cancel on a second-factor sign-in; e-mail / recovery-email / second-factor changes blocked; completion wipes factors and codes, revokes sessions and grants, requires a 15+ password, signs in at AAL1 and prompts enrolment; strict separate rate limits; warning/critical audit | present | `contexts/recovery/application/account-recovery.service.ts`, `recovery-aware-change-guard.ts`, `domain/recovery-request.ts`, Interaction API `/interactions/:id/recovery/*`, `/recovery/cancel` |
| "This wasn't me": 12-digit report code (keyed HMAC + kid, 7 days, single use, rate-limited, grouped) in every notification; lockdown revokes every session and grant, sets `credential_reset_required`, cancels pending e-mail change and recovery, records `security_reports`, critical audit, `user.security_lockdown` | present | `security-code.service.ts`, `security-report.service.ts`, `account-lockdown.service.ts`, Interaction API `/security/report` |
| Next sign-in after a lockdown: e-mail re-verified, new password, second-factor review before anything completes | present | `SignInFlow.credentialResetStep`, `/interactions/:id/password`, `/interactions/:id/factors/review` |
| E-mail change revert window: `email_change_history`, 12-digit revert code to the old address (7 days), revert restores + revokes + forces reset, purge after the window | present | `SecurityReportService.recordEmailChange/revertEmailChange`, Interaction API `/security/email-revert`, maintenance job |
| Deletion: step-up soft delete (+30 d), sessions and grants revoked, `user.deletion_scheduled`; restore via hosted sign-in (credentials + second factor); idempotent hard delete keeping FK-free audit / terms / security reports, subject map pseudonymised, `user.deleted`, address reusable | present | `account-deletion.service.ts`, `prisma-user-lifecycle.repository.ts`, portal `POST /account/delete`, `/interactions/:id/restore` |
| Complete security notification set (§10.5), each with a report code, no secrets, no action links | present | `OutboxSecurityNotifier`, `render-security-notification.ts`, `NewSignInDetector` (new device/country), password/e-mail/sessions/recovery/deletion triggers |
| Product events (`user.security_lockdown`, `user.deletion_scheduled`, `user.deleted`, …) | present | `IProductEventPublisher` → `OutboxProductEventPublisher` (Phase 8 webhook fan-out) |
| §10.6 tests (Path B incl. auto-cancel and blocked changes, lockdown + forced reset, revert, soft/restore/hard delete, one notification per trigger) | present | `tests/integration/phase6-lifecycle.test.ts`, `tests/unit/contexts/recovery-domain.test.ts` |

### 2.7 Phase 7: Account API (§11)
| Requirement | Status | Where |
|---|---|---|
| `/api/account/v1/*`, bearer `at+jwt` only (no cookies, CSRF-exempt), `aud` = `ACCOUNT_API_RESOURCE`, scope per endpoint, grant / denylist / user status checked, per-user and per-client rate limits | present | `contexts/account/adapters/http/account-api.ts` |
| Tokens via RFC 8707 resource indicators, single audience, clients allowlisted (`allowed_resources`) | present | Phase 4 `authorization-request.ts`, `token-issuer.ts` |
| `/me`, `/sessions` (handle, device, coarse location, masked IP, class, acr, `is_current` from `sid`, apps per session), `DELETE /sessions/{handle}` (cascade + back-channel), `POST /sessions/revoke-others`, `/apps` (grouped by client), `DELETE /apps/{client_id}` (refused for the caller), `/security` (no secrets / credential IDs), `/activity` (keyset-paginated, masked IPs) | present | `contexts/account/application/account-api.service.ts` |
| Revocations require `auth_time` ≤ 12 h, else RFC 9470 `insufficient_user_authentication` with `max_age` | present | `account-api.ts` (`REVOCATION_MAX_AUTH_AGE_SECONDS`) |
| No Account API endpoints for sensitive changes; hosted deep links with exact-match `return_to` (`oauth_client_return_urls`) and client branding | present | Interaction API `GET /clients/:client_id/return-target` |
| OpenAPI documentation | present | `docs/openapi/account-api.yaml`; drift test `phase11-openapi.test.ts` |
| §11.5 tests (audience, scope, BOLA for every `{handle}`/`{client_id}`, `is_current`, back-channel on revoke, step-up challenge, no secrets) | present | `tests/integration/phase7-account-api.test.ts` |

### 2.8 Phase 8: events, webhooks and back-channel delivery (§12)
| Requirement | Status | Where |
|---|---|---|
| General event outbox (`email`, `webhook`, `backchannel_logout`) keeping SKIP LOCKED claims, leases, backoff, idempotency keys, redaction | present | `outbox_events` (Phase 4 rename), `contexts/events/adapters/persistence/prisma-webhook.repositories.ts` (`PrismaDeliveryOutbox`) |
| `webhook_subscriptions` (HTTPS URL, event types, status, ≤ 2 encrypted signing secrets with kid) and `webhook_deliveries` (per attempt, no bodies) | present | migration `20260930040000_p8_webhooks` |
| Event types `user.updated`, `user.email_changed`, `user.deletion_scheduled`, `user.deleted`, `user.security_lockdown`, `session.revoked`, `grant.revoked`; minimal envelope; audience = clients with a grant for the user | present | `contexts/events/domain/webhook.ts`, `application/outbox-product-event-publisher.ts` |
| Signature `t=…,kid=…,v1=HMAC(t.body)`, 5-minute tolerance; at-least-once, dedupe on `event_id`, unordered, 24 h retries then dead-letter (audited) | present | `domain/webhook.ts`, `application/delivery-worker.ts`, `docs/webhooks.md` |
| Back-channel logout POST (form-encoded `logout_token`), outcomes recorded, token redacted after delivery, never blocks revocation | present | `DeliveryWorker` |
| SSRF: HTTPS, registration-time validation, send-time DNS resolution with every address vetted and the connection pinned (no rebinding), no redirects, short timeouts, bodies discarded; dev flag refused in production | present | `domain/ip-ranges.ts`, `adapters/http/safe-http-client.ts`, `WEBHOOK_ALLOW_PRIVATE_TARGETS` |
| Subscriptions managed through the Admin API | present | `/api/admin/v1/clients/:client_id/webhooks`, `/webhooks/:id/{rotate-secret,disable}` |
| Events written in the same database transaction as the change | present | `IUnitOfWork` (`contexts/platform/ports/unit-of-work.port.ts`) over an interactive Prisma transaction carried in AsyncLocalStorage (`adapters/outbound/persistence/prisma-unit-of-work.ts`); repositories join it automatically; audit rows are written after commit. Boundaries: grant revocation, session-revocation cascade, lockdown, report, e-mail change and revert, deletion (schedule, restore, hard delete), profile update. Redis session revocation precedes the database unit of work (R19). Tests: `unit-of-work.test.ts` |
| §12.5 tests (signature round trip, retries and dead-letter, racing workers, SSRF, stable `event_id`) | present | `tests/unit/contexts/events-domain.test.ts`, `tests/integration/phase8-events.test.ts` |

### 2.9 Phase 9: service-to-service gRPC (§13)
| Requirement | Status | Where |
|---|---|---|
| Legacy `auth.AuthService` unchanged (incl. `ValidateSessionCookie`, deprecated `ValidateSession`), deprecated in the proto, usage metered per caller | present | `packages/proto/auth.proto`, `grpc-server.ts` (`recordLegacyUsage` in `authorize`), legacy regression suite |
| `aethirax.identity.v1.UserDirectory`: `GetUser`, `BatchGetUsers` (≤ 100), `GetUserByEmail` (restricted, verified users only, audited); public profile fields and status only | present | `packages/proto/aethirax/identity/v1/*.proto`, `adapters/inbound/grpc/identity-v1.ts` |
| `TokenService`: `Introspect` (HTTP semantics for the client mapped to the mTLS identity), `RevokeUserGrants` (restricted, caller's own client only, back-channel logout) | present | `identity-v1.ts`, `GRPC_CALLER_CLIENTS_JSON` |
| Same hardening on every v1 method: secret + mTLS allowlist + default-deny scopes (fully-qualified names), server-enforced max deadline, size limits, `idempotency-key` on mutations, structured errors (`aethirax-error-code`) | present | `identity-v1.ts`, `contexts/platform/application/cache-idempotency.store.ts` |
| No credential-verification RPCs | present | — |
| §13.3 tests (scope enforcement per method, legacy regression, `GetUserByEmail` hides unverified users) | present | `tests/integration/phase9-grpc-v1.test.ts`, `tests/regression/legacy-grpc.test.ts` |

### 2.10 Phase 10: platform hardening (§14)
| Requirement | Status | Where |
|---|---|---|
| Adaptive Turnstile (risk-triggered, `elevated_threat` challenges everything), siteverify breaker, never fails open (stricter limits instead) | present | `contexts/platform/application/bot-protection.service.ts`, `adapters/turnstile-verifier.ts` |
| Sliding-window limiter (atomic Lua) with layered keys and bounded in-memory fallback; classes for token, introspection, Account API, Interaction API, recovery | present | `adapters/outbound/cache/redis-cache.ts` (`RedisRateLimiter`), `RATE_LIMIT_*` |
| `Idempotency-Key` on HTTP mutations (same key + different body → 409) and gRPC mutations | present | `idempotency_keys`, `contexts/platform/application/idempotent.ts` |
| Audit hash chain (`seq`, `prev_hash`, `entry_hash`, advisory-locked trigger), daily verification + Admin API trigger, critical alert on a break | present | migration `20260930060000_p10_audit_hash_chain`, `contexts/audit/application/audit-chain-verifier.ts` |
| Kill switches (table + ~5 s Redis cache) for every §14.5 key incl. `client:<id>` and the legacy API; toggles audited; Interaction API reports availability | present | `contexts/platform/application/kill-switch.service.ts` |
| Admin API v1 (§14.6 list; staff flag, admin-class AAL2 session, CSRF + Origin, step-up for destructive actions, IP allowlist, no impersonation) | present | `contexts/admin/adapters/http/admin-api.ts` |
| OpenTelemetry traces (HTTP, gRPC, Redis, Prisma, outbox) with priority sampling and an attribute allowlist; security metrics and alerts | present | `infrastructure/observability/*`, `docs/alerts.md` |
| Backend security headers (HSTS, nosniff, Referrer-Policy, `frame-ancestors 'none'` on HTML) | present | `phase10-headers.test.ts` |
| Load test with Argon2 tuning recorded; §14.8 targets | present | `load/*`, `docs/performance.md`: sign-in p99 345 ms, `/oauth/token` p99 121 ms at 388/s, gRPC p99 15 / 29 ms; OTP hand-off measured on staging (no Resend sandbox locally) |
| CI: typecheck, lint, unit, integration, migration drift, log scan, gitleaks, semgrep, OSV, Trivy, SBOM | present | `.github/workflows/aethirax-ci.yml` (repository root) |

### 2.11 Phase 11: documentation (§15)
| Requirement | Status | Where |
|---|---|---|
| Integration guide (14 sections) | present | `docs/integration-guide.md` |
| ADRs for D1, D5, D6, D11 and the OIDC library | present | `docs/adr/0001`–`0005` |
| Threat model (STRIDE per trust boundary) | present | `docs/threat-model.md` |
| Playbooks (signing key, Redis loss, DB leak, refresh theft, recovery abuse, social outage, Resend outage) | present | `docs/playbooks/*` |
| Operations (routing, Redis HA, backups and drills, retention per table, key rotation, CI gates, PCI, DPPA 2019) | present | `docs/operations.md`; retention enforced by `infrastructure/jobs/retention.job.ts` (`phase11-retention.test.ts`) |
| OpenAPI for every public HTTP API | present | `docs/openapi/{oidc,account-api,admin-api,legacy}.yaml`; `phase11-openapi.test.ts` fails on any undocumented or phantom route |
| Server README, including Path B's deliberate security trade-off | present | `apps/server/README.md` |

### 2.12 Phase 12: hosted UI (§17)
| Requirement | Status | Where |
|---|---|---|
| React Router v7 framework mode (SSR), TypeScript strict; runtime decision recorded | present | `apps/web`; ADR 0006 (Bun, React pinned to 19.2.x, Web Streams `entry.server`) |
| Conform with the `@aethirax/contracts` schemas; Tailwind 4 static stylesheet; Radix-based primitives verified under the CSP | present | `app/lib/use-step-form.ts`, `app/app.css`, `app/components/ui/*`. Radix Slot and Label only: primitives that inject inline styles (Checkbox, Dialog) are replaced by native elements |
| `@simplewebauthn/browser` (sign-in, autofill, second factor, step-up, registration) | present | `app/components/passkey.tsx` |
| i18next with server-side locale negotiation (`ui_locales`, Accept-Language), every string externalised, English | present | `app/lib/i18n.ts`, `app/locales/en.ts`; a unit test fails on any missing key |
| lucide-react; server-rendered QR (shown as an image, never injected HTML) | present | `routes/account/security.tsx` |
| Turnstile only when the server requires a challenge (the only third-party script) | present | `components/turnstile.tsx`; CSP allows it only on those responses |
| Interaction API on a private listener: internal secret, forwarded cookies, trusted client IP / UA, `Set-Cookie` relayed unchanged; the web app holds no secrets, tokens or credentials | present | `app/lib/api.server.ts`, `server.ts` (trusted-proxy XFF); unit test: no server code in the client bundle |
| Interaction API covers every §17.3 flow, including social sign-in, account linking, password reset and the portal operations | present | `interaction-api.ts`, `account-portal-api.ts`; `phase12-backend.test.ts` |
| CSP: per-request nonce, no unsafe-inline/eval, object-src/base-uri none, frame-ancestors none, form-action self, connect-src self (+ Turnstile), Trusted Types enforced; HSTS, nosniff, Referrer-Policy, Permissions-Policy (publickey-credentials self); Origin check on actions | present | `app/lib/security-headers.server.ts`, `server.ts`; E2E guard fails on any CSP or Trusted Types violation |
| No secrets in client bundles; browser-visible configuration allowlisted | present | `publicConfig()`; ESLint forbids importing server code |
| Routes of §17.5 (sign-in steps, recovery, security codes, logout, account portal with inline step-up and deep links) | present | `app/routes.ts` |
| WCAG 2.2 AA: labels, error summaries linked to fields, visible focus, `autocomplete` tokens, single `one-time-code` input, paste allowed, reduced motion, focus on navigation | present | `components/ui/*`, `components/navigation-focus.tsx`; axe on every page in E2E |
| Every page works without JavaScript (passkeys and Turnstile excepted, with clear alternatives) | present | E2E `no-js` project; Continue page for cross-origin exits after POST (CSP `form-action`) |
| Client branding (name, logo from allowlisted HTTPS origins, colours with guaranteed AA contrast) | present | `app/lib/branding.ts` (nonce'd CSS variables) |
| Generic, non-enumerating failure copy | present | `app/lib/errors.ts` |
| Reverse proxy on one origin; Interaction API never routed; compose runs proxy, server, web, Postgres, Redis and the mock client | present | `infra/proxy/Caddyfile`, `infra/docker/docker-compose.yml` (smoke-tested end to end) |

### 2.13 Phase 13: end-to-end verification and conformance (§18)
| Requirement | Status | Where |
|---|---|---|
| Playwright through the proxy with the mock client: signup → verify → login → token → Account API sessions → revoke | present | `e2e/core.spec.ts` |
| MFA enrolment and challenge; passkey registration and usernameless login (virtual authenticator); step-up via `acr_values` | present | `e2e/mfa.spec.ts`, `e2e/passkeys.spec.ts` |
| RP-initiated logout; back-channel logout received by the mock client | present | `e2e/core.spec.ts` (logout token verified by the mock with `jose`, matched by `sid`) |
| Path B with time travel; "this wasn't me"; deletion and restore; terms change | present | `e2e/lifecycle.spec.ts`, `e2e/terms.spec.ts` |
| Core flows in JavaScript and no-JavaScript projects | present | `playwright.config.ts` (`chromium`, `no-js`) |
| axe on every route, zero serious/critical violations | present | `expectAccessible` in every flow plus `e2e/a11y.spec.ts` |
| OpenID Foundation conformance suite (Basic OP, Config OP) run locally; results recorded | present: 0 failures; 4 expected warnings, 4 expected skips, 4 screenshot reviews, each with its reason | `infra/conformance/run.sh` (fails on any unexpected finding), `docs/conformance/README.md`, `docs/conformance/results.json` |

### 2.14 Configuration (§20)
Every server key in §20 is in the Zod schema (`infrastructure/config/env.ts`), `.env.example` and `.env.test`. Invalid values stop the boot, and production refuses `WEBHOOK_ALLOW_PRIVATE_TARGETS` and `OIDC_CONFORMANCE_CLIENT_IDS`. Keys added after the backend gate:
- `RESEND_API_URL` (https in production; the E2E mail sink overrides it)
- `OIDC_CONFORMANCE_CLIENT_IDS` (conformance runs only, R23)

The web keys (`PUBLIC_ORIGIN`, `SERVER_INTERNAL_URL`, `INTERNAL_API_SECRET`, `TURNSTILE_SITE_KEY`, `DEFAULT_LOCALE`, `LOGO_ORIGINS`, `TRUSTED_PROXY_CIDRS`) belong to `apps/web` and are validated by its own schema (`app/lib/config.server.ts`). Compose takes the shared Interaction API secret from `AETHIRAX_INTERNAL_API_SECRET`.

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
| R17 | Low | No notifications for password change/reset, new device, phone change | §10.5 | **Fixed in Phase 6** (full notification set with report codes; phone change stays on the legacy API) |
| R18 | Medium | OIDC implemented on `jose` rather than a certified library | §8.1 | ADR 0005; OpenID conformance Basic OP and Config OP plans pass with 0 failures (`docs/conformance/`) and are a release gate. RP-initiated and back-channel logout are covered by integration and E2E tests; their OIDF plans need a test-only registration path (open) |
| R20 | Low | Product events and back-channel rows are enqueued right after the state change rather than inside one database transaction (repositories are not unit-of-work aware) | §12.1 | **Fixed after the backend gate**: ambient unit of work; the change, its outbox rows and notices commit together, audit after commit |
| R21 | Medium | `/oauth/token` p99 782 ms and legacy `ValidateSessionCookie` p99 182 ms on the developer workstation (targets 150 ms / 100 ms) | §14.8 | **Fixed after the backend gate**: single-statement rotation and a client-registration cache (`/oauth/token` p99 121 ms at 388/s); gRPC re-measured on an idle machine (29 ms). The staging re-run stays a release gate |
| R22 | Low | React is pinned to 19.2.x: Bun 1.3.13 cannot load React 19.3's production server bundles | §17.1 | ADR 0006; re-test on every Bun or React upgrade; Node 22 LTS fallback verified |
| R23 | Low | The OpenID conformance plans assume OIDC Core's optional PKCE and nonce and `client_secret_post`; the Aethirax profile requires PKCE and nonce and only `client_secret_basic` (§8.4) | §18 vs §8.4 | Conformance clients only, listed in `OIDC_CONFORMANCE_CLIENT_IDS` (refused in production; discovery advertises `client_secret_post` only while it is set); deviations recorded in `docs/conformance/` |
| R19 | Low | If the grant cascade fails after a session was revoked (database outage), grants survive the session | §8.7 | Failure is logged and recorded as a critical audit event for follow-up; the grants still die on refresh-token reuse, user-status checks and explicit revocation |

---

## 4. Migration and transition plan

The user confirmed that no production users exist. The migration history was therefore squashed into a single baseline (`prisma/migrations/20260929000000_baseline`), and dead transitional shims (argon2id OTP rows) were removed. Each later phase adds its own forward migration.

| Phase | Migration(s) | Transition window |
|---|---|---|
| W | `20260929000000_baseline` | none (fresh databases) |
| 1 | `20260929010000_p1_baseline_hardening`: drop `audit_logs.user_id` FK; `email_outbox.lease_id` | none |
| 2 | `20260929020000_p2_identity_legal`: users lifecycle columns (`status`, `credential_reset_required`, `deletion_scheduled_at`, `hard_delete_after`, `is_staff_admin`, `password_requires_second_factor`, `password_changed_at`); `user_recovery_emails`, `legal_documents`, `terms_acceptances` (append-only); `audit_logs.event_type` converted in place to VARCHAR | none |
| 3 | none (Redis-only session model; keys `sess:{sha256}`, `sess_h:{handle}`) | Legacy cookie name/format accepted and re-issued; legacy `session:{id}` records migrated on use (`SESSION_LEGACY_RECORD_MIGRATION`, remove after one absolute lifetime, 30 d) |
| 4 | `20260930010000_p4_oidc_provider`: OAuth client registry, grants, refresh tokens, signing keys; `email_outbox` renamed in place to `outbox_events` (`kind`, `event_id`, `dead_letter`) | none |
| 5 | `20260930020000_p5_passkeys`: `webauthn_credentials`; drop `user_mfa_factors.webauthn_credential` and the `webauthn` factor type (scaffold rows, which could never hold a usable credential, are deleted first) | none |
| 6 | `20260930030000_p6_account_lifecycle`: `security_codes` (report / recovery-cancel), `security_reports` (FK-free), `account_recovery_requests`, `email_change_history`, `user_known_devices`; verification types for credential reset and Path B | none |
| 8 | `webhook_subscriptions`, `webhook_deliveries` (the outbox was generalised in Phase 4) | none |
| 10 | `20260930050000_p10_idempotency_keys`, `20260930060000_p10_audit_hash_chain` (backfills the chain for existing rows), `20260930070000_p10_kill_switches` | none |
| 11 | none (retention job deletes expired rows only) | none |

The legacy direct-auth HTTP API stays enabled (`LEGACY_DIRECT_AUTH_API_ENABLED=true`) until consumers migrate using the integration guide (§15.1 item 12).

**Regression guard (D12):** `tests/regression/legacy-*.test.ts` pins every legacy HTTP endpoint and gRPC method. It runs unchanged at the end of every phase. The only contract changes allowed are the security fixes listed in §3, and each is recorded in the change log below.

---

## Change log
| Date | Phase | Summary |
|---|---|---|
| 2026-10-02 | 13 | End-to-end suite (Playwright with and without JavaScript, virtual WebAuthn, axe, CSP/Trusted Types guard) wired into CI. OpenID conformance harness (`infra/conformance`): Basic OP and Config OP plans pass with 0 failures. Fixes the run surfaced: RS256 ID tokens (per-client `id_token_signed_response_alg`, one key lifecycle per algorithm; Admin API key endpoints now return `kids` / `new_kids`); userinfo accepts the RFC 6750 form-body token; `given_name` / `family_name` claims; unsupported scope values are ignored instead of rejected (OIDC Core §3.1.2.1); the web server rebuilds requests on `PUBLIC_ORIGIN` behind a TLS proxy. Conformance-only relaxations (R23). No legacy contract changes |
| 2026-10-02 | 12 | Hosted UI (`apps/web`, ADR 0006): every §17.5 route, strict CSP with nonces and Trusted Types, no-JS forms with the Continue page, branding, i18n, WCAG 2.2 AA. Caddy proxy, mock client and mail sink, compose services for web, proxy, seed and mock client. Backend support (Phase 12a): social sign-in and account linking inside interactions, hosted password reset, account portal API. No legacy contract changes |
| 2026-10-01 | R21 | Single-statement refresh rotation (client binding and user status checked in the statement) and a 10 s client-registration cache; `/oauth/token` p99 782 → 121 ms |
| 2026-10-01 | R20 | Unit of work: a change, its outbox rows and its notices commit together; audit writes after commit; serialization-failure retries. OTP and recovery-code consumption moved from Serializable to row locks |
| 2026-09-29 | W | Workspace repaired (proto path, Docker, compose, lockfile, Prisma client location), baseline migration, test isolation (`aethirax_test`, Redis db 15), leftovers removed |
| 2026-09-29 | 0 | This report; legacy regression suite (53 tests: 40 HTTP, 13 gRPC) |
| 2026-10-01 | 11 | Documentation: integration guide, ADRs 0001–0004, threat model, seven playbooks, operations, OpenAPI for OIDC / Account / Admin / legacy APIs (with a route drift test), server README. Data retention job for outbox, deliveries, refresh tokens, revoked grants, known devices, delivery events, closed recovery requests and reviewed reports. `phone_changed` security notification when a verified phone number is replaced. No legacy contract changes (the phone notice is an additional e-mail) |
| 2026-10-01 | 10 | Platform hardening: sliding-window limiter, `Idempotency-Key`, security headers, audit hash chain, kill switches, adaptive Turnstile, Admin API v1, OpenTelemetry tracing and security metrics, k6 load kit and performance record, CI workflow, automated log scan. ESLint layering rules are now actually enforced (the TypeScript import resolver was missing, so `import/no-restricted-paths` never matched); two violations it surfaced were fixed. Routine refresh rotations are no longer audited (the rotation table records them; reuse and grace replays still are). Legacy contract notes: rate-limit windows slide instead of resetting on fixed boundaries; mutations honour `Idempotency-Key`; the legacy direct-auth endpoints return `503 FEATURE_DISABLED` while the `legacy_direct_auth_api` kill switch is engaged |
| 2026-09-30 | 9 | gRPC `aethirax.identity.v1` (UserDirectory, TokenService) on the existing server with the same gate, max deadlines, idempotency keys and structured errors; legacy AuthService deprecated in the proto and metered per caller. No legacy contract changes |
| 2026-09-30 | 8 | Signed webhooks (subscriptions with rotating encrypted secrets, fan-out to clients with a grant for the user), delivery worker for webhooks and back-channel logout (leases, backoff, 24 h dead-letter, per-attempt records), SSRF-safe outbound client (send-time DNS vetting with pinned connections), `user.updated` / `session.revoked` / `grant.revoked` events, back-channel URI validation at client registration, `docs/webhooks.md`. No legacy contract changes |
| 2026-09-30 | 7 | Account API (`/api/account/v1`): profile, sessions with apps and `is_current`, session / app revocation with back-channel cascade, security overview, activity feed; RFC 9470 challenge for stale `auth_time`; per-user and per-client limits; hosted deep-link `return_to` validation. No legacy contract changes |
| 2026-09-30 | 6 | Account lifecycle: report codes in every security notification, "this wasn't me" lockdown with forced credential reset (e-mail re-verification, new password, factor review), e-mail change revert window, Path B recovery with scheduler (notices, readiness, expiry) and change freeze, soft/restore/hard deletion, new-device notices, lifecycle maintenance job. Legacy contract notes: the e-mail-change notice to the old address is now a security notification (masked new address, report code); legacy login/social login return `403 ACCOUNT_DELETION_SCHEDULED` for accounts scheduled for deletion; TOTP / recovery-code / e-mail changes return `409 ACCOUNT_RECOVERY_PENDING` during a Path B wait |
| 2026-09-30 | 5 | Passkeys: registration, usernameless login, second factor, UV step-up, counter policy, management in the account portal (`/internal/interaction/v1/account/*`: security view, step-up, passkeys, TOTP with server-rendered QR, recovery codes). TOTP added/removed and recovery-code regeneration now send security notifications. Legacy contract note: a passkey-only account gets `403 PASSKEY_SIGN_IN_REQUIRED` from the legacy password login, legacy social login and legacy step-up (it could otherwise be downgraded to password-only); disabling TOTP keeps recovery codes while passkeys remain |
| 2026-09-30 | 4 | OIDC provider on `jose` (ADR 0005): discovery, JWKS, authorize, token (code + refresh rotation/grace/reuse), userinfo, introspection, revocation, RP-initiated logout with hosted confirmation, back-channel logout tokens via the generalised outbox, signing-key lifecycle, client registration + dev seed. SSO session revocation now cascades to OIDC grants. A same-user re-authentication (step-up, prompt=login, max_age) keeps the session handle and rotates the cookie secret. No legacy contract changes |
| 2026-09-30 | 3 | Session v2 (secret/handle split, classes, `__Host-` Lax cookies, device/geo, rotation, legacy record migration), interactions bound to the browser, private Interaction API with the hosted sign-in state machine, shared PasswordAuthenticator/SecondFactorVerifier, legacy API deprecation headers + usage metering + `LEGACY_DIRECT_AUTH_API_ENABLED`. Legacy contract notes: `GET /sessions` now returns public handles and masked IPs; legacy session cookies are browser-session cookies unless "remember me" |
| 2026-09-29 | 2 | Identity/credential model: assurance (acr/amr) domain, second-factor-aware password policy, recovery e-mail, legal documents, provider registry, staff-admin flag, security-notification foundation. Migration drift check added (`bun run db:check-drift`) |
| 2026-09-29 | 1 | Baseline gaps closed (see §2.1). Intentional legacy contract changes: `BatchGetUsers` rejects >100 ids (`INVALID_ARGUMENT`); the legacy MFA step now requires the browser-binding cookie set by `/login`; with mTLS enabled, gRPC scopes are default-deny (configure `GRPC_METHOD_SCOPES_JSON`); all Redis keys are prefixed `aethirax:` |
