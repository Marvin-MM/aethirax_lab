# Aethirax server

`@aethirax/server` is the backend of Aethirax, the first-party authentication service and OpenID Connect Provider. It owns identities, credentials, SSO sessions and the account lifecycle. Products integrate through standard OIDC, the Account API, signed events and gRPC.

| Read this | For |
|---|---|
| [docs/integration-guide.md](../../docs/integration-guide.md) | Integrating a product |
| [docs/openapi/](../../docs/openapi/) | HTTP API reference (OIDC, Account API, Admin API, legacy) |
| [docs/operations.md](../../docs/operations.md) | Deploying and running it: routing, Redis, backups, retention, key rotation |
| [docs/threat-model.md](../../docs/threat-model.md), [docs/playbooks/](../../docs/playbooks/) | Security model and incident response |
| [docs/alerts.md](../../docs/alerts.md), [docs/performance.md](../../docs/performance.md) | Alerting and sizing |
| [docs/adr/](../../docs/adr/) | Architecture decisions |
| [docs/remediation/gap-report.md](../../docs/remediation/gap-report.md) | Requirement status and change log |

## What it provides

- **OpenID Connect Provider** (ADR 0005, built on `jose`):
  - Authorization Code + PKCE (S256 only), discovery, JWKS (ES256, plus RS256 for ID tokens of clients that register it; staged rotation per algorithm), token, userinfo, introspection, revocation.
  - Refresh-token rotation with a 10 s grace window and reuse detection.
  - RP-initiated and back-channel logout.
  - Nothing else: no implicit grant, dynamic registration or front-channel logout.
- **Sign-in:**
  - Passwords (Argon2id, NFKC, breach check with a local fallback).
  - Passkeys (WebAuthn, discoverable, user verification for AAL2).
  - TOTP and recovery codes.
  - Google and GitHub.
  - Assurance follows NIST 800-63B: `acr` = `urn:aethirax:acr:aal1|aal2`, `amr` per RFC 8176.
- **SSO sessions:**
  - The cookie carries a 256-bit secret, stored only as a SHA-256 hash.
  - Separate public handles; classes `standard`, `remembered` and `admin`.
  - `__Host-` cookies with SameSite=Lax (ADR 0004); revoke-all via a session version.
- **Account lifecycle:**
  - E-mail verification, recovery e-mail, terms acceptance.
  - "This wasn't me" lockdown, e-mail change revert.
  - Path B recovery (see below), soft and hard deletion.
  - Security notifications.
- **Account API** (`/api/account/v1`): bearer-only. A product can read the user's profile, sessions, apps, security overview and activity, and can revoke sessions and apps.
- **Events:**
  - Signed webhooks (`user.*`, `session.revoked`, `grant.revoked`) and back-channel logout, delivered from a transactional outbox through an SSRF-safe client.
- **gRPC:**
  - `aethirax.identity.v1` (`UserDirectory`, `TokenService`), with mTLS, default-deny scopes and deadlines.
  - The legacy `auth.AuthService`.
- **Platform:**
  - Sliding-window rate limits, adaptive Turnstile, `Idempotency-Key`.
  - Kill switches, a hash-chained append-only audit log.
  - Admin API (`/api/admin/v1`), OpenTelemetry traces and security metrics.
- **Legacy** (decision D12): the pre-OIDC `/api/v1` HTTP API and `auth.AuthService` keep working unchanged.
  - They are deprecated (`Deprecation` and `Link` headers) and metered.
  - The direct sign-in endpoints can be retired with `LEGACY_DIRECT_AUTH_API_ENABLED=false`.

## Account recovery (Path B) weakens security by design

Path B lets a user who lost **every** second factor and **every** recovery code regain their account with control of their e-mail addresses alone. It exists so that nobody is locked out permanently, and it deliberately lowers the bar an attacker must clear. The mitigations are:

- a waiting period (`RECOVERY_WAIT_DAYS`, default 5, range 3–7) before the request can complete;
- notifications to the primary **and** recovery addresses at the start, halfway, and 24 hours before completion, each with a 12-digit cancellation code;
- automatic cancellation as soon as the user signs in successfully with a second factor;
- a freeze on e-mail, recovery-email and second-factor changes while a request is pending;
- strict, separate rate limits, and `warning`/`critical` audit events for every step.

Completion removes every second factor, signs out every session and app, and requires a new password of at least 15 characters. Accounts without a recovery address go to a support channel instead. There, a staff administrator must record how identity was verified before approving the request (Admin API). See also the [recovery-flow abuse playbook](../../docs/playbooks/recovery-flow-abuse.md).

## Listeners

| Listener | Env (default) | Serves |
|---|---|---|
| Public HTTP | `PORT` (5000) | OIDC endpoints, `/api/account/v1`, `/api/admin/v1`, legacy `/api/v1`, `/health/*` |
| Interaction API | `INTERNAL_API_PORT` (5001) | `/internal/interaction/v1`, used only by the hosted web app. **Private network only.** |
| gRPC | `GRPC_PORT` (50051) | `auth.AuthService` (legacy), `aethirax.identity.v1.*` |

## Running locally

Prerequisites: Bun 1.3.13, PostgreSQL 16 and Redis 7 (or Docker).

```sh
# From aethirax/
bun install
cp apps/server/.env.example apps/server/.env
```

Fill in the secrets in `.env`. Each one has a comment in `.env.example`. Generate the random values with:

```sh
openssl rand -hex 32   # COOKIE_SECRET, CSRF_SIGNING_KEY, ENCRYPTION_KEY, OTP_HMAC_SECRET,
                       # RECOVERY_CODE_HMAC_SECRET, REPORT_CODE_HMAC_SECRET, CLIENT_SECRET_HMAC_KEY,
                       # SIGNING_KEY_ENCRYPTION_KEY, INTERNAL_API_SECRET, SERVICE_SECRET, …
```

Start the infrastructure, then migrate and run:

```sh
# Option A: the whole stack in Docker (Postgres, Redis, migrate job, server)
docker compose -f infra/docker/docker-compose.yml up -d --build

# Option B: infrastructure in Docker, server on the host
bun run --filter @aethirax/server docker:up:infra
cd apps/server
bun run db:generate        # Prisma client into src/generated/prisma
bun run db:migrate         # one-off; the server never migrates on start
bun run db:seed:clients    # development OIDC clients (refuses production)
bun run dev
```

Check the server is up: `curl localhost:5000/health/ready` and `curl localhost:5000/.well-known/openid-configuration`.

Configuration is validated with Zod at startup (`src/infrastructure/config/env.ts`), and invalid values stop the boot. Production refuses development-only settings such as `WEBHOOK_ALLOW_PRIVATE_TARGETS`.

## Scripts

| Script | Does |
|---|---|
| `dev` / `build` / `start` | Hot-reloading dev server / bundle / run the bundle |
| `typecheck`, `lint` | `tsc --noEmit`; ESLint, including the layering rules |
| `test:unit` | Unit tests (no I/O) |
| `test:integration` | Resets **`aethirax_test`** and Redis db 15, then runs the integration and legacy regression suites. Other targets are refused. |
| `test:scan-logs` | Fails if a secret registered during the integration run appears in any captured log line |
| `db:migrate`, `db:migrate:dev`, `db:generate`, `db:check-drift`, `db:reset` | Prisma operations; `db:check-drift` compares the schema with the migrations |
| `db:seed:clients` | Development OIDC clients |
| `bench:argon2` | Argon2id latency budget (CI gate) |
| `docker:*` | Compose stack in `infra/docker` |

Load tests live in `load/` and are documented in docs/performance.md.

## Code layout

```
src/
├── contexts/<context>/{domain,application,ports,adapters}
│     identity, credential, session, oidc, account, recovery, legal,
│     notification, events, audit, admin, platform
├── domain/, application/, ports/, adapters/   pre-context code; moves into a context when substantially changed
├── infrastructure/
│   ├── config/env.ts        Zod-validated configuration
│   ├── container.ts         manual constructor injection
│   ├── wiring/              per-context wiring (oidc, lifecycle, events)
│   ├── jobs/                OTP cleanup, audit IP masking, data retention, e-mail outbox worker
│   ├── observability/       OpenTelemetry tracing and security metrics
│   └── circuit-breaker/     Redis breaker (fails closed)
├── server.ts                public and internal Elysia apps
└── main.ts                  boot, schedulers, graceful shutdown
```

Rules (ESLint enforces the first one):

- `domain`, `application` and `ports` never import adapters or infrastructure.
- Every Redis key goes through the shared key builder, under the `aethirax:` prefix.
- Sensitive operations write an audit event in the same transaction as the change.
- Outbound side effects go through the outbox.
- Never log secrets, codes, tokens, cookies or password material. Extend the logger's redaction list for every new sensitive field.
- The legacy regression suite (`tests/regression`) must stay green.

## Failure behaviour

- **Redis unavailable:** session validation fails closed with 503 `AUTH_SESSION_STORE_UNAVAILABLE`. There is no fallback authentication path. Rate limiters fall back to a bounded in-memory limiter.
- **Breach-check service down:** passwords are checked against the local blocklist, and the event is audited.
- **Turnstile down:** stricter rate limits apply. The challenge never fails open.
- **E-mail provider down:** the outbox retries with backoff; nothing is lost.

## Security notes

- **OTPs** (6 digits) are HMAC-SHA256 hashed, single-use and expire after 10 minutes, with attempt caps that survive re-sends.
- **Report, revert and cancel codes** (12 digits) are HMAC-hashed with a key ring and expire after 7 days.
- **TOTP secrets** are AES-256-GCM encrypted.
- **Recovery codes** carry at least 128 bits of entropy and are HMAC-hashed.
- **Client secrets** are keyed-HMAC hashed, with two active secrets during rotation.
- **Signing keys** are encrypted under a KEK behind a KMS-ready port.
- **Audit rows** are append-only (triggers reject UPDATE, DELETE and TRUNCATE) and hash-chained, with daily verification.

All keys can be rotated through JSON key rings (see the key rotation schedule in docs/operations.md).

## CI

`.github/workflows/aethirax-ci.yml` (at the repository root) runs typecheck, lint, unit tests, integration and regression tests, the migration drift check, the log scan, gitleaks, semgrep, OSV-Scanner, Trivy and a Syft SBOM. See docs/operations.md.
