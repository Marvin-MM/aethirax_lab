# Operating Aethirax

This page is for the engineers who deploy and run Aethirax: routing, Redis, backups, data retention, key rotation, CI gates and compliance notes. For incidents, see [playbooks/](playbooks/). For alerts, see [alerts.md](alerts.md). For sizing, see [performance.md](performance.md).

## Listeners and routing

One server process opens three listeners, and the hosted web app (`apps/web`) runs as a separate process:

| Listener | Env | Default | Exposure |
|---|---|---|---|
| Public HTTP: OIDC endpoints, Account API, Admin API, legacy `/api/v1` | `PORT` | 5000 | Behind the reverse proxy on the public origin (`PUBLIC_ORIGIN`) |
| Interaction API (`/internal/interaction/v1`) | `INTERNAL_API_PORT` | 5001 | **Private network only.** Only the hosted web app may reach it. Never route it through the proxy. |
| gRPC (`auth.AuthService`, `aethirax.identity.v1.*`) | `GRPC_PORT` | 50051 | Service network only, with mTLS |
| Hosted web app (sign-in and account pages) | web `PORT` | 3000 | Behind the reverse proxy only. It reaches the server's Interaction API at `SERVER_INTERNAL_URL` with `INTERNAL_API_SECRET`. |

The public origin is shared by the server and the hosted web app (ADR 0002). The reverse proxy routes by path:

| Path | Upstream |
|---|---|
| `/oauth/*`, `/.well-known/*`, `/jwks.json` | server |
| `/api/account/v1/*`, `/api/admin/v1/*` | server |
| `/api/v1/*` (legacy, deprecated) | server |
| `/health/*` | server (internal health checks only; do not publish) |
| everything else (`/login`, `/account/*`, recovery pages, assets) | hosted web app |

Proxy requirements:

- Terminate TLS. Set `X-Forwarded-For` / `X-Forwarded-Proto`, and list the proxy addresses in `TRUSTED_PROXY_CIDRS` (server and web). Forwarded headers from any other source are ignored.
- Strip `X-Aethirax-Client-Ip` and `X-Aethirax-User-Agent` from client requests (the reference `infra/proxy/Caddyfile` does). Only the web app sets them, on its private connection to the Interaction API.
- The web app rebuilds each request on its `PUBLIC_ORIGIN`, so it must equal the origin browsers use, scheme included; otherwise form posts fail React Router's Origin check.
- Never strip or rewrite `Cookie` or `Set-Cookie`. The `__Host-` cookies require `Secure`, `Path=/` and no `Domain`.
- Buffering limits must be at least the server's body limits. Strip `Server` and other version headers.
- **Port exposure check (release gate):** from outside the private network, `INTERNAL_API_PORT` and `GRPC_PORT` must refuse connections.

## Redis

Redis holds SSO sessions, interactions, authorization codes, WebAuthn challenges, the access-token denylist, rate-limit windows, kill-switch caches and the refresh grace cache. Losing it signs everyone out, so treat it as primary state, not a cache.

- **High availability is required in production:** a replica with automatic failover (Sentinel or a managed equivalent). A single node is acceptable only in development.
- `maxmemory-policy noeviction` is **mandatory**. An evicted session key silently signs a user out, and an evicted denylist entry silently un-revokes a token. With `noeviction`, Redis rejects writes when full, and the server fails closed with 503.
- Enable persistence with `appendonly yes` (AOF, `everysec`).
- Alert on memory at 80 % of `maxmemory` and on `evicted_keys` > 0.
- All keys live under the `aethirax:` prefix. The Redis instance may be shared, but a dedicated instance is recommended.
- See the [session-store loss playbook](playbooks/session-store-loss.md).

## PostgreSQL, backups and restore drills

- Run migrations as a one-off job before rolling out a release: `prisma migrate deploy`, or the image's `migrate` target. The server never migrates on start.
- **Backups:** continuous WAL archiving (point-in-time recovery) plus a daily base backup. Encrypt backups at rest, store them in a separate account or project, and keep them for 35 days.
- **Restore drill, quarterly:**
  1. Restore the latest base backup and replay WAL to a chosen time, in an isolated environment.
  2. Run `prisma migrate status`. It must report no pending or drifted migrations.
  3. Run audit chain verification (`AuditChainVerifier`, or Admin API `POST /api/admin/v1/audit/verify-chain` against the restored instance). It must report the chain intact.
  4. Record the restore time against the RTO (4 h) and the data loss against the RPO (5 min).
- Restoring a backup rolls back revocations: a session or grant revoked after the backup point becomes valid again.
  - After any production restore, run Admin API `POST /api/admin/v1/signing-keys/emergency-rotate`. That revokes every grant.
  - Bump the session version for affected users. When in doubt, flush the `aethirax:sess:*` keys.
- Database roles:
  - The application role needs DML only.
  - Only the migration role may change triggers.
  - Nobody routinely holds a role that can disable the audit triggers.

## Retention per table

The `RetentionJob` (`apps/server/src/infrastructure/jobs/retention.job.ts`, daily) and the jobs named below enforce these rules. When you change a window, change the code and this table together.

| Table | Contents | Retention | Enforced by |
|---|---|---|---|
| `users` | Identity, e-mail, name, phone, status | While the account exists; hard-deleted 30 days after a deletion request | lifecycle maintenance (`AccountDeletionService.hardDeleteDue`) |
| `oauth_accounts`, `user_mfa_factors`, `user_recovery_codes`, `webauthn_credentials`, `user_recovery_emails` | Credentials and linked identities | Until removed by the user, or until hard delete | user actions; hard delete (cascade) |
| `user_known_devices` | Device fingerprint hashes | 365 days after last seen, or hard delete | `RetentionJob` |
| `email_verifications`, `phone_verifications` | Hashed OTPs | Deleted after expiry | `OtpCleanupJob` |
| `security_codes` | Hashed report, revert and cancel codes | 24 h after expiry or use | lifecycle maintenance |
| `email_change_history` | Previous and new e-mail | Until the 7-day revert window closes | lifecycle maintenance |
| `account_recovery_requests` | Path B requests | 365 days after the request, once closed; hard delete removes them earlier | `RetentionJob` |
| `security_reports` | "This wasn't me" reports, IP | 730 days after the report once reviewed; open reports are kept | `RetentionJob` |
| `oauth_grants` | User↔client grants | While active; 90 days after revocation; hard delete | `RetentionJob` |
| `oauth_refresh_tokens` | Hashed refresh tokens | 30 days past idle or absolute expiry; with their grant | `RetentionJob` |
| `outbox_events` | E-mail, webhook and back-channel jobs | 30 days once terminal. Encrypted payloads are redacted as soon as a row reaches a terminal state. | `RetentionJob`; worker redaction |
| `webhook_deliveries` | Per-attempt delivery records (no bodies) | 30 days | `RetentionJob` |
| `email_delivery_events` | Resend delivery webhooks | 90 days | `RetentionJob` |
| `idempotency_keys` | Request hashes and stored responses | 24 h | lifecycle timer (`purgeExpired`) |
| `audit_logs` | Security audit trail, including IP and UA | **Kept for the life of the service.** Append-only and hash-chained; UPDATE, DELETE and TRUNCATE are rejected by triggers. `user_id` has no foreign key and survives hard delete. | database triggers |
| `audit_subject_map` | `user_id` → e-mail mapping for audit display | Pseudonymised on hard delete; `ip_last_seen` cleared after `AUDIT_IP_RETENTION_DAYS` (90) | hard delete; `AuditIpMaskJob` |
| `terms_acceptances` | Legal acceptance proof | Kept for legal proof after deletion (no foreign key) | append-only trigger |
| `legal_documents`, `oauth_clients` and their URI and secret tables, `webhook_subscriptions` and their secrets, `signing_keys`, `kill_switches`, `roles`, `permissions`, `role_permissions` | Configuration, no user data | Until removed by an administrator | — |

Redis data expires through TTLs: sessions per class, interactions 15 min, codes 60 s, challenges 5 min, denylist entries until the token expires, and the grace cache 10 s.

Audit archival (moving old chain segments to WORM storage and anchoring the head hash externally) is deferred. Until it exists, `audit_logs` grows without bound. Plan for about 1 KB per row.

## Key rotation schedule

| Key | Env / location | Schedule | How |
|---|---|---|---|
| Token signing keys (one ES256 and one RS256 key; RS256 signs ID and logout tokens only for clients registered with `id_token_signed_response_alg = RS256`) | `signing_keys` table | Every 90 days, plus emergency rotation | Admin API: `POST /api/admin/v1/signing-keys/stage` (stages a key per algorithm), wait at least `JWKS_CACHE_MAX_AGE` (1 h), then `POST …/promote`. The old key retires automatically after `SIGNING_KEY_RETIRE_MARGIN_SECONDS` past the longest token TTL. Emergency: `POST …/emergency-rotate`. See the [playbook](playbooks/signing-key-compromise.md). |
| Signing-key KEK | `SIGNING_KEY_ENCRYPTION_KEY(_RING)` | Yearly | Add the new KEK to the ring as current, then stage and promote a signing key. Remove the old KEK once no stored key uses it. |
| Client secrets | `oauth_client_secrets` | Yearly per client, or on suspicion | Admin API `POST /api/admin/v1/clients/:client_id/secrets/rotate`. Two active secrets overlap until the product switches over. Each server process caches client registrations for 10 s, so a new secret, a disabled client or edited redirect URIs reach every replica within 10 s. For an immediate stop, engage the `client:<client_id>` kill switch. |
| Webhook signing secrets | `webhook_subscription_secrets` | Yearly per subscription | Admin API `POST /api/admin/v1/webhooks/:id/rotate-secret`. The two-secret overlap lets the receiver accept either `kid`. |
| HMAC and encryption keys | `*_KEY_RING`: `CLIENT_SECRET_HMAC`, `OTP_HMAC`, `RECOVERY_CODE_HMAC`, `REPORT_CODE_HMAC`, `ENCRYPTION_KEY` / `TOTP_ENCRYPTION`, `OUTBOX_PAYLOAD`, `WEBHOOK_SECRET`, `COOKIE`, `CSRF` | Yearly | Add a new current key to the JSON ring and keep the old one for verification and decryption. Remove the old key once its data has expired. Data with a short lifetime (OTPs, CSRF, cookies) needs only one lifetime; encrypted TOTP secrets and webhook secrets need re-encryption first. |
| Internal API secret | `INTERNAL_API_SECRET` / `INTERNAL_API_KEY_RING` | Every 90 days | Ring overlap. The web app switches, then the old key is removed. |
| gRPC service secret and mTLS certificates | `SERVICE_SECRET(_KEY_RING)`, `GRPC_TLS_*` | Secret every 90 days; certificates before expiry (automate) | Ring overlap. Certificate identities stay in `GRPC_ALLOWED_CALLER_IDENTITIES`. |
| Third-party credentials | `RESEND_API_KEY`, `RESEND_WEBHOOK_SECRET`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_SECRET`, `TURNSTILE_SECRET_KEY` | Yearly, or on staff change | Rotate in the provider console, then redeploy. |

Store every secret in the platform's secret manager, never in images or the repository. CI runs gitleaks on every push.

## CI security gates

`.github/workflows/aethirax-ci.yml` runs on every change under `aethirax/`. Every third-party action is pinned by commit SHA. A merge requires all jobs to be green.

| Job | Gates |
|---|---|
| `static` | Frozen-lockfile install, typecheck, ESLint (including the layering rules), unit tests (server and web), Argon2id latency budget |
| `integration` | Integration and legacy regression suites against PostgreSQL 16 and Redis 7, migration drift check, **log scan** (no registered test secret, JWT or session secret in any captured log line) |
| `e2e` | Playwright against the full stack behind the proxy: every core flow with JavaScript on and off, virtual WebAuthn passkeys, axe (WCAG 2.2 AA) on every page, and a guard that fails on any CSP or Trusted Types violation |
| `security` | gitleaks (secrets, full history), semgrep (SAST: TypeScript, Node.js, secrets, JWT rules), OSV-Scanner (dependency vulnerabilities from `bun.lock`) |
| `image` | Runtime image builds (server and web), Trivy (fails on fixable HIGH and CRITICAL), Syft SPDX SBOM uploaded as an artifact |

The load suite (`apps/server/load/`) is a manual release gate on staging hardware (see performance.md). The OpenID conformance run (`infra/conformance/run.sh`, results in [conformance/](conformance/README.md)) is a release gate for any change to the OIDC endpoints, token contents or discovery; it needs Docker and about five minutes.

## PCI DSS scope

Aethirax stores, processes and transmits **no payment card data**. No PAN, cardholder name tied to a card, expiry date or security code ever passes through it. Products that take payments do so in their own PCI scope. Aethirax only authenticates their users. The legacy RBAC catalogue contains permission *names* such as `payment.*`. These are labels, not cardholder data.

Products in PCI scope that rely on Aethirax for authentication should require `acr_values=urn:aethirax:acr:aal2` (MFA) for staff and cardholder-data access (PCI DSS 4.0 requirement 8.4), and keep their own sessions within the lifetimes they require.

## Uganda Data Protection and Privacy Act 2019

This summarises engineering obligations. It is not legal advice; the data protection officer owns compliance.

- **Registration:** the operating entity registers with the Personal Data Protection Office (PDPO) as a data collector and processor.
- **Purpose and minimisation:** Aethirax collects only what authentication needs: e-mail, optional name and phone, device and IP data for security. Products receive claims according to scope, and nothing else.
- **Retention:** personal data is kept no longer than needed (see the retention table). Hard delete runs 30 days after a deletion request. Security audit records are kept for the security of the service, with the subject pseudonymised after deletion.
- **Data subject rights:** access and correction through the account portal and Account API; deletion through `/account/delete`. Export requests are handled by support from the Admin API's user view until self-service export exists.
- **Security safeguards:** see threat-model.md: encryption at rest for secrets, hashing for credentials, TLS everywhere, audit trail.
- **Breach notification:** the Act requires notifying the PDPO immediately on a breach involving personal data, and notifying affected data subjects. The playbooks name the trigger points. The incident lead owns the notification.
- **Cross-border transfer:** hosting outside Uganda, and the processors involved (Resend for e-mail, Cloudflare for Turnstile, and any cloud provider), require adequate protection under section 19. Record each processor and its safeguards in the data processing register.
