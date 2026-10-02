# Aethirax threat model

This is for security reviewers and the engineers who change Aethirax. It applies STRIDE to each trust boundary: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. Each entry lists the threat, the controls in place, and any residual risk.

## Assets

- **Credentials:** password hashes (Argon2id), TOTP secrets (AES-GCM), passkey public keys, recovery-code hashes.
- **Session secrets:** 256-bit; only SHA-256 is stored.
- **Tokens:** authorization codes (hashed, 60 s); refresh tokens (hashed); access tokens (ES256 JWTs) and ID tokens (ES256, or RS256 per client).
- **Keys:** signing keys (encrypted under a KEK); client-secret, report-code and OTP HMAC keys; the internal API secret; webhook signing secrets (encrypted).
- **Personal data:** e-mail, name, IP addresses and device data.
- **The audit trail:** tamper-evident hash chain.

## Trust boundaries

```
Browser ──(1)── Hosted web app ──(2)── Aethirax server ──(5)── Redis / PostgreSQL / Resend / Turnstile
   │                                        │   │
   └──────────────(3)── OIDC endpoints ─────┘   └──(4)── Product services (gRPC)
Products' servers ──(3)── token / introspection / Account API / back-channel / webhooks
```

## (1) Browser ↔ hosted web app (same origin, behind the proxy)

| STRIDE | Threat | Controls | Residual |
|---|---|---|---|
| S | Phishing look-alike pages | Passkeys are origin-bound (RP ID = the exact host). Codes are never links. Notifications contain no action links. | Users can still type passwords into fakes; passkeys and AAL2 reduce the impact. |
| S | Session fixation | 256-bit secrets generated server-side. The secret rotates on sign-in, step-up and sensitive changes. `__Host-` prefix, so no `Domain` and no injection from subdomains. | — |
| T | CSRF on hosted forms | Per-interaction CSRF token, SameSite=Lax (ADR 0004), Origin checks, and the interaction bound to the browser by the `__Host-aethirax_interaction` cookie hash. | — |
| T | Clickjacking | `frame-ancestors 'none'`, `X-Frame-Options: DENY`. | — |
| I | XSS stealing secrets | Session, admin and interaction cookies are `HttpOnly`. No tokens in the browser. Strict CSP on every page: a per-request nonce with `strict-dynamic`, no inline handlers, `require-trusted-types-for 'script'` with a single `aethirax` policy, `object-src 'none'`, `base-uri 'none'`. The end-to-end suite fails on any CSP or Trusted Types violation. | A third-party script the server enables (Turnstile) runs with the page's privileges; it is loaded only when the server asks for a challenge. |
| T | Form posts to another origin, open redirects | `form-action 'self'`. Every redirect that leaves the origin after a POST goes through a Continue page whose target comes from the server (a registered redirect URI or return URL), never from a query parameter. | — |
| T | Request smuggled past the router's Origin check behind the TLS proxy | The web server rebuilds each request on `PUBLIC_ORIGIN` before React Router's action Origin check, and trusts `X-Forwarded-For` only from `TRUSTED_PROXY_CIDRS`. | — |
| I | Account enumeration | Generic errors. Enumeration-safe hosted signup and recovery start. Usernameless passkey ceremony. Constant-time dummy hashing for unknown users. | The deprecated legacy signup still answers 409 for existing addresses (R5; rate-limited). It closes when `LEGACY_DIRECT_AUTH_API_ENABLED=false`. Timing analysed for password login only. |
| D | Credential stuffing and bots | Layered sliding-window limits (IP, account, IP+account). Progressive backoff. Adaptive Turnstile that never fails open. `elevated_threat` switch. | Large botnets can still consume capacity; alert on `login_failures` by ASN. |
| E | Stepping up with someone else's factor | Factors are verified against the interaction's subject. The admin flow requires AAL2 and the staff flag. | — |

## (2) Web app ↔ server Interaction API (private listener)

| STRIDE | Threat | Controls | Residual |
|---|---|---|---|
| S | Calling the Interaction API directly from the internet | Separate port, never routed by the proxy. Bearer internal secret (key ring, constant-time) and optional mTLS. | Network misconfiguration; see operations (port exposure check). |
| S | Forged client IP or user agent (to dodge limits or forge audit) | Trusted headers honoured only after internal-secret authentication. | A compromised web app can forge them. |
| T | Interaction injection (a victim completing an attacker's interaction) | Interaction ID plus binding-cookie hash; a mismatch is rejected identically to "not found". | — |
| R | Disputed sign-ins | Audit events with request ID, IP, UA, `acr`/`amr`, session handle; hash-chained. | — |
| I | Secrets in Interaction API responses | Responses carry steps only. TOTP secrets and recovery codes are shown once, on explicit setup. | — |
| E | A compromised web app escalating | The web app holds no credentials, DB access or keys; all decisions are made server-side (ADR 0003). | It could phish users rendered through it; treat its supply chain as sensitive. |

## (3) Products ↔ OIDC endpoints, Account API, events

| STRIDE | Threat | Controls | Residual |
|---|---|---|---|
| S | Client impersonation at the token endpoint | `client_secret_basic` with keyed HMAC and constant-time comparison; `client_secret_post` and assertions refused; PKCE for every client. | Leaked client secrets: rotate through the Admin API. |
| S | Open redirect or code theft through redirect URIs | Exact matching (loopback port only for native). Unknown client or URI → error page, never a redirect. `iss` response parameter (mix-up defence). | — |
| T | Authorization code replay | Single use (GETDEL). Replay revokes the grant and its tokens. Bound to client, redirect URI, PKCE and nonce. | — |
| T | Refresh-token theft | Rotation under a row lock. Reuse outside the 10 s grace window revokes the family and grant, raises a critical alert, notifies the user and sends back-channel logout. | A thief who uses the token before the victim does wins until the victim's reuse is detected. |
| T | Forged tokens | ES256 (RS256 for ID and logout tokens of clients that register it) via `jose`; verification pins the algorithm (access tokens ES256 only), `typ` checked (`at+jwt`, `logout+jwt`). Keys encrypted at rest, rotated with overlap; emergency rotation revokes everything. | KEK compromise; KMS integration is the planned mitigation. |
| R | A product denying an action | Account API actions are audited with the calling `client_id`. | — |
| I | Token leakage to other clients | Introspection reveals details only to the owning client or audience. Single-audience tokens. Account API BOLA tests on every parameter. | — |
| I | SSRF via webhook or back-channel URLs | HTTPS only, validated at registration, DNS-resolved at send time with every address vetted and the connection pinned. No redirects, short timeouts, bodies discarded. | — |
| D | Token endpoint abuse | Per-IP and per-client sliding limits. `client:<id>` kill switch. | — |
| E | Account API used for sensitive changes | There are none: deep links only (D14). Revocations need `auth_time` within 12 h (RFC 9470). | — |

## (4) Product services ↔ gRPC

| STRIDE | Threat | Controls | Residual |
|---|---|---|---|
| S | Unauthorised callers | mTLS CN/SAN allowlist plus shared secret. Default-deny per-method scopes. | Without mTLS configured, the shared secret is the only gate (logged as a warning in production). |
| T | Duplicate side effects on retry | `idempotency-key` required on mutations, stored in `idempotency_keys`. | — |
| I | User enumeration via `GetUserByEmail` | Restricted scope, verified users only (unknown and unverified look the same), audited. | — |
| D | Expensive calls | Server-enforced deadlines, message size limits, batch cap of 100. | — |
| E | A service signing users out of other products | `RevokeUserGrants` is limited to the caller's own client. There are no credential RPCs. | — |

## (5) Server ↔ Redis, PostgreSQL, Resend, Turnstile

| STRIDE | Threat | Controls | Residual |
|---|---|---|---|
| T | Database tampering with history | Audit rows are append-only (UPDATE, DELETE and TRUNCATE triggers) and hash-chained, with daily verification and a critical alert on any break. | A DBA with trigger privileges can rewrite and re-chain the history; external anchoring is deferred. |
| I | Database leak | Argon2id hashes, HMAC-hashed codes and secrets, AES-GCM for TOTP and signing keys (separate KEKs), SHA-256 session secrets. See the credential database leak playbook. | Personal data (e-mail, names) is plaintext. |
| I | Redis leak | Only SHA-256 of session secrets, hashed codes, and encrypted grace responses. | Interaction state reveals in-progress sign-ins. |
| D | Redis loss or eviction | `noeviction` plus AOF required. The breaker fails closed with 503, never open. See the session-store loss playbook. | Everyone is signed out on Redis data loss. |
| D | Resend outage | Transactional outbox with retries. OTPs expire. Security notifications queue. | Users cannot receive codes during the outage. |
| D / S | Turnstile outage | Circuit breaker; a stricter limit applies instead of a pass. | Degraded sign-up throughput. |
| R | Lost evidence | Audit IDs and request IDs in logs; critical events also logged with an alert marker. | — |
