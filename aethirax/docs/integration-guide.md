# Aethirax integration guide

This guide is for engineers who build a product, app or service that signs users in with Aethirax. It covers everything you need to integrate: concepts, client types, step-by-step flows, events, migration from the legacy API, errors, and a security checklist.

Throughout, `https://auth.example.com` stands for your Aethirax issuer. Discover every endpoint from `https://auth.example.com/.well-known/openid-configuration`; do not hard-code paths.

---

## 1. Concepts

**Issuer.** Aethirax is a standards-compliant OpenID Connect Provider. Its issuer URL appears as the `iss` claim in every token, and it publishes signing keys at `/jwks.json`.

**Client.** Your product's registration with Aethirax: a `client_id`, its redirect URIs, allowed scopes and resources, token lifetimes, and branding. Web products are *confidential* clients with a secret. Native apps are *public* clients and use PKCE only.

**Grant.** The record that a user signed in to your client. It is created on the first authorization, refresh tokens hang off it, and it ends when the user (or Aethirax) revokes it. Revoking a grant triggers back-channel logout for your client.

**SSO session vs product session.** Aethirax keeps one SSO session per browser on its own origin. Your product keeps its own session, created after a successful code exchange. They are independent:
- Your session can outlive the Aethirax session, unless you react to back-channel logout.
- Signing in to a second product reuses the Aethirax SSO session with no password prompt.

**`sub` is stable.** The `sub` claim is the user's permanent identifier. It is identical across every product and never reused. Key your user records on `sub`, never on e-mail: e-mail addresses change.

**Assurance: `acr`, `amr`, `auth_time`.**
- `acr` is `urn:aethirax:acr:aal1` or `urn:aethirax:acr:aal2`.
  - **AAL2** means a phishing-resistant passkey with user verification, or a password or social sign-in plus a second factor (TOTP, passkey or recovery code).
  - E-mail and SMS codes are **never** authentication factors.
- `amr` lists the methods used (RFC 8176): `pwd`, `otp`, `pop` (passkey), `mfa`, plus `fed` (social sign-in) and `rc` (recovery code).
- `auth_time` is when the user last proved their identity with a primary method.

**Why products never handle credentials.** Passwords, one-time codes, passkeys and recovery happen only on Aethirax's hosted pages. Your product never sees them, so a compromised product cannot leak credentials. Sensitive changes (password, e-mail, second factors, deletion) are done on Aethirax pages that you deep-link to (section 7).

---

## 2. Choosing a client type

| You are building | Client type | Pattern |
|---|---|---|
| A web product (any framework) | Confidential (`client_secret_basic`) | **Backend-for-Frontend (BFF)**: your server runs the code flow and keeps tokens; the browser only gets your own session cookie. No tokens in browser JavaScript, ever. |
| An iOS / Android / desktop app | Public (`none`) + PKCE | RFC 8252: system browser, claimed HTTPS redirect (or loopback on desktop), secure token storage. |
| A backend service that looks users up or needs introspection | gRPC `aethirax.identity.v1` with mTLS | Service-to-service (section 11). No user sign-in. |

Browser-only single-page apps without a backend are not supported. Put a small BFF in front.

---

## 3. Registering a client

Clients are registered by Aethirax administrators. Send them:
- **Redirect URIs.** Exact URLs, HTTPS only for web, matched character for character. Native apps may use `http://127.0.0.1/<path>` (any port) or a private-use scheme in reverse-domain form (`com.example.app:/callback`).
- **Post-logout redirect URIs**, also exact.
- **Return URLs** that Aethirax's hosted account pages may send users back to (section 7).
- **Back-channel logout URI**, HTTPS (section 6).
- **Webhook URL** and the event types you want (section 8).
- **Scopes:** `openid` always, plus `profile`, `email`, `offline_access` (needed for refresh tokens), and Account API scopes if you need them. At authorization, scope values your client is not allowed (or that Aethirax does not offer) are ignored, not rejected (OIDC Core §3.1.2.1). Always read the granted `scope` in the token response.
- **Resources:** the Account API identifier, if you will call the Account API.
- **Branding:** display name, logo URL (HTTPS), primary and accent colours.
- **Token lifetimes**, if the defaults don't fit:
  - access tokens: 15 min default, 5 min minimum;
  - refresh tokens, confidential clients: 7 days idle, 30 days absolute;
  - refresh tokens, native clients: 30 days idle, 90 days absolute.

You receive a `client_id` and, for confidential clients, a `client_secret` that is shown once. Store it in your secret manager. Secrets can be rotated with two active at a time, so you can roll over without downtime.

---

## 4. Web product (BFF), step by step

### 4.1 Start sign-in

On "Sign in", your server:
1. Generates `state` (random, at least 128 bits), `nonce` (random), and a PKCE `code_verifier` (43–128 characters). It computes `code_challenge = BASE64URL(SHA256(code_verifier))`.
2. Stores all three in a short-lived, server-side pre-login record keyed by a cookie: `HttpOnly; Secure; SameSite=Lax`, 10 minutes.
3. Redirects the browser to:

```
GET https://auth.example.com/oauth/authorize
  ?response_type=code
  &client_id=YOUR_CLIENT_ID
  &redirect_uri=https%3A%2F%2Fproduct.example%2Fauth%2Fcallback
  &scope=openid%20profile%20email%20offline_access
  &state=…&nonce=…
  &code_challenge=…&code_challenge_method=S256
```

Optional parameters:
- `prompt=none` (silent check) or `prompt=login` (force re-authentication);
- `max_age`, `acr_values` (section 5), `login_hint`, `ui_locales`;
- `id_token_hint`;
- `resource` (section 7).

PKCE (S256) is required for every client. `plain` is rejected.

### 4.2 Handle the callback

Aethirax redirects to your `redirect_uri` with `code`, `state` and `iss`. Then:
1. Check that `state` matches your pre-login record, and delete the record (single use).
2. Check that `iss` equals your configured issuer (RFC 9207: mix-up defence).
3. If `error` is present instead of `code`, handle it (section 13).
4. Exchange the code within 60 seconds. Codes are single use; a reused code revokes everything issued from it.

```
POST https://auth.example.com/oauth/token
Authorization: Basic base64(urlencode(client_id) ":" urlencode(client_secret))
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=…&redirect_uri=…&code_verifier=…
```

Send the client secret **only** with HTTP Basic authentication. `client_secret_post` is rejected.

### 4.3 Validate the ID token

Use a maintained JOSE/OIDC library. Check:
- the signature against the JWKS (section 4.7 explains caching), with `alg` equal to your client's registered `id_token_signed_response_alg`: ES256 by default, RS256 if your library cannot verify ES256 (ask for it at registration). Never accept `none` or an algorithm you did not register;
- `iss` equals the issuer exactly;
- `aud` equals your `client_id`;
- `exp` is in the future and `iat` is not in the future, allowing ±60 s clock skew;
- `nonce` equals the value you stored;
- `acr` and `auth_time`, if you require AAL2 or recent sign-in (section 5).

Keep `sid` (the Aethirax session ID) alongside your session. Back-channel logout uses it (section 6).

### 4.4 Create your product session

- Look up or create the user by `sub` (section 9).
- Issue your own session cookie: `HttpOnly; Secure; SameSite=Lax; Path=/`, with the `__Host-` prefix if your product uses a single origin.
- Recommended lifetimes: 8–12 h idle and 7 days absolute for typical products. For financial-grade products, 15 min idle, 12 h absolute, and step-up (section 5) before sensitive actions.
- Rotate your session ID on sign-in.

### 4.5 Store tokens server-side only

Keep the access, refresh and ID tokens in your server-side session store, encrypted at rest, never in the browser. Your browser-facing API authenticates with your session cookie.

### 4.6 Refresh tokens

```
POST /oauth/token   (Basic auth)
grant_type=refresh_token&refresh_token=…
```

- **Every refresh returns a new refresh token.** Store it and discard the old one.
- If two requests present the same token within 10 seconds (parallel tabs, retries), both receive the **same** successor. You don't need to serialise refreshes perfectly, but you must keep the newest one.
- Presenting an already-used token after that window counts as **theft**. The whole token family and the grant are revoked, the user is notified, and you receive `invalid_grant` plus a back-channel logout. End the local session and send the user through sign-in again.
- `invalid_grant` on refresh can also mean the user was deleted or locked down, or must reset their password. Always handle it by signing the user out locally.

### 4.7 Validating access tokens in your internal APIs

Access tokens are JWTs (RFC 9068). Validate:
- the header `typ` is `at+jwt` and `alg` is `ES256`;
- `iss` is the issuer;
- `aud` is **your** audience: your `client_id`, or the custom audience configured for you;
- `exp`, with ±60 s skew;
- `scope` covers the operation.

JWKS caching:
- Cache `/jwks.json` according to its `Cache-Control` (default 1 h).
- When a token's `kid` is not in your cache, refetch the JWKS once, rate-limited, before rejecting the token. Keys rotate with an overlap: a new key is published before use, and an old key stays published until every token it signed has expired.

For high-risk operations where a 15-minute token is too long, use **introspection** (`POST /oauth/introspect`, Basic auth). It also checks revocation, grant status and user status, and returns `{"active": false}` for tokens that are not yours.

### 4.8 Revocation

On sign-out, revoke the refresh token (`POST /oauth/revoke`, `token_type_hint=refresh_token`), then call RP-initiated logout (section 6).

---

## 5. Step-up

To require AAL2 or a recent sign-in, start a new authorization:
- `acr_values=urn:aethirax:acr:aal2` requires a second factor or a UV passkey. `acr_values=urn:aethirax:acr:aal1 urn:aethirax:acr:aal2` accepts either.
- `max_age=300` requires a primary authentication within the last 5 minutes. `auth_time` in the new ID token tells you when it happened.

If the SSO session is already AAL1, the user only completes the missing factor. The session keeps its `sid`, and your existing grants are unaffected.

Always check `acr` and `auth_time` in the returned ID token. Do not assume the request was honoured.

`unmet_authentication_requirements` means the account has no second factor, so AAL2 cannot be reached. Tell the user to add one through the hosted security page (deep link, section 7), then retry. Never fall back silently to AAL1.

**Resource servers (RFC 9470).** When an API needs stronger or fresher authentication than the presented token carries, respond:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication",
  error_description="A more recent authentication is required", acr_values="urn:aethirax:acr:aal2", max_age="300"
```

Your BFF then runs the step-up authorization above. The Aethirax Account API itself uses this challenge for revocations when `auth_time` is older than 12 hours.

---

## 6. Logout

### RP-initiated logout

```
GET https://auth.example.com/oauth/end_session
  ?id_token_hint=<the user's ID token>
  &post_logout_redirect_uri=https%3A%2F%2Fproduct.example%2Fsigned-out
  &state=…
```

- `post_logout_redirect_uri` must exactly match a registered value. Otherwise Aethirax shows an error page and does not redirect.
- With a valid `id_token_hint` for the browser's current session, Aethirax ends the session immediately. Without one, the user confirms on a hosted page and may choose "sign out of all apps".
- Ending the session revokes **your** client's grants under it. "All apps" revokes every grant under the session.

### Back-channel logout endpoint

Implement an HTTPS endpoint (your registered `backchannel_logout_uri`) that accepts `POST application/x-www-form-urlencoded` with `logout_token=<JWT>`.

Validate the logout token:
- the signature against the JWKS, `alg` your registered `id_token_signed_response_alg` (ES256 by default), and header `typ` `logout+jwt`;
- `iss` is the issuer and `aud` is your `client_id`;
- `iat` is recent (within a few minutes);
- `events` contains `http://schemas.openid.net/event/backchannel-logout`;
- `nonce` is **absent**;
- `sid` and/or `sub` are present;
- `jti` has not been seen before. Remember it until the token expires, so replays are rejected.

Then end every local session with that `sid` (or, without `sid`, every session of `sub`), and respond `200` quickly.

Handle it idempotently: deliveries are retried, so the same `jti` may arrive twice. Treat it as already done.

Aethirax sends logout tokens whenever a grant for your client ends:
- sign-out or sign-out-everywhere;
- session revoked from any product's account page;
- refresh-token reuse;
- "this wasn't me";
- account deletion;
- administrator action or key compromise.

---

## 7. Account features in your product

### Account API tokens

Request the Account API as a **resource** (RFC 8707) with Account API scopes:

```
/oauth/authorize?…&scope=openid account:sessions.read account:sessions.revoke
  &resource=https%3A%2F%2Fauth.example.com%2Fapi%2Faccount%2Fv1
```

The access token from that code (or from a later refresh that passes the same `resource`) has `aud` equal to the Account API identifier. Tokens are single-audience: use a separate token for your own APIs. Your client must be allowlisted for that resource.

| Scope | Endpoint |
|---|---|
| `account:profile.read` | `GET /api/account/v1/me` |
| `account:sessions.read` | `GET /api/account/v1/sessions`: device, coarse location, masked IP, `is_current` (from your token's `sid`), and the apps under each session |
| `account:sessions.revoke` | `DELETE /api/account/v1/sessions/{handle}`, `POST /api/account/v1/sessions/revoke-others` |
| `account:apps.read` | `GET /api/account/v1/apps` |
| `account:apps.revoke` | `DELETE /api/account/v1/apps/{client_id}` (refused for your own client: sign out instead) |
| `account:security.read` | `GET /api/account/v1/security`: overview only, never secrets |
| `account:activity.read` | `GET /api/account/v1/activity?limit=&cursor=` |

- Call these from your server with `Authorization: Bearer <token>`. Responses are `Cache-Control: no-store`. Limits apply per user and per client (HTTP 429 with `Retry-After`).
- Revocations need `auth_time` within 12 hours, otherwise you get the RFC 9470 challenge (section 5).
- Revoking a session ends its grants and sends back-channel logout to every app under it, including yours if it is the current session.

### Sensitive changes: deep links only

The Account API has no endpoints for password, e-mail, second factors, passkeys, recovery e-mail or deletion. Link to the hosted pages instead:

```
https://auth.example.com/account/security?client_id=YOUR_CLIENT_ID&return_to=https%3A%2F%2Fproduct.example%2Fsettings
```

Pages: `/account/security`, `/account/profile`, `/account/sessions`, `/account/apps`, `/account/delete`.
- `return_to` must exactly match one of your registered return URLs. Otherwise it is ignored and the user returns to the Aethirax account home.
- Your branding is shown when `client_id` is present.

---

## 8. Events (webhooks)

Aethirax POSTs signed JSON events to your webhook URL for users who hold, or held, a grant for your client.

| Event | Recommended reaction |
|---|---|
| `user.updated` | Refresh cached profile fields (re-read `/me` or userinfo). |
| `user.email_changed` | Update the cached e-mail. Do not re-key the user: `sub` is unchanged. |
| `user.deletion_scheduled` | Mark the account pending deletion; stop marketing mail. |
| `user.deleted` | Delete or anonymise the user's data according to your retention rules. |
| `user.security_lockdown` | **Drop all local sessions and tokens for that `sub` immediately.** |
| `session.revoked` | End local sessions whose `sid` matches `data.sid`. |
| `grant.revoked` | Your grant ended. Discard stored tokens for that user and session. |

Verification and the full delivery contract are in [`docs/webhooks.md`](webhooks.md). In short:
- Verify `Aethirax-Signature: t=…,kid=…,v1=…` (HMAC-SHA256 over `t + "." + raw body`).
- Reject `t` more than 5 minutes off your clock.
- Delivery is at-least-once: deduplicate on `event_id`.
- Ordering is not guaranteed.

---

## 9. User linking in products

- Store `sub` as the foreign key for the Aethirax identity. Do not key on e-mail.
- **Invitations:** store the invite against an e-mail address. When someone signs in with that address **and `email_verified` is `true`**, bind the invite to their `sub` and delete it. Never bind on an unverified e-mail.
- Display names and e-mail are profile data that changes; refresh them from tokens, userinfo or `user.updated` events.

---

## 10. Native apps

- Use the **system browser**: ASWebAuthenticationSession on iOS and macOS, Android Custom Tabs, the default browser on desktop. **Embedded webviews are forbidden.** Aethirax pages send `frame-ancestors 'none'`, and webviews defeat SSO and phishing resistance.
- Prefer **claimed HTTPS redirects** (Universal Links / App Links). Desktop apps may use `http://127.0.0.1:<any port>/<registered path>`. Private-use schemes must be in reverse-domain form.
- Always use PKCE (S256). Public clients authenticate to the token endpoint with `client_id` in the body and no secret.
- Store refresh tokens in the Keychain or Keystore (hardware-backed where available), never in plain preferences.
- Handle refresh rotation as in section 4.6. On `invalid_grant`, clear the stored tokens and start sign-in again.

---

## 11. Service-to-service (gRPC)

Package `aethirax.identity.v1` (`.proto` files in `packages/proto/aethirax/identity/v1/`):
- `UserDirectory`: `GetUser`, `BatchGetUsers` (at most 100), and the restricted `GetUserByEmail`, which returns verified users only and is audited.
- `TokenService`:
  - `Introspect`: same semantics as the HTTP endpoint, for the client mapped to your identity.
  - `RevokeUserGrants` (restricted): signs a user out of **your own** client everywhere.

To call these services:
- **mTLS.** Your certificate's CN or SAN identity must be on the allowlist and have the method in its scopes. Access is default-deny. Also send the shared `x-service-secret` metadata.
- **Deadlines.** Always set one. The server also enforces a maximum (10 s by default).
- **Idempotency.** Mutating calls require `idempotency-key` metadata (8–128 characters). Retrying with the same key returns the original result. Reusing a key with a different request returns `ALREADY_EXISTS`.
- **Errors.** Standard gRPC status codes, with a stable machine-readable code in the `aethirax-error-code` trailer.

There are no credential-verification RPCs. Users authenticate only on Aethirax pages.

---

## 12. Migrating from the legacy cookie-validation path

Legacy integrations read a shared-domain session cookie and call `auth.AuthService/ValidateSessionCookie` on every request. That path keeps working, but it is deprecated and metered: responses carry `Deprecation` and `Link` headers, and gRPC usage is counted per caller.

1. **Register a client** (section 3), with a redirect URI on your product's domain.
2. **Build the BFF flow** (section 4) behind a feature flag. Keep the legacy cookie check in place.
3. **Run both side by side.**
   - When your own session is missing, a user with a valid legacy cookie can still be accepted as before. Meanwhile, start the OIDC flow with `prompt=none` in the background. For a browser that already has an Aethirax session, this returns a code without any UI, and a `login_required` result simply means "fall back to the normal sign-in".
   - On success, create your own session keyed on `sub`. `ValidateSessionCookie` returns the same user identifier as `user_id`.
   - Send step-up needs through `acr_values` instead of the legacy `aal` and `mfa_satisfied` fields.
4. **Move sign-out** to RP-initiated logout, and implement the back-channel logout endpoint.
5. **Cut over.** Turn the flag on for everyone. Watch your caller's usage of the legacy method fall to zero in Aethirax's metrics, then stop calling `ValidateSessionCookie` and stop reading the shared cookie.
6. **Replace other legacy calls:**
   - `GetUserById` / `BatchGetUsers` → `UserDirectory`;
   - `InvalidateAllUserSessions` → `TokenService/RevokeUserGrants` (scoped to your client) or the Account API.

The legacy direct-auth HTTP endpoints (`/api/v1/auth/login` and friends) are behind `LEGACY_DIRECT_AUTH_API_ENABLED`. They will be retired; build no new dependencies on them.

---

## 13. Errors and troubleshooting

### OAuth / OIDC (`error` parameter or JSON body)

| Error | Where | Meaning | Handling |
|---|---|---|---|
| `invalid_request` | authorize, token, logout | A malformed or missing parameter (for example no `nonce`, PKCE not S256, a repeated parameter). | Fix the request. |
| `invalid_client` | token, introspect, revoke | Client authentication failed or used a disallowed method. | Check the secret and Basic auth encoding (URL-encode the ID and secret first). |
| `invalid_grant` | token | The code is expired, used, or for another redirect URI or verifier; or the refresh token is unknown, used, revoked or expired; or the user is locked out. | Sign the user out locally and start sign-in again. |
| `invalid_scope` / `invalid_target` | authorize, token | `openid` is missing, Account API scopes were requested without their `resource`, a refresh asked for more than the grant, or the resource is not allowed for your client. Other unknown or disallowed scope values are dropped silently at authorize. | Fix the scopes or ask for registration changes. |
| `unsupported_response_type` / `unsupported_grant_type` | authorize, token | Only `code`, `authorization_code` and `refresh_token` are supported. | — |
| `login_required` | authorize with `prompt=none` | No usable SSO session. | Start an interactive sign-in. |
| `interaction_required` | authorize with `prompt=none` | The user must do something (second factor, terms, e-mail verification). | Start an interactive sign-in. |
| `unmet_authentication_requirements` | authorize | AAL2 was requested and the account has no second factor. | Deep-link to `/account/security`, then retry. |
| `temporarily_unavailable` | authorize, token, Account API | Your client or the feature is temporarily disabled by an administrator. | Retry later and show a maintenance message. |
| `rate_limited` | token, Account API | Too many requests (HTTP 429, `Retry-After`). | Back off. |
| `invalid_token` / `insufficient_scope` / `insufficient_user_authentication` | userinfo, Account API (`WWW-Authenticate`) | Bad or expired token, missing scope, or authentication too old (RFC 9470). | Refresh, request the scope, or step up. |

An unknown `client_id` or an unregistered `redirect_uri` never redirects. The user sees an Aethirax error page; fix your registration.

### Aethirax JSON API error codes (`{"success": false, "error": {"code": …}}`)

| Code | Meaning | Handling |
|---|---|---|
| `VALIDATION_ERROR` | Malformed input | Fix the request. |
| `INVALID_CREDENTIALS` | Generic sign-in failure (never says why) | Show a generic message. |
| `ACCOUNT_DEACTIVATED` | Account disabled by an administrator | Contact support. |
| `ACCOUNT_DELETION_SCHEDULED` | Account scheduled for deletion | The user can restore it from the hosted sign-in. |
| `EMAIL_NOT_VERIFIED` / `EMAIL_ALREADY_VERIFIED` | E-mail verification state | Follow the hosted flow. |
| `EMAIL_ALREADY_IN_USE` / `PHONE_ALREADY_IN_USE` / `USERNAME_TAKEN` | Uniqueness conflicts (legacy API) | Ask for another value. |
| `USER_NOT_FOUND` / `NOT_FOUND` | The resource does not exist **or is not yours** | Treat both as "not found". |
| `SESSION_NOT_FOUND` / `SESSION_EXPIRED` / `SESSION_INVALID` / `UNAUTHORIZED` | No valid session or token | Re-authenticate. |
| `OTP_INVALID` / `OTP_EXPIRED` / `OTP_ALREADY_USED` / `OTP_MAX_ATTEMPTS` | One-time code problems | Request a new code. |
| `OAUTH_PROVIDER_ERROR` / `OAUTH_STATE_INVALID` / `OAUTH_PROVIDER_UNSUPPORTED` / `OAUTH_EMAIL_NOT_VERIFIED` / `OAUTH_ACCOUNT_ALREADY_LINKED_ELSEWHERE` / `ACCOUNT_LINK_REQUIRED` | Social sign-in problems | Retry, or sign in with the existing method and link. |
| `RATE_LIMIT_EXCEEDED` | Too many requests | Back off. |
| `FORBIDDEN` | Not allowed | — |
| `CONFLICT` | State conflict | Re-read and retry. |
| `SERVICE_UNAVAILABLE` / `CIRCUIT_OPEN` / `AUTH_SESSION_STORE_UNAVAILABLE` / `INTERNAL_ERROR` | Aethirax is degraded (it fails closed) | Retry with backoff. |
| `PASSWORD_BREACHED` / `PASSWORD_CHECK_TEMPORARILY_UNAVAILABLE` / `PASSWORD_UPGRADE_REQUIRED` / `PASSWORD_CHANGE_REQUIRED` | Password policy | Choose another password. |
| `CSRF_TOKEN_INVALID` / `ORIGIN_NOT_ALLOWED` | CSRF protection (legacy cookie API) | Send the CSRF token from an allowed origin. |
| `STEP_UP_REQUIRED` | Recent re-authentication needed | Run step-up. |
| `RECOVERY_EMAIL_SAME_AS_PRIMARY` | Hosted settings validation | — |
| `LEGAL_ACCEPTANCE_REQUIRED` / `LEGAL_DOCUMENT_NOT_CURRENT` | Terms must be accepted | Handled by the hosted flow. |
| `FEATURE_DISABLED` | Feature switched off (kill switch) or retired | Retry later or use the OIDC flow. |
| `INTERACTION_NOT_FOUND` / `INTERACTION_STEP_INVALID` | Hosted-flow state (web app only) | Restart sign-in. |
| `UNMET_AUTHENTICATION_REQUIREMENTS` | AAL2 impossible without a second factor | See above. |
| `PASSKEY_VERIFICATION_FAILED` / `PASSKEY_SIGN_IN_REQUIRED` | Passkey problems; the account must use the hosted sign-in | Use the OIDC flow. |
| `ACCOUNT_RECOVERY_PENDING` | Sensitive changes are frozen during account recovery | Wait or cancel the recovery. |
| `SECURITY_CODE_INVALID` | Wrong or expired 12-digit code | — |
| `IDEMPOTENCY_KEY_REUSED` / `IDEMPOTENCY_KEY_IN_PROGRESS` | `Idempotency-Key` conflicts | Use a new key per distinct request; wait for the first. |
| `CHALLENGE_REQUIRED` / `CHALLENGE_FAILED` | Bot challenge required or failed (legacy API: send `X-Turnstile-Token`) | Complete the challenge. |

---

## 14. Security checklist for integrators

- [ ] Authorization Code + PKCE (S256), with `state` and `nonce` on every request. `iss` is checked on the callback.
- [ ] The client secret is kept only server-side, in a secret manager, and sent with Basic auth only.
- [ ] ID tokens are fully validated (signature, `iss`, `aud`, `exp`, `iat`, `nonce`), with ±60 s skew only.
- [ ] Tokens never reach browser JavaScript. Your session cookie is `HttpOnly; Secure; SameSite=Lax` (`__Host-` where possible).
- [ ] Users are keyed on `sub`, never e-mail. Invites bind only when `email_verified` is `true`.
- [ ] The newest refresh token is stored after every rotation. `invalid_grant` signs the user out.
- [ ] JWKS is cached by `Cache-Control`, with a rate-limited refetch on an unknown `kid`. Unknown algorithms are rejected.
- [ ] The back-channel logout endpoint validates logout tokens fully, rejects replays, and ends sessions by `sid` / `sub`.
- [ ] Webhooks: signature and timestamp verified, deduplication on `event_id`, `user.security_lockdown` drops all sessions.
- [ ] Step-up via `acr_values` / `max_age` for sensitive actions; `acr` and `auth_time` checked in the result.
- [ ] Access tokens are checked for `typ at+jwt` and **your** `aud`. Introspection is used for high-risk operations.
- [ ] Native apps use the system browser only, claimed HTTPS redirects, and Keychain/Keystore storage.
- [ ] Sensitive account changes are deep links to the hosted pages, with registered `return_to` URLs.
- [ ] No dependency on the legacy cookie path or the legacy direct-auth API for new work.
