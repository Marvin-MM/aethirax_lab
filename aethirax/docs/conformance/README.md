# OpenID conformance

Aethirax implements its OIDC protocol layer on `jose` rather than a certified library (ADR 0005). The OpenID Foundation conformance suite is therefore a release gate for any change to the OIDC endpoints, token contents or discovery.

This page records the latest local run, the deviations and how to reproduce it. [`results.json`](results.json) holds every module's result, condition counts and the text of each warning. The run's raw logs stay out of the repository because they contain the run's client secrets and test password.

## Latest run

**2026-10-02.** Suite release v5.3.1 (images pinned by digest in `infra/conformance/docker-compose.yml`), against the end-to-end stack over TLS with the hosted sign-in UI driven by the suite's browser.

| Plan | Variant | Modules | Passed | Warning (expected) | Review | Skipped (expected) | Failed |
|---|---|---|---|---|---|---|---|
| Basic OP (`oidcc-basic-certification-test-plan`) | discovery, static client | 35 | 23 | 4 | 4 | 4 | **0** |
| Config OP (`oidcc-config-certification-test-plan`) | — | 1 | 1 | 0 | 0 | 0 | **0** |

Conditions: 1,789 successes, 0 failures, 4 warnings.

The runner exits non-zero on any failure, and on any warning or skip not listed in [`infra/conformance/expected-warnings.json`](../../infra/conformance/expected-warnings.json) or [`expected-skips.json`](../../infra/conformance/expected-skips.json). Each listed entry carries its reason.

### Warnings (expected)

| Module | Condition | Why |
|---|---|---|
| `oidcc-scope-profile` | `VerifyScopesReturnedInUserInfoClaims` | Aethirax holds `name`, `given_name` and `family_name`. Profile claims it does not hold (nickname, birthdate, …) are omitted, as OIDC Core §5.4 allows. |
| `oidcc-scope-email`, `oidcc-alternate-happy-flow` | `EnsureIdTokenDoesNotContainEmailForScopeEmail` | By design, ID tokens carry `email`/`email_verified` and the name claims according to scope, so products need not call userinfo (§8.6 of the remediation spec). OIDC Core permits it. |
| `oidcc-claims-essential` | `EnsureUserInfoContainsName` | The `claims` request parameter is not supported (`claims_parameter_supported: false`), and the suite asked for `name` without the `profile` scope. |

### Review

`oidcc-prompt-login`, `oidcc-max-age-1`, `oidcc-ensure-registered-redirect-uri` and `oidcc-ensure-request-object-with-redirect-uri` end in REVIEW. The suite captures a screenshot (the sign-in page for re-authentication; the OP's error page for an unregistered redirect URI) for a human to confirm. In this run the OP showed the sign-in form again for `prompt=login` and `max_age=1`. It showed its own error page, never a redirect, for the bad redirect URIs.

### Skipped (expected)

| Module | Why |
|---|---|
| `oidcc-scope-address`, `oidcc-scope-phone`, `oidcc-scope-all` | The `address` and `phone` scopes are not offered (`scopes_supported`). |
| `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | Request objects are not supported (`request_parameter_supported: false`). |

## Deviations for the test clients (risk R23)

The Aethirax profile (§8.4) is stricter than OIDC Core: PKCE (S256) and `nonce` are mandatory, and confidential clients authenticate only with `client_secret_basic`. The Basic OP plan exercises Core's optional forms: requests without `nonce` or PKCE, and `client_secret_post`.

These are relaxed **only** for the client IDs listed in `OIDC_CONFORMANCE_CLIENT_IDS`:
- PKCE and `nonce` become optional. A code issued with a challenge still requires the verifier, and one issued without a challenge rejects a verifier.
- `client_secret_post` is accepted, never together with Basic credentials. Discovery lists `client_secret_post` only while the setting is non-empty.

The setting is refused in production by the configuration schema, and it is empty everywhere except the conformance stack.

Two behaviours apply to every client and conform to OIDC Core:
- **Ignored scopes.** Scope values that are unsupported or not allowed for the client are ignored rather than rejected (OIDC Core §3.1.2.1). The token response lists what was granted.
- **RS256 ID tokens.** RS256 is available per client through `id_token_signed_response_alg` (Core §15.1 makes it mandatory to implement). In the run, conformance client 1 used RS256 and clients 2 and `post` used ES256, so both algorithms were verified. Access tokens are always ES256.

## Reproduce

Requirements: Docker, Bun, Python 3, git, plus local PostgreSQL and Redis as for the end-to-end suite (database `aethirax_e2e`, Redis db 14; both are reset).

```sh
infra/conformance/run.sh
```

The script:
1. starts the suite (`infra/conformance/docker-compose.yml`) at `https://localhost.emobix.co.uk:8443`;
2. starts the end-to-end stack behind Caddy with an internal TLS certificate at `https://op.aethirax.test:9443`, a name the suite's container maps to the host. `e2e/stack.ts` gets `E2E_PUBLIC_ORIGIN`, `E2E_CADDYFILE` and `E2E_CONFORMANCE_REDIRECT_URI`, which register the three conformance clients and a verified test user;
3. writes the plan configuration (`configure.ts`): static clients, plus browser automation for the hosted sign-in form and the Continue page;
4. runs both plans with the suite's own runner (same release tag), exports the results to `infra/conformance/.work/results/` (gitignored), and rewrites `docs/conformance/results.json` (`summarize.ts`);
5. stops the suite and the stack on exit, including on Ctrl-C.

A run takes about four minutes. The suite's UI stays available at `https://localhost.emobix.co.uk:8443` while it runs; its certificate is self-signed.

## Not covered by these plans

These are covered by the integration and end-to-end suites instead:
- RP-initiated logout and back-channel logout (`tests/integration/phase4-oidc.test.ts`, `e2e/core.spec.ts`);
- refresh-token reuse detection and the grace window (`phase4-oidc.test.ts`);
- the Account API (`phase7-account-api.test.ts`, `e2e/core.spec.ts`).

The OIDF's RP-Initiated Logout and Back-Channel Logout OP plans need a dynamic or front-channel setup that Aethirax does not offer (admin-registered clients only). They are candidates for the next run once a test-only registration path exists.
