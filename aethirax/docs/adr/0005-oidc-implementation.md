# ADR 0005 — Implement the minimal OIDC Provider with `jose` instead of `oidc-provider`

- **Status:** Accepted (2026-09-30)
- **Context phase:** Remediation Phase 4, library decision gate (§8.1)

## Context

Decision D1 makes Aethirax a minimal, standards-compliant OpenID Provider. D2 fixes the surface:
- Authorization Code + PKCE, discovery, JWKS, token, userinfo, revocation and introspection
- RP-initiated logout and back-channel logout
- refresh token rotation

§8.1 requires a spike of `oidc-provider` (panva, OpenID-certified) at a pinned version, answering four questions before any provider code is written.

Two further requirements are non-negotiable, so they were added to the gate:
- **R-A (§8.7):** the refresh-token *grace window*. The same refresh token presented again within 10 seconds of first use must return the **already-issued successor** and must never mint an additional token.
- **R-B (D6, §7):** the SSO session is Aethirax's own:
  - `__Host-aethirax_session` with a hashed secret and a public handle
  - class lifetimes
  - `sid` equals the public handle
  - listed by the Account API
  - cascading revocation

## Spike (oidc-provider 9.12.2, Bun 1.3.13)

A provider was configured with PKCE required, dev interactions off, and revocation, introspection, RP-initiated logout, back-channel logout and resource indicators on. It was served through `node:http` under Bun.

| # | Question | Result |
|---|---|---|
| 1 | Runs correctly under Bun, mounted alongside Elysia? | **Partially.** It works under Bun through `node:http`: discovery 200, JWKS 200, authorize 303 to the interaction URL. It cannot be mounted *inside* Elysia, whose model is Fetch `Request`/`Response`, without a Node req/res adapter or a second listener. |
| 2 | Storage adapter over PostgreSQL (Prisma) and Redis? | **Yes.** It uses a generic adapter interface. |
| 3 | Interactions delegated to the Interaction API model (§7.4)? | **No, not cleanly.** The provider issues its own `_interaction`/`_interaction_resume` cookies and owns an SSO session model with its own `_session` cookie. Keeping both it and the Aethirax SSO session (R-B) means two sources of truth for "who is signed in". |
| 4 | Expose only the D2 surface? | **Yes.** Features can be switched off. |
| R-A | Grace window returns the already-issued successor | **No.** `lib/actions/grants/refresh_token.js` destroys the token and revokes the whole grant on *any* reuse of a consumed refresh token. There is no hook to return the successor. |
| R-B | SSO session owned by Aethirax | **No.** See row 3. |

## Decision

Implement the minimal D2 surface in-house, with **`jose` (6.2.2, already a pinned dependency) for every JOSE operation**. That covers ES256 and RS256 key generation, JWS signing and verification, JWK export, and JWKS. ES256 signs access tokens and, by default, ID and logout tokens. RS256 is mandatory to implement for ID tokens (OIDC Core §15.1), so a client may register `id_token_signed_response_alg = RS256`; each algorithm has its own key with the same rotation lifecycle.

JWT, JWS and JWK handling is never hand-rolled. Protocol validation is written against the specifications (RFC 6749, 7009, 7636, 7662, 8252, 8707, 9068, 9207; OIDC Core, Discovery, RP-Initiated Logout, Back-Channel Logout) and covered by tests.

Because the protocol layer is hand-written, the **OpenID Foundation conformance suite (Basic OP and Config OP plans) is a hard release gate** (Phase 13).

## Consequences

- The SSO session, interactions, grants, refresh families and the grace window are modelled exactly as §7 and §8 specify.
- More code to own. This is mitigated by the conformance gate, by exhaustive negative tests (§8.13), and by keeping the surface deliberately small (D2).
- Deferred features (PAR, JAR, DPoP, `private_key_jwt`) will be built on this implementation. The schema reserves `cnf` and `require_dpop`, and `token_endpoint_auth_method` is extensible.
