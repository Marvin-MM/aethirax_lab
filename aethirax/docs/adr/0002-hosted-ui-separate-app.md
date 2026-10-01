# ADR 0002 — The hosted UI is a separate application on the same origin

- **Status:** Accepted (2026-09-29)
- **Decision:** D5

## Context

Sign-in, consent-free authorization, recovery and account pages need a polished web UI, which means server-side rendering and a frontend toolchain. Putting that rendering code inside the process that holds password hashes, signing keys and session secrets widens the trusted computing base for no benefit.

The UI must also share cookies with the backend: `__Host-` cookies are origin-bound and cannot have a `Domain` attribute.

## Decision

The hosted UI is a **separate application** (`apps/web`) in the `aethirax/` workspace. A reverse proxy serves it on the **same origin** as the backend:
- `/oauth/*`, `/.well-known/*`, `/jwks.json` and `/api/*` route to the server;
- everything else routes to the web app;
- the private Interaction API port is never routed.

## Consequences

- The credential-holding backend stays small and isolated. The web app holds no database connection, no signing keys and no secrets beyond its internal API credential.
- Same-origin serving keeps `__Host-aethirax_*` cookies valid for both applications. The web app relays `Set-Cookie` from the backend unchanged.
- Two deployables and a proxy to operate. The proxy configuration is part of the security boundary (see the threat model).
- The backend can be tested end to end without the UI, through the Interaction API test harness. This is what the Backend Quality Gate relies on.
