# Aethirax

First-party authentication service and OpenID Connect Provider for every
product the organisation builds.

| Path | Package | Purpose |
|---|---|---|
| `apps/server` | `@aethirax/server` | Backend: OIDC provider, sessions, credentials, Account/Admin APIs, gRPC |
| `apps/web` | `@aethirax/web` | Hosted sign-in and account UI (React Router 7, SSR on Bun) |
| `apps/mock-client` | `@aethirax/mock-client` | Mock product and mail sink for end-to-end tests |
| `packages/contracts` | `@aethirax/contracts` | Shared Zod schemas, error codes and API types |
| `packages/proto` | `@aethirax/proto` | gRPC contracts (legacy `auth.AuthService`, `aethirax.identity.v1`) |
| `infra/docker` | — | Local stack: Postgres, Redis, migrate and seed jobs, server, web, proxy, mock client |
| `infra/proxy` | — | Caddy reverse proxy that serves server and web on one origin |
| `infra/conformance` | — | OpenID Foundation conformance harness (results in `docs/conformance/`) |
| `docs` | — | Integration guide, ADRs, threat model, playbooks, OpenAPI |

## Quick start

```sh
bun install
cp apps/server/.env.example apps/server/.env   # then fill in secrets
AETHIRAX_INTERNAL_API_SECRET=$(openssl rand -hex 32) docker compose -f infra/docker/docker-compose.yml up -d --build
```

The compose stack runs Postgres, Redis, one-off `migrate` and `seed` jobs, the
server, the hosted web app, the proxy and a mock product. Browse to
`http://localhost:8080` (the proxy; sign-in and account pages) or
`http://localhost:4000` (the mock product, which signs in through Aethirax).
gRPC listens on `127.0.0.1:50051`.

## Tests

```sh
bun run typecheck && bun run lint && bun run test:unit
bun run test:integration            # aethirax_test database, Redis db 15
cd apps/web && bun run test && bun run test:e2e   # Vitest; Playwright on the full stack
infra/conformance/run.sh            # OpenID conformance (Basic OP, Config OP)
```

To develop on the host instead (hot reload; `http://localhost:3000` is the issuer and the hosted UI):

```sh
cp apps/server/.env.example apps/server/.env   # fill in secrets
cp apps/web/.env.example apps/web/.env         # INTERNAL_API_SECRET = the server's
(cd apps/server && bun run db:generate && bun run db:migrate && bun run dev)
(cd apps/web && bun run dev)
(cd apps/server && bun run db:seed:clients)    # optional: mock OAuth clients
```

See `apps/server/README.md` for configuration, APIs and operations.
