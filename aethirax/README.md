# Aethirax

First-party authentication service and OpenID Connect Provider for every
product the organisation builds.

| Path | Package | Purpose |
|---|---|---|
| `apps/server` | `@aethirax/server` | Backend: OIDC provider, sessions, credentials, Account/Admin APIs, gRPC |
| `apps/web` | `@aethirax/web` | Hosted login and account UI (planned) |
| `packages/contracts` | `@aethirax/contracts` | Shared Zod schemas, error codes and API types |
| `packages/proto` | `@aethirax/proto` | gRPC contracts (legacy `auth.AuthService`, `aethirax.identity.v1`) |
| `infra/docker` | — | Local development stack (Postgres, Redis, server) |
| `infra/proxy` | — | Reverse proxy that serves server and web on one origin (planned) |
| `docs` | — | Integration guide, ADRs, threat model, playbooks, OpenAPI |

## Quick start

```sh
bun install
cp apps/server/.env.example apps/server/.env   # then fill in secrets
docker compose -f infra/docker/docker-compose.yml up -d --build
```

The compose stack runs Postgres, Redis, a one-off `migrate` job and the
server. It publishes HTTP on `127.0.0.1:5000` and gRPC on `127.0.0.1:50051`.

To run the server on the host instead:

```sh
cd apps/server
bun run db:generate && bun run db:migrate && bun run dev
```

See `apps/server/README.md` for configuration, APIs and operations.
