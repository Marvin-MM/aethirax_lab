# Aethirax — agent notes

Aethirax is the first-party authentication service and OpenID Connect Provider.
Bun workspace:

- `apps/server` — backend (`@aethirax/server`): Bun + Elysia + TypeScript strict, Prisma 7 (pg driver adapter) on PostgreSQL, ioredis, gRPC (`@grpc/grpc-js`), Resend email via a transactional outbox.
- `apps/web` — hosted login/account UI (Phase 12; not built yet).
- `packages/contracts` (`@aethirax/contracts`) — Zod schemas, error codes, API types. Types and schemas only: no secrets, no server-only code.
- `packages/proto` (`@aethirax/proto`) — `.proto` files. Load them through the exported path constants (`LEGACY_AUTH_PROTO`, `PROTO_ROOT`), never via `process.cwd()`.
- `infra/docker` — local compose stack. `infra/proxy` — reverse proxy config (Phase 12).
- `docs/` — gap report, integration guide, ADRs, threat model, playbooks, OpenAPI.

## Commands (run from `aethirax/` unless noted)

- Install: `bun install` (one lockfile at the workspace root; commit it; exact versions only).
- Typecheck: `bun run typecheck`. Lint: `bun run lint`.
- Unit tests: `bun run test:unit`.
- Integration tests: `bun run test:integration`. This resets and migrates the **test** database (`aethirax_test`, derived from `DATABASE_URL`, or `TEST_DATABASE_URL`) and uses Redis db 15. `tests/setup/test-env.ts` refuses any other target.
- Prisma (from `apps/server`): `bun run db:generate` writes the client to `src/generated/prisma` (gitignored; import from there, not `@prisma/client`). `bun run db:migrate` applies migrations. Migrations are a one-off job; the app never migrates on start.
- Compose: `docker compose -f infra/docker/docker-compose.yml up -d --build`.

## Architecture rules

- Hexagonal layering with manual constructor injection in `apps/server/src/infrastructure/container.ts` (no DI container).
- New work goes in bounded contexts: `apps/server/src/contexts/<context>/{domain,application,ports,adapters}`. Legacy top-level `src/{domain,application,ports,adapters}` code moves into a context only when it is substantially touched. `eslint.config.js` enforces that domain, application and ports never import adapters or infrastructure.
- Every Redis key is built by the shared key builder, under the `aethirax:` prefix.
- Sensitive operations write an audit event. Outbound side effects (email, webhooks, back-channel logout) go through the outbox, in the same DB transaction as the change.
- Never log secrets, OTPs, codes, tokens, cookies or password material. Extend the logger's redaction list for every new sensitive field.
- Existing gRPC methods and public HTTP endpoints must keep working (decision D12). The legacy regression suite in `apps/server/tests/regression` must stay green.
