# Aethirax — agent notes

Aethirax is the first-party authentication service and OpenID Connect Provider.
Bun workspace:

- `apps/server` — backend (`@aethirax/server`): Bun + Elysia + TypeScript strict, Prisma 7 (pg driver adapter) on PostgreSQL, ioredis, gRPC (`@grpc/grpc-js`), Resend email via a transactional outbox.
- `apps/web` (`@aethirax/web`) — hosted sign-in and account UI: React Router 7 framework mode (SSR) on Bun, Tailwind 4, Conform + the contracts' Zod schemas. Talks only to the server's private Interaction API; holds no DB, keys or tokens. React is pinned to 19.2.x (ADR 0006).
- `apps/mock-client` — mock product (confidential OIDC client, back-channel logout receiver) and a mail sink, for the end-to-end suite and the compose stack.
- `packages/contracts` (`@aethirax/contracts`) — Zod schemas, error codes, API types. Types and schemas only: no secrets, no server-only code.
- `packages/proto` (`@aethirax/proto`) — `.proto` files. Load them through the exported path constants (`LEGACY_AUTH_PROTO`, `PROTO_ROOT`), never via `process.cwd()`.
- `infra/docker` — local compose stack (Postgres, Redis, migrate, seed, server, web, proxy, mock client). `infra/proxy` — Caddy config serving server and web on one origin. `infra/conformance` — OpenID Foundation conformance harness (results in `docs/conformance/`).
- `docs/` — gap report, integration guide, ADRs, threat model, playbooks, OpenAPI.

## Commands (run from `aethirax/` unless noted)

- Install: `bun install` (one lockfile at the workspace root; commit it; exact versions only).
- Typecheck: `bun run typecheck`. Lint: `bun run lint`.
- Unit tests: `bun run test:unit`.
- Integration tests: `bun run test:integration`. This resets and migrates the **test** database (`aethirax_test`, derived from `DATABASE_URL`, or `TEST_DATABASE_URL`) and uses Redis db 15. `tests/setup/test-env.ts` refuses any other target.
- Prisma (from `apps/server`): `bun run db:generate` writes the client to `src/generated/prisma` (gitignored; import from there, not `@prisma/client`). `bun run db:migrate` applies migrations. Migrations are a one-off job; the app never migrates on start.
- Compose: `AETHIRAX_INTERNAL_API_SECRET=$(openssl rand -hex 32) docker compose -f infra/docker/docker-compose.yml up -d --build`.
- Local development: `bun run dev` in `apps/server` and in `apps/web` (`dev.ts`: Vite middleware mode behind the same pipeline as production, `server/pipeline.ts`; it forwards the backend's public paths so `http://localhost:3000` is the one origin; both `.env` files use `PUBLIC_ORIGIN=http://localhost:3000`).
- Web (from `apps/web`): `bun run typecheck`, `bun run lint`, `bun run test` (Vitest), `bun run test:e2e` (Playwright; starts `e2e/stack.ts` on the `aethirax_e2e` database and Redis db 14).
- Conformance: `infra/conformance/run.sh` (Docker; Basic OP and Config OP plans over TLS).

## Architecture rules

- Hexagonal layering with manual constructor injection in `apps/server/src/infrastructure/container.ts` (no DI container).
- New work goes in bounded contexts: `apps/server/src/contexts/<context>/{domain,application,ports,adapters}`. Legacy top-level `src/{domain,application,ports,adapters}` code moves into a context only when it is substantially touched. `eslint.config.js` enforces that domain, application and ports never import adapters or infrastructure.
- Every Redis key is built by the shared key builder, under the `aethirax:` prefix.
- Sensitive operations write an audit event. Outbound side effects (email, webhooks, back-channel logout) go through the outbox, in the same DB transaction as the change.
- Never log secrets, OTPs, codes, tokens, cookies or password material. Extend the logger's redaction list for every new sensitive field.
- Existing gRPC methods and public HTTP endpoints must keep working (decision D12). The legacy regression suite in `apps/server/tests/regression` must stay green.

## Hosted UI rules (`apps/web`)

- The server is the state machine: pages render the step the Interaction API returns and post back to it. No auth decisions in the web app.
- Every page must work without JavaScript (plain forms; passkeys and Turnstile excepted). The `no-js` Playwright project enforces it.
- CSP: per-request nonce, Trusted Types, `form-action 'self'`. No inline scripts without the nonce, no `dangerouslySetInnerHTML`, no new third-party origins. Leaving the origin after a POST goes through the Continue page.
- Every string lives in `app/locales/en.ts`. Pages must pass axe (WCAG 2.2 AA).
- Destructive actions go through `ConfirmAction`.
- JavaScript-only controls render in place, disabled, until hydration (no layout shift, CLS 0) and carry `.needs-js`; never change the DOM structure around an input at hydration. See the web README's "UI patterns".
