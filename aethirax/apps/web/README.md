# Aethirax web (hosted UI)

`@aethirax/web` is the hosted sign-in and account UI (§17). It is React Router v7 in framework mode (SSR) on Bun (ADR 0006), styled with Tailwind 4, with forms on Conform and the shared Zod schemas from `@aethirax/contracts`.

- **The server is the state machine.** Pages call the server's private Interaction API (`/internal/interaction/v1`) and render the step it returns. The app holds no database, keys, sessions or tokens. It forwards cookies, the client IP and the User-Agent, relays the server's `Set-Cookie` unchanged, and renders the server-issued CSRF token into forms.
- **Works without JavaScript.** Every page is a server-rendered form. Passkeys and Turnstile need JavaScript and say so. The end-to-end suite runs each core flow with JavaScript off.
- **Strict CSP:**
  - per-request nonce, Trusted Types, `form-action 'self'`
  - no third-party scripts, except Turnstile when the server asks for it
  - redirects that leave the origin after a POST use a Continue page, because `form-action` would block them
- **Accessible:** WCAG 2.2 AA, with axe on every page in CI.

## Run

```sh
# from aethirax/ — the whole local stack (proxy on :8080, mock product on :4000)
AETHIRAX_INTERNAL_API_SECRET=$(openssl rand -hex 32) docker compose -f infra/docker/docker-compose.yml up -d --build

# or the app alone against a running server
cd apps/web
PUBLIC_ORIGIN=http://localhost:8080 SERVER_INTERNAL_URL=http://127.0.0.1:5001 INTERNAL_API_SECRET=… bun run dev
```

| Variable | Meaning |
|---|---|
| `PUBLIC_ORIGIN` | The origin browsers see (the reverse proxy) |
| `SERVER_INTERNAL_URL` | Base URL of the server's Interaction API listener |
| `INTERNAL_API_SECRET` | Bearer secret for the Interaction API (the server's `INTERNAL_API_SECRET`) |
| `TURNSTILE_SITE_KEY` | Optional; without it no challenge widget is rendered |
| `DEFAULT_LOCALE` | Default `en` |
| `LOGO_ORIGINS` | HTTPS origins client logos may load from |
| `TRUSTED_PROXY_CIDRS` | Proxies whose `X-Forwarded-For` is trusted |

## Test

```sh
bun run typecheck && bun run lint && bun run test   # unit (Vitest)
bun run test:e2e                                    # Playwright: starts e2e/stack.ts (proxy, server, web, mock client)
```

The end-to-end stack uses the `aethirax_e2e` database (reset on every run), Redis db 14 and the dummy secrets of `apps/server/.env.test`. The mock product and the mail sink are in `apps/mock-client`.

## Layout

| Path | Contents |
|---|---|
| `app/routes/*` | One page per sign-in step, recovery and security-code pages, the account portal (`routes/account/*`) |
| `app/lib/*.server.ts` | Interaction API client, configuration, security headers, client IP: server-only |
| `app/components/*` | Layout, form pieces, passkey ceremonies, Turnstile, Continue; `ui/*` holds the primitives |
| `app/locales/en.ts` | Every string (i18next) |
| `server.ts` | Production server (`Bun.serve`) |
| `e2e/*` | Playwright specs, the stack runner and helpers |
