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

### Local development (hot reload)

```sh
# 1. Backend (apps/server/.env: PUBLIC_ORIGIN=http://localhost:3000, TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128)
cd apps/server && bun run dev

# 2. Hosted UI
cd apps/web
cp .env.example .env          # then set INTERNAL_API_SECRET to the backend's INTERNAL_API_SECRET
bun run dev                   # http://localhost:3000

# 3. Optional: OAuth clients to sign in to (mock web + native)
cd apps/server && bun run db:seed:clients
```

`bun run dev` starts `dev.ts`, React Router's custom-server pattern:

- **Vite in middleware mode** serves modules with hot reload.
- **Pages go through the production pipeline** (`server/pipeline.ts`): CSP nonce with Trusted Types, same-origin actions, trusted-proxy client IP and security headers. So a CSP problem shows up in development, not first in production.
- **One origin, as in production.** Like the reverse proxy, the dev server forwards `/oauth/*`, `/.well-known/*`, `/jwks.json` and `/api/*` to the backend (`DEV_SERVER_UPSTREAM`, default `http://127.0.0.1:5000`), so `http://localhost:3000` is both the issuer and the hosted UI. The backend's `PUBLIC_ORIGIN` must be that origin.

Under Bun, the dev server watches files by polling (Bun 1.3's `fs.watch` never reports changes to Vite).

Two start-up notices are expected and harmless:
- *"The `envFile` option is deprecated"* comes from `@react-router/dev`'s internal Vite instances; the fix belongs upstream.
- *Future Flag Warning* for `v8_middleware` and `v8_passThroughRequests`. Both are deferred on purpose: one changes the load context API, the other the request URL loaders see. The other v8 flags are enabled in `react-router.config.ts`.

### Whole stack in containers

```sh
# from aethirax/ (proxy on :8080, mock product on :4000)
AETHIRAX_INTERNAL_API_SECRET=$(openssl rand -hex 32) docker compose -f infra/docker/docker-compose.yml up -d --build
```

### Production

`bun run build`, then `bun run start` (`server.ts`: static assets plus the same pipeline), behind the reverse proxy.

| Variable | Meaning |
|---|---|
| `PUBLIC_ORIGIN` | The origin browsers see (the reverse proxy) |
| `SERVER_INTERNAL_URL` | Base URL of the server's Interaction API listener |
| `INTERNAL_API_SECRET` | Bearer secret for the Interaction API (the server's `INTERNAL_API_SECRET`) |
| `TURNSTILE_SITE_KEY` | Optional; without it no challenge widget is rendered |
| `DEFAULT_LOCALE` | Default `en` |
| `LOGO_ORIGINS` | HTTPS origins client logos may load from |
| `TRUSTED_PROXY_CIDRS` | Proxies whose `X-Forwarded-For` is trusted |
| `PORT` | Listening port (default 3000) |
| `DEV_SERVER_UPSTREAM` | Development only: the backend's public listener (default `http://127.0.0.1:5000`) |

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
| `server.ts` | Production server (`Bun.serve`): static assets, then the shared pipeline |
| `dev.ts` | Development server: Vite middleware mode, the shared pipeline, backend forwarding |
| `server/pipeline.ts` | Request pipeline shared by both: same-origin actions, load context, security headers |
| `e2e/*` | Playwright specs, the stack runner and helpers |

## UI patterns

- **Confirm destructive actions** with `ConfirmAction` (`app/components/confirm-action.tsx`). Signing out a device, disconnecting an app, removing a passkey or the authenticator app, regenerating recovery codes and removing the recovery e-mail all use it. It is a `<details>` disclosure, so it works without JavaScript; with JavaScript it adds Cancel, Escape and click-outside. Account deletion asks the user to type their e-mail address.
- **JavaScript-only controls** (passkeys, copy, download, show password) must never shift the layout or leave a dead button:
  - render them in place, disabled, until hydration (`useHydrated`, `useWebAuthnSupport`);
  - mark them `.needs-js` (hidden under `@media (scripting: none)`);
  - explain the alternative with `.no-js-only`.

  The structure around an input must not change at hydration, or the input re-mounts and loses what was typed (see `tests/components/password-field.test.tsx`).
- **Feedback goes next to the control that was used.** On the Security page, notices and new recovery codes render in their own section; one-time codes are scrolled into view and focused.
- **Responsive portal:**
  - from `md` up, a sticky sidebar;
  - below it, a sticky top bar with a `<details>` menu that closes on navigation.

  `e2e/ui.spec.ts` checks for horizontal overflow at 320 px.

## Brand assets

`public/aethirax*.png` and the original icons are the source artwork. `public/brand/` holds the optimised derivatives the pages use, regenerated with `python3 apps/web/scripts/brand-assets.py` (Pillow):

- **Logos:** wordmark and mark, light and dark, at 2x display size. The `Logo` component picks the variant per `prefers-color-scheme`.
- **Icons:** the mark on a dark tile, so the favicon stays visible on light and dark tab strips (the supplied icons are white on transparent).
- **App icons:** an opaque apple-touch icon, plus Android icons including a maskable one referenced from `public/site.webmanifest`.

