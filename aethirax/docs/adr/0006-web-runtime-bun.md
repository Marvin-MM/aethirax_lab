# ADR 0006: Run the hosted web app on Bun, with React pinned to 19.2

- **Status:** Accepted (2026-10-02)
- **Context phase:** Phase 12, runtime decision (§17.1)

## Context

§17.1 asks for the hosted UI to run on Bun **if** the React Router server adapter runs correctly on Bun at the pinned version, and on Node.js LTS for this app otherwise. The decision must be recorded.

Pinned stack: React Router 7.18.4 (framework mode, SSR), Vite 8.3, Tailwind 4.3, Bun 1.3.13.

## Spike

A minimal framework-mode app (one loader, one route) was built with `react-router build` under Bun and served by `Bun.serve` through `createRequestHandler` (Fetch API, no Node adapter).

| Check | React 19.3.0 | React 19.2.8 |
|---|---|---|
| `react-router build` under Bun | passes | passes |
| `react-router dev` (Vite) under Bun | passes | passes |
| Production SSR: `react-dom/server` loaded with `NODE_ENV=production` | **fails**: Bun 1.3.13 cannot load React 19.3's production CommonJS server bundles ("Expected CommonJS module to have a function wrapper"), in both the `bun` and `edge` builds | passes |
| Default `entry.server` (`renderToPipeableStream`, Node streams) | n/a | fails: the `bun` export of `react-dom/server` only provides `renderToReadableStream` |
| Custom `entry.server` with `renderToReadableStream` (Web Streams) | n/a | passes: SSR, client assets, `.data` requests |
| Same build on Node 22 LTS | passes | passes |

## Decision

- **Bun**, the same runtime as the backend.
- **React and React DOM pinned to 19.2.x** (19.2.8) until Bun loads the 19.3 production bundles. Upgrading React means re-running the check above first.
- A custom `app/entry.server.tsx` renders with `renderToReadableStream`. This is needed anyway to pass the per-request CSP nonce.
- The production server is `apps/web/server.ts` on `Bun.serve`. It serves static assets, applies the §17.4 headers, checks `Origin` on POST, resolves the client IP behind trusted proxies, and hands everything else to React Router.

## Consequences

- One runtime and one toolchain for the whole workspace; the web image follows the server image's pattern (non-root, tini, pinned base).
- Fallback: the build is runtime-neutral, and the same `build/` runs on Node 22 LTS. If a future Bun release breaks SSR, switch `server.ts` to `@react-router/node` and the image's base to Node LTS; no app code changes.
- React Router's `<ScrollRestoration>` is not used. React re-assigns its inline script through `innerHTML`, which the Trusted Types policy (§17.4) blocks. `NavigationFocus` restores scroll position and moves focus to the page heading after client navigations instead.
