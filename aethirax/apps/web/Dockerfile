# syntax=docker/dockerfile:1.7
# ─────────────────────────────────────────────────────────────────────────────
# Aethirax hosted web UI (React Router v7, SSR on Bun — ADR 0006).
# Build context MUST be the workspace root (aethirax/):
#   docker build -f apps/web/Dockerfile .
# ─────────────────────────────────────────────────────────────────────────────

ARG BUN_IMAGE=oven/bun:1.3.13-alpine

# Every workspace manifest: the frozen lockfile covers the whole workspace.
FROM ${BUN_IMAGE} AS manifests
WORKDIR /app
COPY package.json bun.lock ./
COPY apps/server/package.json apps/server/package.json
COPY apps/web/package.json apps/web/package.json
COPY apps/mock-client/package.json apps/mock-client/package.json
COPY packages/proto/package.json packages/proto/package.json
COPY packages/contracts/package.json packages/contracts/package.json

FROM manifests AS deps
RUN bun install --frozen-lockfile --filter @aethirax/web

FROM deps AS build
COPY tsconfig.base.json ./
COPY packages/contracts packages/contracts
COPY apps/web apps/web
WORKDIR /app/apps/web
RUN bunx --bun react-router build

FROM manifests AS prod-deps
RUN bun install --frozen-lockfile --production --filter @aethirax/web

FROM ${BUN_IMAGE} AS runner
RUN apk add --no-cache tini \
    && addgroup -g 10001 -S aethirax \
    && adduser -u 10001 -S aethirax -G aethirax
WORKDIR /app
ENV NODE_ENV=production PORT=3000
COPY --from=prod-deps --chown=aethirax:aethirax /app /app
COPY --chown=aethirax:aethirax packages/contracts /app/packages/contracts
COPY --from=build --chown=aethirax:aethirax /app/apps/web/build /app/apps/web/build
COPY --chown=aethirax:aethirax apps/web/server.ts /app/apps/web/server.ts
COPY --chown=aethirax:aethirax apps/web/server/pipeline.ts /app/apps/web/server/pipeline.ts
COPY --chown=aethirax:aethirax apps/web/app/lib/config.server.ts apps/web/app/lib/load-context.ts apps/web/app/lib/net.server.ts apps/web/app/lib/security-headers.server.ts /app/apps/web/app/lib/
WORKDIR /app/apps/web
USER aethirax
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["bun", "server.ts"]
