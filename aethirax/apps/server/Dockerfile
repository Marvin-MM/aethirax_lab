# syntax=docker/dockerfile:1.7
# ─────────────────────────────────────────────────────────────────────────────
# Aethirax server image.
# Build context MUST be the workspace root (aethirax/):
#   docker build -f apps/server/Dockerfile .
# Targets:
#   dev      — source + dev deps, hot reload (used by infra/docker compose)
#   migrate  — one-off `prisma migrate deploy` job (never run on app start)
#   runner   — production image (default)
# ─────────────────────────────────────────────────────────────────────────────

ARG BUN_IMAGE=oven/bun:1.3.13-alpine

# ── deps: install the whole workspace from the frozen lockfile ──────────────
FROM ${BUN_IMAGE} AS deps
WORKDIR /app
COPY package.json bun.lock ./
COPY apps/server/package.json apps/server/package.json
COPY apps/web/package.json apps/web/package.json
COPY apps/mock-client/package.json apps/mock-client/package.json
COPY packages/proto/package.json packages/proto/package.json
COPY packages/contracts/package.json packages/contracts/package.json
RUN bun install --frozen-lockfile --filter @aethirax/server

# ── source: workspace sources + generated Prisma client ─────────────────────
FROM deps AS source
COPY tsconfig.base.json ./
COPY packages/proto packages/proto
COPY packages/contracts packages/contracts
COPY apps/server apps/server
WORKDIR /app/apps/server
# Generates the Prisma client into src/generated/prisma (bundled into dist).
# prisma generate needs a syntactically valid URL but never connects.
RUN DATABASE_URL=postgresql://build:build@localhost:5432/build bunx --bun prisma generate

FROM source AS dev
ENV NODE_ENV=development
EXPOSE 5000 5001 50051
CMD ["bun", "--hot", "run", "src/main.ts"]

FROM source AS migrate
ENV NODE_ENV=production
CMD ["bunx", "--bun", "prisma", "migrate", "deploy"]

FROM source AS builder
RUN bun run build

# ── production dependencies only ────────────────────────────────────────────
FROM ${BUN_IMAGE} AS prod-deps
WORKDIR /app
COPY package.json bun.lock ./
COPY apps/server/package.json apps/server/package.json
COPY apps/web/package.json apps/web/package.json
COPY apps/mock-client/package.json apps/mock-client/package.json
COPY packages/proto/package.json packages/proto/package.json
COPY packages/contracts/package.json packages/contracts/package.json
RUN bun install --frozen-lockfile --production --filter @aethirax/server

# ── runner ──────────────────────────────────────────────────────────────────
FROM ${BUN_IMAGE} AS runner
RUN apk add --no-cache tini \
    && addgroup -g 10001 -S aethirax \
    && adduser -u 10001 -S aethirax -G aethirax
WORKDIR /app
ENV NODE_ENV=production \
    PORT=5000 \
    INTERNAL_API_PORT=5001 \
    GRPC_PORT=50051
COPY --from=prod-deps --chown=aethirax:aethirax /app /app
COPY --chown=aethirax:aethirax packages/proto /app/packages/proto
COPY --chown=aethirax:aethirax packages/contracts /app/packages/contracts
COPY --from=builder --chown=aethirax:aethirax /app/apps/server/dist /app/apps/server/dist
WORKDIR /app/apps/server
USER aethirax
EXPOSE 5000 5001 50051
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD wget -qO- http://127.0.0.1:5000/health/live || exit 1
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["bun", "run", "dist/main.js"]
