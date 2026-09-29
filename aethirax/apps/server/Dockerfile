# ─────────────────────────────────────────────
# Multi-stage Dockerfile for Auth Service
# ─────────────────────────────────────────────

# ── Stage 1: Install dependencies + generate Prisma ──────
FROM oven/bun:1.3.13-alpine AS deps
WORKDIR /app

COPY package.json bun.lock ./
COPY prisma ./prisma/

RUN bun install --frozen-lockfile

# Generate the Prisma client
ENV DATABASE_URL=postgresql://dummy:dummy@localhost:5432/dummy
RUN bunx prisma generate

# ── Stage 2: Build the standard JS output ────────────────
FROM oven/bun:1.3.13-alpine AS builder
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY package.json bun.lock tsconfig.json prisma.config.ts ./
COPY src ./src
COPY proto ./proto
COPY prisma ./prisma

# Use your exact package.json build script
RUN bun run build

# ── Stage 3: Production Image ────────────────────────────
FROM oven/bun:1.3.13-alpine AS runner
WORKDIR /app

RUN apk add --no-cache tini \
    && addgroup -g 10001 -S appgroup \
    && adduser -u 10001 -S appuser -G appgroup

ENV NODE_ENV=production
ENV PORT=5000
ENV GRPC_PORT=50051

# Copy essential files for runtime
COPY --from=deps /app/node_modules ./node_modules
COPY package.json prisma.config.ts ./
COPY prisma ./prisma
COPY proto ./proto

# Copy the built javascript from the dist folder
COPY --from=builder /app/dist ./dist

RUN chown -R appuser:appgroup /app

USER appuser

EXPOSE 5000 50051

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD wget -qO- http://localhost:5000/health/live || exit 1

ENTRYPOINT ["/sbin/tini", "--"]

# Run the compiled javascript file directly
CMD ["bun", "run", "dist/main.js"]