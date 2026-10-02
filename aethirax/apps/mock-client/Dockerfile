# syntax=docker/dockerfile:1.7
# TEST FIXTURE image: mock product + mail sink for local development and
# end-to-end tests. Never deployed.
ARG BUN_IMAGE=oven/bun:1.3.13-alpine
FROM ${BUN_IMAGE}
WORKDIR /app
COPY package.json bun.lock ./
COPY apps/server/package.json apps/server/package.json
COPY apps/web/package.json apps/web/package.json
COPY apps/mock-client/package.json apps/mock-client/package.json
COPY packages/proto/package.json packages/proto/package.json
COPY packages/contracts/package.json packages/contracts/package.json
RUN bun install --frozen-lockfile --production --filter @aethirax/mock-client
COPY apps/mock-client/src apps/mock-client/src
WORKDIR /app/apps/mock-client
USER bun
EXPOSE 4100 4200
CMD ["bun", "src/main.ts"]
