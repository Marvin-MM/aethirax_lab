# =============================================================================
# Auth Service Makefile
# =============================================================================

.PHONY: dev build test test-unit test-integration db-migrate db-generate db-push \
        docker-up docker-down docker-logs proto-gen lint typecheck clean

# ---- Development ------------------------------------------------------------
dev:
	bun run src/main.ts

dev-watch:
	bun --hot run src/main.ts

# ---- Build ------------------------------------------------------------------
build:
	bun build src/main.ts --outdir dist --target bun

typecheck:
	bunx tsc --noEmit

lint:
	bunx eslint src/ --ext .ts

# ---- Testing ----------------------------------------------------------------
test:
	bun test

test-unit:
	bun test tests/unit/

test-integration:
	bun test tests/integration/ --timeout 30000

# ---- Database ---------------------------------------------------------------
db-migrate:
	bunx --bun prisma migrate deploy

db-migrate-dev:
	bunx --bun prisma migrate dev

db-generate:
	bunx --bun prisma generate

db-push:
	bunx --bun prisma db push

db-studio:
	bunx --bun prisma studio

db-reset:
	bunx --bun prisma migrate reset --force

# ---- Proto ------------------------------------------------------------------
proto-gen:
	bunx proto-loader-gen-types --longs=String --enums=String --defaults \
		--oneofs --grpcLib=@grpc/grpc-js --outDir=src/proto/ proto/auth.proto

# ---- Docker -----------------------------------------------------------------
docker-up:
	docker compose up -d --build

docker-up-infra:
	docker compose up -d postgres redis

docker-down:
	docker compose down

docker-down-volumes:
	docker compose down -v

docker-logs:
	docker compose logs -f auth-service

docker-logs-all:
	docker compose logs -f

docker-ps:
	docker compose ps

# ---- Clean ------------------------------------------------------------------
clean:
	rm -rf dist node_modules .prisma

# ---- Setup (first-time) -----------------------------------------------------
setup:
	cp .env.example .env
	bun install
	make db-generate
	@echo "✅ Setup complete. Edit .env with your credentials then run: make docker-up-infra && make db-migrate-dev"
