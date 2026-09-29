# =============================================================================
# Aethirax server Makefile — thin wrappers around package.json scripts.
# Run from apps/server. Compose lives in ../../infra/docker.
# =============================================================================

COMPOSE := docker compose -f ../../infra/docker/docker-compose.yml

.PHONY: dev build test test-unit test-integration typecheck lint \
        db-migrate db-migrate-dev db-generate db-reset db-studio \
        docker-up docker-up-infra docker-down docker-down-volumes docker-logs docker-ps clean setup

dev:              ; bun run dev
build:            ; bun run build
typecheck:        ; bun run typecheck
lint:             ; bun run lint
test:             ; bun run test
test-unit:        ; bun run test:unit
test-integration: ; bun run test:integration

db-migrate:       ; bun run db:migrate
db-migrate-dev:   ; bun run db:migrate:dev
db-generate:      ; bun run db:generate
db-reset:         ; bun run db:reset
db-studio:        ; bun run db:studio

docker-up:           ; $(COMPOSE) up -d --build
docker-up-infra:     ; $(COMPOSE) up -d postgres redis
docker-down:         ; $(COMPOSE) down
docker-down-volumes: ; $(COMPOSE) down -v
docker-logs:         ; $(COMPOSE) logs -f server
docker-ps:           ; $(COMPOSE) ps

clean:
	rm -rf dist

setup:
	cp -n .env.example .env || true
	cd ../.. && bun install
	bun run db:generate
	@echo "Setup complete. Edit .env, then: make docker-up-infra && make db-migrate"
