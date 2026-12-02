DEV_COMPOSE := docker compose --file dev/compose.yml

.PHONY: install
install: ## Fetch locked Rust dependencies
	@cargo fetch --locked

.PHONY: format
format: ## Format Rust sources
	@cargo fmt --all

.PHONY: check
check: ## Run formatting, Clippy, and OpenAPI export checks
	@cargo fmt --all -- --check
	@cargo clippy --workspace --all-targets --locked -- -D warnings
	@$(MAKE) openapi

.PHONY: test
test: ## Run workspace unit tests (and PostgreSQL tests when Docker is available)
	@cargo test --workspace --locked

.PHONY: test-pg
test-pg: ## Run workspace tests with Docker-backed PostgreSQL 17 required
	@OWLAUTH_REQUIRE_DOCKER=1 cargo test --workspace --locked

.PHONY: build
build: ## Build release owlauth-server binary
	@cargo build --release --locked --package owlauth-server

.PHONY: openapi
openapi: ## Export Runtime, Server, and Control OpenAPI 3.1 documents
	@mkdir -p target/openapi
	@cargo run --quiet --locked --package owlauth-types --bin export-openapi -- runtime target/openapi/runtime.json
	@cargo run --quiet --locked --package owlauth-types --bin export-openapi -- server target/openapi/server.json
	@cargo run --quiet --locked --package owlauth-types --bin export-openapi -- control target/openapi/control.json

.PHONY: web-contracts
web-contracts: ## Regenerate hosted-web OpenAPI TypeScript contracts
	@pnpm --filter @owlauth/server-web run contracts:generate

.PHONY: web-check
web-check: ## Run hosted-web boundary, lint, format, type, and unit checks
	@pnpm --filter @owlauth/server-web run check

.PHONY: web-build
web-build: ## Rebuild deterministic Runtime and Control hosted-web assets
	@pnpm --filter @owlauth/server-web run build

.PHONY: docker-build
docker-build: ## Build and smoke-test the local server container image
	@docker build --tag owlauth:dev .
	@scripts/docker/smoke-server-image.sh owlauth:dev

.PHONY: dev
dev: dev-check ## Start local PostgreSQL and run owlauth-server (Auth + Control)
	@set -e; \
		for key in $$(env | sed -n 's/^\(OWLAUTH_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$$key"; done; \
		set -a; . ./.env; set +a; \
		$(MAKE) dev-up; \
		exec cargo run --locked --package owlauth-server

.PHONY: dev-check
dev-check: ## Check local .env, Cargo, Docker, and Compose without starting services
	@python3 scripts/check-dev-env.py
	@command -v cargo >/dev/null || { echo "cargo is required; install the pinned Rust toolchain" >&2; exit 1; }
	@command -v docker >/dev/null || { echo "Docker with Compose v2 is required by make dev" >&2; exit 1; }
	@docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is required by make dev" >&2; exit 1; }
	@docker info >/dev/null 2>&1 || { echo "Docker is not running; start Docker Desktop or the Docker daemon" >&2; exit 1; }

.PHONY: dev-up
dev-up: ## Start local PostgreSQL 17
	@$(DEV_COMPOSE) up --detach --wait

.PHONY: dev-down
dev-down: ## Stop local PostgreSQL
	@$(DEV_COMPOSE) down --remove-orphans

.PHONY: dev-reset
dev-reset: ## Recreate local PostgreSQL and delete all local data
	@$(DEV_COMPOSE) down --volumes --remove-orphans
	@$(DEV_COMPOSE) up --detach --wait

.PHONY: dev-logs
dev-logs: ## Follow local PostgreSQL logs
	@$(DEV_COMPOSE) logs --follow --tail=100

.PHONY: dev-status
dev-status: ## Show local PostgreSQL status
	@$(DEV_COMPOSE) ps

.PHONY: dev-postgres
dev-postgres: ## Open psql in local PostgreSQL
	@$(DEV_COMPOSE) exec postgres psql --username "$${OWLAUTH_DEV_POSTGRES_USER:-owlauth}" --dbname "$${OWLAUTH_DEV_POSTGRES_DB:-owlauth}"

.PHONY: help
help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "; printf "Usage: make <target>\n\nTargets:\n"} /^[a-zA-Z_-]+:.*## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.DEFAULT_GOAL := help
