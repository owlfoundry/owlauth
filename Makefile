DEV_COMPOSE := docker compose --file dev/compose.yml

.PHONY: install
install: ## Install locked Rust, hosted-web, SDK, and docs dependencies
	@cargo fetch --locked
	@pnpm --filter @owlauth/client --filter @owlauth/docs --filter @owlauth/server-web install --frozen-lockfile
	@uv sync --locked

.PHONY: format
format: ## Format Rust and Python SDK sources
	@cargo fmt --all
	@uv run --locked ruff format sdks/python

.PHONY: check
check: ## Check Rust, OpenAPI, hosted web, SDKs, release versions, and Markdown links
	@cargo fmt --all -- --check
	@cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
	@$(MAKE) openapi
	@pnpm --filter @owlauth/server-web run contracts:check
	@$(MAKE) web-check
	@pnpm --filter @owlauth/client check
	@uv run --locked ruff check sdks/python
	@uv run --locked ruff format --check sdks/python
	@python3 scripts/release/prepare_release.py --check
	@python3 scripts/check-markdown-links.py
	@python3 scripts/test-grafana-dashboard.py

.PHONY: test
test: ## Run workspace, SDK, and script tests
	@cargo test --workspace --locked
	@pnpm --filter @owlauth/client test
	@uv run --locked pytest
	@$(MAKE) test-scripts

.PHONY: test-pg
test-pg: ## Run workspace tests with Docker-backed PostgreSQL 17 required
	@OWLAUTH_REQUIRE_DOCKER=1 cargo test --workspace --locked

.PHONY: test-scripts
test-scripts: ## Run tooling, installer, release, and packaging smoke tests
	@set -e; for test in scripts/test-dev-env.py scripts/test-grafana-dashboard.py scripts/release/test-*.py; do python3 "$$test"; done
	@set -e; for test in scripts/test-installers.sh scripts/release/test-*.sh; do bash "$$test"; done
	@$(MAKE) package-check

.PHONY: package-check
package-check: ## Build and smoke-test the five Rust crates and the TypeScript and Python distributions
	@scripts/test-server-package.sh
	@scripts/test-cli-package.sh
	@scripts/test-rust-sdk-package.sh
	@scripts/test-typescript-package.sh
	@scripts/test-python-package.sh

.PHONY: build
build: ## Build release binaries, SDK distributions, and docs
	@cargo build --release --locked --package owlauth-server --package owlauth-cli
	@cargo package --locked --allow-dirty --manifest-path sdks/rust/Cargo.toml
	@scripts/test-typescript-package.sh target/dist
	@uv build --no-sources --no-create-gitignore --package owlauth-client --out-dir target/dist
	@$(MAKE) docs-build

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

.PHONY: docs
docs: ## Serve the documentation locally
	@pnpm --filter @owlauth/docs dev

.PHONY: docs-build
docs-build: ## Build the public documentation
	@pnpm --filter @owlauth/docs build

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
