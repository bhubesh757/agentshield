# AgentShield developer entry points (owner: kenji). See docs/deployment.md.
SHELL := /bin/bash
.DEFAULT_GOAL := help
PY      := backend/.venv/bin/python
COMPOSE := docker compose

.PHONY: help env env-demo venv dev test test-unit test-integration test-obs test-mock lint compose-check up down logs demo bypass-check obs-up

help: ## list targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

env: ## create .env, APP_ENV=production, random secrets (never overwrites)
	./scripts/gen-env.sh

env-demo: ## create .env for the demo: APP_ENV=development (explicit opt-in), random secrets
	./scripts/gen-env.sh --demo

venv: ## create backend/.venv with dev deps
	test -x $(PY) || python3.11 -m venv backend/.venv
	$(PY) -m pip install -e "backend[dev]"

dev: ## run api + mock-mcp + dashboard locally without Docker
	./scripts/dev.sh

test: test-unit test-integration test-mock ## all tests (integration uses pgserver locally)

test-unit: ## unit tests, no database
	cd backend && .venv/bin/python -m pytest -m "not pg" -q

test-integration: ## DB tests on real Postgres (pgserver locally, or AGENTSHIELD_TEST_DATABASE_URL)
	cd backend && .venv/bin/python -m pytest -m pg -q

test-obs: ## observability module tests
	cd backend && .venv/bin/python -m pytest tests/observability -q

test-mock: ## mock MCP server tests
	$(PY) -m pytest mock_mcp/tests -q

lint: ## ruff + dashboard eslint
	backend/.venv/bin/ruff check backend mock_mcp demo scripts
	cd dashboard && npm run lint

compose-check: ## validate compose + isolation/hardening/D-024/D-032 policy (no daemon needed)
	$(COMPOSE) --env-file .env.example --profile '*' config -q
	python3 scripts/check_compose.py --env-file .env.example

up: ## build and start the stack (needs .env: make env or make env-demo)
	@test -f .env || { echo "no .env: run 'make env-demo' (demo) or 'make env' (production mode)"; exit 1; }
	$(COMPOSE) up -d --build --wait

down: ## stop the stack (keeps volumes; use 'docker compose down -v' to wipe data)
	$(COMPOSE) --profile '*' down

logs: ## follow logs
	$(COMPOSE) logs -f --tail 100

demo: ## run demo scenarios A-E against the running stack
	$(COMPOSE) --profile demo run --rm demo-agent

bypass-check: ## prove mock-mcp/postgres are unreachable from the agent network
	$(COMPOSE) --profile test run --rm bypass-check

obs-up: ## start prometheus (127.0.0.1:9090) + grafana (127.0.0.1:3000)
	$(COMPOSE) --profile observability up -d
