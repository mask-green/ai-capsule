SHELL := /bin/bash

.PHONY: help init config build up down check test e2e lint

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

init: ## Generate persistent machine-id, unique locally-administered MAC, and .env
	python3 scripts/init_identity.py

config: ## Render containers/gateway/xray.json (0600) & nftables.conf from config/.relay-client.json
	python3 scripts/generate_gateway_config.py

build: init config ## Initialize identity, render gateway rules, and build all 3 container images
	docker compose build

up: ## Run pre-flight checks and start all 3 capsule containers
	./bin/capsule-us up

down: ## Stop capsule containers (refuses if an interactive session is active)
	./bin/capsule-us down

check: ## Run the full 28/28 security, network, and workspace hygiene audit
	./bin/capsule-us check

lint: ## Validate Bash/POSIX shell syntax and compile Python modules
	bash -n bin/capsule-us bin/capsule-us-browser bin/capsule-us-daily-audit \
		containers/workspace/claude-cli-guard containers/workspace/entrypoint.sh \
		containers/workspace/open-url-hint relay/ip-pin-watchdog.sh tests/e2e_and_killswitch.sh
	sh -n containers/gateway/entrypoint.sh containers/tproxy/entrypoint.sh
	python3 -m py_compile containers/workspace/content-guard.py \
		scripts/generate_gateway_config.py scripts/init_identity.py \
		scripts/diff_cli_flags.py tests/test_guards.py tests/test_redteam_adversarial.py

test: lint ## Run offline unit tests for content-guard, CLI wrapper, and config renderer
	python3 -m unittest discover -s tests -v

e2e: ## Run live 3-container E2E and active `pkill xray` kill-switch verification
	./tests/e2e_and_killswitch.sh
