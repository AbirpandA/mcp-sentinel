# MCP Sentinel: one-word commands for everything.  Run `make` to list them.
#
# Two ways to run:
#   Local  (Go + Node installed):   make setup, make demo, make scan, ...
#   Docker (only Docker installed): make up, make docker-scan, make down
#
# The engine is a separate tool from the demo: `make engine-image` and
# `make audit POLICY=path/to/roles.yaml` run it against your own API.

POLICY  ?= sandbox/roles.yaml
ARGS    ?=
DB      ?= .demo/sentinel.db
AUDIT   := engine/bin/audit
ENGINE_IMAGE := mcp-sentinel/engine

.DEFAULT_GOAL := help
.PHONY: help setup build engine test check \
        sandbox sandbox-patched scan scan-details serve dashboard \
        demo demo-check demo-stop video fixture \
        up down logs ps docker-scan engine-image audit clean

help: ## List the commands
	@echo "MCP Sentinel"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  make %-16s %s\n", $$1, $$2}'
	@echo ""
	@echo "Variables: POLICY=$(POLICY)  DB=$(DB)  ARGS=$(ARGS)"

# ---- Local: setup, build, test ----------------------------------------------

setup: ## Install dependencies and build the engine (first time)
	cd sandbox && npm install
	cd dashboard && npm install
	cd scripts && npm install
	$(MAKE) engine

engine: ## Build the engine binary (engine/bin/audit)
	cd engine && go build -o bin/audit ./cmd/audit

build: engine ## Build the engine, the demo target and the dashboard
	cd sandbox && npm run build
	cd dashboard && npm run build

test: ## Run every module's checks (same as CI)
	cd engine && go vet ./... && go test -count=1 -race ./... && go build ./...
	cd sandbox && npm run build && npm run smoke
	cd dashboard && npm test && npm run typecheck && npm run build

check: test fixture ## test + the real-SDK CVE check

# ---- Local: run things --------------------------------------------------------

sandbox: ## Run the vulnerable demo target on :4000 (foreground)
	cd sandbox && npm run build && npm start

sandbox-patched: ## Run the demo target with every misconfiguration fixed
	cd sandbox && npm run build && npm run start:patched

scan: engine ## Scan once from the CLI (POLICY=..., ARGS="--json" etc.)
	@mkdir -p $(dir $(DB)); $(AUDIT) run --policy $(POLICY) --db $(DB) $(ARGS); code=$$?; echo ""; echo "audit exit code $$code (0 clean, 1 findings at or above --fail-on, 2 scan incomplete)"

scan-details: engine ## Scan once and print expected / observed / evidence / fix
	@mkdir -p $(dir $(DB)); $(AUDIT) run --policy $(POLICY) --db $(DB) --details $(ARGS); code=$$?; echo ""; echo "audit exit code $$code (0 clean, 1 findings at or above --fail-on, 2 scan incomplete)"

serve: engine ## Run the engine API on :8080 with demo controls (foreground)
	@mkdir -p $(dir $(DB))
	$(AUDIT) serve --policy $(POLICY) --db $(DB) --sandbox-url http://localhost:4000 $(ARGS)

dashboard: ## Run the dashboard dev server on :3000 (foreground)
	cd dashboard && npm run dev

# ---- Local: demo --------------------------------------------------------------

demo: ## Start sandbox + engine + dashboard in the background and verify every demo beat
	scripts/demo.sh start
	scripts/demo.sh check
	@echo ""
	@echo "Open http://localhost:3000 and press Run scan.  Stop with: make demo-stop"

demo-check: ## Re-run the 15-check demo preflight (and reset to a clean state)
	scripts/demo.sh check

demo-stop: ## Stop the background demo services
	scripts/demo.sh stop

video: ## Record the captioned backup video to .demo/backup-demo.webm (demo must be running)
	cd scripts && npm run record

fixture: ## Real-SDK proof: mcp==1.27.1 must fail, 1.27.2 must pass (fetches wheels once)
	@test -d fixtures/py-sdk-session/wheels || fixtures/py-sdk-session/fetch-wheels.sh
	fixtures/py-sdk-session/verify.sh

# ---- Docker -------------------------------------------------------------------

up: ## Docker: build and start the demo stack (sandbox, engine API, dashboard)
	docker compose up -d --build
	@echo ""
	@echo "Dashboard http://localhost:3000   Engine API http://localhost:8080   Demo target http://localhost:4000"
	@echo "Stop with: make down"

down: ## Docker: stop and remove the demo stack
	docker compose down

logs: ## Docker: follow the demo stack's logs
	docker compose logs -f

ps: ## Docker: show the demo stack's containers
	docker compose ps

docker-scan: ## Docker: one CLI scan of the demo target (stack must be up)
	@docker compose run --rm engine run --policy /policy/roles.yaml --details $(ARGS); code=$$?; echo ""; echo "audit exit code $$code (0 clean, 1 findings at or above --fail-on, 2 scan incomplete)"

engine-image: ## Docker: build only the engine image (mcp-sentinel/engine)
	docker build -t $(ENGINE_IMAGE) engine

audit: ## Docker: scan YOUR API with the engine image; keeps the exit code for CI (POLICY=...)
	docker run --rm --network host \
	  -v "$(abspath $(dir $(POLICY))):/policy:ro" -v mcp-sentinel-data:/data \
	  $(ENGINE_IMAGE) run --policy /policy/$(notdir $(POLICY)) $(ARGS)

# ---- Housekeeping -------------------------------------------------------------

clean: ## Remove build output (keeps .demo/, including the backup video)
	rm -rf engine/bin sandbox/dist dashboard/.next
