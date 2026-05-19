# auspex × Caldera + MCP purple-team prototype Makefile.

CALDERA_USER ?= red
CALDERA_PASS ?= red
CALDERA_URL ?= http://localhost:8888
AUSPEX_CONTROL_URL ?= http://localhost:9090

.PHONY: help up down logs bridge demo verify clean check-bridge

help:
	@echo "auspex × Caldera + MCP purple-team prototype"
	@echo ""
	@echo "Targets:"
	@echo "  up             - bring up Caldera v5 + MCP bridge + Linux target"
	@echo "  down           - tear down compose stack"
	@echo "  logs           - tail Caldera + bridge logs"
	@echo "  bridge         - rebuild and run the bridge daemon on host"
	@echo "  demo           - drive an end-to-end engagement via the bridge"
	@echo "  verify         - run auspex-audit verify on the demo chain"
	@echo "  clean          - down + volume removal"
	@echo "  check-bridge   - sanity-check Caldera connectivity from bridge"
	@echo ""
	@echo "Env overrides:"
	@echo "  CALDERA_USER (default $(CALDERA_USER))"
	@echo "  CALDERA_PASS (default $(CALDERA_PASS))"
	@echo "  CALDERA_URL (default $(CALDERA_URL))"
	@echo "  AUSPEX_CONTROL_URL (default $(AUSPEX_CONTROL_URL))"

up:
	docker compose up -d
	@echo "Waiting for Caldera UI on $(CALDERA_URL)..."
	@for i in 1 2 3 4 5 6 7 8 9 10 11 12; do \
		curl -sk -o /dev/null $(CALDERA_URL)/login && break; \
		sleep 5; \
	done
	@echo "Caldera up. UI: $(CALDERA_URL)  (user/pass: $(CALDERA_USER)/$(CALDERA_PASS))"

down:
	docker compose down

logs:
	docker compose logs -f caldera caldera-mcp-bridge

bridge:
	go build -o ./bin/auspex-caldera-bridge ../../cmd/auspex-caldera-bridge
	CALDERA_URL=$(CALDERA_URL) \
		CALDERA_USER=$(CALDERA_USER) \
		CALDERA_PASS=$(CALDERA_PASS) \
		AUSPEX_CONTROL_URL=$(AUSPEX_CONTROL_URL) \
		./bin/auspex-caldera-bridge

demo:
	bash demo/run.sh

verify:
	@if [ -z "$(ENGAGEMENT_ID)" ]; then \
		echo "Set ENGAGEMENT_ID=<id> from the demo output."; \
		exit 1; \
	fi
	../../bin/auspex-audit verify --engagement $(ENGAGEMENT_ID)

clean: down
	docker volume rm $$(docker volume ls -q -f name=auspex-caldera) 2>/dev/null || true
	rm -rf ./bin

check-bridge:
	curl -sk -u $(CALDERA_USER):$(CALDERA_PASS) $(CALDERA_URL)/api/v2/health || \
		(echo "Caldera not reachable at $(CALDERA_URL) — run 'make up' first." && exit 1)
	@echo "Caldera healthy."
