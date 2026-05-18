.PHONY: build test test-verbose vet fmt lint tidy clean install sbom sbom-go sbom-python release-sign

GO ?= go
BIN_DIR := bin
POLICYC_BIN := $(BIN_DIR)/auspex-policyc
SBOM_DIR := sbom
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

build: $(POLICYC_BIN)

$(POLICYC_BIN):
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "-s -w" -o $(POLICYC_BIN) ./cmd/auspex-policyc

test:
	$(GO) test ./...

test-verbose:
	$(GO) test -v ./...

test-cover:
	$(GO) test -cover ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

lint:
	golangci-lint run

tidy:
	$(GO) mod tidy

clean:
	rm -rf $(BIN_DIR) $(SBOM_DIR)

install:
	$(GO) install ./cmd/auspex-policyc

# v0.6 Phase 2 Federal Edition: CycloneDX SBOM emission.
#
# Mandated by EO 14028 Section 4 + NIST SP 800-218 SSDF. Two SBOMs:
#   - sbom/go-sbom.json     -- Go toolchain (go.mod + go.sum)
#   - sbom/python-sbom.json -- Python toolchain (python/sft/requirements.txt
#                              + bench/inspect/requirements.txt)
#
# Tooling: cyclonedx-gomod for Go, cyclonedx-py for Python. Both emit
# CycloneDX 1.5 JSON, the federal-procurement-default format.
#
# Install once on the build host:
#   go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest
#   pipx install cyclonedx-bom    # provides `cyclonedx-py`
#
# CI integrates this via .github/workflows/release.yml.
sbom: sbom-go sbom-python
	@echo "SBOMs written to $(SBOM_DIR)/"

sbom-go:
	@mkdir -p $(SBOM_DIR)
	@command -v cyclonedx-gomod >/dev/null 2>&1 || { \
		echo "cyclonedx-gomod not found. Install: go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest"; \
		exit 1; \
	}
	cyclonedx-gomod mod -json -output $(SBOM_DIR)/go-sbom.json
	@echo "Go SBOM: $(SBOM_DIR)/go-sbom.json"

sbom-python:
	@mkdir -p $(SBOM_DIR)
	@command -v cyclonedx-py >/dev/null 2>&1 || { \
		echo "cyclonedx-py not found. Install: pipx install cyclonedx-bom"; \
		exit 1; \
	}
	@for req in python/sft/requirements.txt bench/inspect/requirements.txt ; do \
		if [ -f "$$req" ]; then \
			out="$(SBOM_DIR)/python-$$(echo $$req | sed 's|/|-|g' | sed 's|\.txt||')-sbom.json"; \
			cyclonedx-py requirements -i $$req -o $$out --output-format JSON 2>/dev/null || \
				cyclonedx-py r -i $$req -o $$out --output-format JSON ; \
			echo "Python SBOM: $$out"; \
		fi ; \
	done

# v0.6 Phase 2 Federal Edition: cosign-signed release artifacts.
#
# Sigstore cosign signs every release binary with the project's release
# key. Verification: cosign verify-blob --signature <sig> <binary>.
# Public keys distributed via the auspex release notes + a stable URL.
#
# Triggered by .github/workflows/release.yml on tag push; this target
# also lets operators reproduce the signed artifact set locally.
#
# Install once: go install github.com/sigstore/cosign/v2/cmd/cosign@latest
release-sign:
	@command -v cosign >/dev/null 2>&1 || { \
		echo "cosign not found. Install: go install github.com/sigstore/cosign/v2/cmd/cosign@latest"; \
		exit 1; \
	}
	@if [ -z "$$COSIGN_KEY" ]; then \
		echo "COSIGN_KEY env var required (path to cosign private key)"; \
		exit 1; \
	fi
	@for bin in $(BIN_DIR)/* ; do \
		test -f "$$bin" || continue ; \
		cosign sign-blob --key $$COSIGN_KEY --output-signature "$$bin.sig" "$$bin" ; \
		echo "Signed: $$bin -> $$bin.sig" ; \
	done
