.PHONY: build test test-verbose vet fmt lint tidy clean install

GO ?= go
BIN_DIR := bin
POLICYC_BIN := $(BIN_DIR)/auspex-policyc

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
	rm -rf $(BIN_DIR)

install:
	$(GO) install ./cmd/auspex-policyc
