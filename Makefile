# vscan build targets. Every target is safe to run on a fresh checkout:
# a target whose inputs do not exist yet says so and succeeds.
# No target here deletes anything.

GO      ?= go
PYTHON  ?= python3
BIN     := bin/vscan
IMAGE   ?= vscan:dev
KEY_ID  ?= dev-1
DETECTIONS := $(wildcard content/detections/*.json)

.PHONY: all build test vet fmt-check schema-check lint-content pytest docker e2e dev-keys

all: vet test build

## build: compile the scanner into bin/vscan (static, no cgo)
build:
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN) ./cmd/vscan

## test: run the Go test suite
test:
	$(GO) test ./...

## vet: run go vet and fail on unformatted Go files
vet: fmt-check
	$(GO) vet ./...

fmt-check:
	@out="$$(gofmt -l cmd internal schema)"; \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

## schema-check: check the JSON Schemas and their fixtures with Python jsonschema
schema-check:
	$(PYTHON) schema/check.py

## lint-content: lint every detection in content/detections
lint-content: build
ifeq ($(strip $(DETECTIONS)),)
	@echo "lint-content: no detections in content/detections yet"
else
	$(BIN) lint $(DETECTIONS)
endif

## pytest: run the pipeline tests (no network, no API key)
pytest:
	@if [ -f pipeline/pyproject.toml ]; then \
		cd pipeline && $(PYTHON) -m pytest -q; \
	else echo "pytest: pipeline/ has no pyproject.toml yet"; fi

## docker: build the scanner image
docker:
	@if [ -f Dockerfile ]; then \
		docker build -t $(IMAGE) .; \
	else echo "docker: no Dockerfile yet"; fi

## e2e: run the lab end-to-end harness
e2e: build
	@if [ -x lab/run.sh ]; then \
		lab/run.sh; \
	else echo "e2e: lab/run.sh does not exist yet"; fi

## dev-keys: generate a development signing key pair under .dev-keys/ (git-ignored)
dev-keys:
	@if [ -f .dev-keys/$(KEY_ID).private.json ]; then \
		echo "dev-keys: .dev-keys/$(KEY_ID).private.json already exists"; \
	else $(GO) run ./internal/tools/devkeys -out .dev-keys -key-id $(KEY_ID); fi
