# vscan build targets.
#
# Every target is safe to run on a fresh checkout: a target whose inputs do
# not exist yet says so and succeeds.
#
# One target deletes files. "clean" removes the built binary and the dist
# directory below this Makefile's own directory, and nothing else. No other
# target deletes anything.
#
# "make help" lists the targets.

GO      ?= go
PYTHON  ?= python3
DOCKER  ?= docker
BIN     := bin/vscan
IMAGE   ?= vscan:dev
KEY_ID  ?= dev-1

# Directory of this Makefile, with a trailing slash. Used where a path must
# not depend on the working directory.
ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

DETECTIONS := $(wildcard content/detections/*.json)
EXAMPLES   := $(wildcard examples/detections/*.json)

# The pipeline (vforge), run from the checkout without installing it. Its
# dependencies must be installed: pip install -e "./pipeline[dev]".
# VSCAN_BIN tells the assemble and release stages which scanner binary lints
# a detection. With --require-vscan they refuse to go on without it.
VFORGE ?= PYTHONPATH="$(ROOT)pipeline$(if $(PYTHONPATH),:$(PYTHONPATH),)" VSCAN_BIN="$(ROOT)$(BIN)" $(PYTHON) -m vforge.cli

# Pipeline inputs.
#   WORK    work directory (git-ignored)
#   SOURCE  where candidates come from: ids, kev or delta
#   IDS     CVE ids separated by spaces
#   LIMIT   most candidates to process in one run
#   BASE    branch that proposals are made against (default: the default branch)
#   REVOKE  detection ids to add to the index's revoked list at release
#   RELEASE_ARGS  extra options for "vforge release", for example --expires-days 30
WORK   ?= work
SOURCE ?= ids
IDS    ?=
LIMIT  ?= 3
BASE   ?=
REVOKE ?=
RELEASE_ARGS ?=

# Image labels. Extra "docker build" options, for example a proxy and its CA:
#   make docker DOCKER_BUILD_ARGS="--network host --build-arg HTTPS_PROXY=$$HTTPS_PROXY --secret id=build_ca,src=/path/to/ca-bundle.crt"
VERSION  ?= $(shell sed -n 's/^const EngineVersion = "\(.*\)"$$/\1/p' internal/model/doc.go 2>/dev/null)
REVISION ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
CREATED  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
DOCKER_BUILD_ARGS ?=

# Extra options for the lab harness.
E2E_ARGS ?=

.PHONY: all help build test vet fmt-check schema-check lint-content lint-examples \
	check-packaging pytest dev-keys content-release-dev content-release \
	content-draft content-publish docker e2e clean

all: vet test build

## help: list the targets
help:
	@sed -n 's/^## /  /p' $(firstword $(MAKEFILE_LIST))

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

## lint-examples: lint the worked example detections in examples/detections
lint-examples: build
ifeq ($(strip $(EXAMPLES)),)
	@echo "lint-examples: no detections in examples/detections"
else
	$(BIN) lint $(EXAMPLES)
endif

## check-packaging: check the Dockerfile, compose files, workflows, examples and docs
# The second command is the checker's own test: it breaks a copy of the files
# one rule at a time and expects each break to be reported.
check-packaging:
	$(PYTHON) .github/scripts/check_packaging.py
	$(PYTHON) .github/scripts/test_check_packaging.py

## pytest: run the pipeline tests (no network, no API key)
pytest:
	@if [ -f pipeline/pyproject.toml ]; then \
		cd pipeline && $(PYTHON) -m pytest -q; \
	else echo "pytest: pipeline/ has no pyproject.toml yet"; fi

## dev-keys: generate a development signing key pair under .dev-keys/ (git-ignored)
dev-keys:
	@if [ -f .dev-keys/$(KEY_ID).private.json ]; then \
		echo "dev-keys: .dev-keys/$(KEY_ID).private.json already exists"; \
	else $(GO) run ./internal/tools/devkeys -out .dev-keys -key-id $(KEY_ID); fi

## content-release-dev: rebuild content/index.json and sign it with the development key
# The release stage lints every detection with bin/vscan first, refuses
# drafts, and writes the public key to content/keys/$(KEY_ID).json when it is
# not there yet. Never serve content signed this way to scanners you do not
# own.
content-release-dev: build dev-keys
	@if [ ! -f pipeline/pyproject.toml ]; then \
		echo "content-release-dev: pipeline/ has no pyproject.toml yet"; \
	else \
		set -e; \
		$(VFORGE) release --content content --key-file .dev-keys/$(KEY_ID).private.json --require-vscan \
			$(foreach id,$(REVOKE),--revoke $(id)) $(RELEASE_ARGS); \
		echo "content-release-dev: content/index.json is signed with development key $(KEY_ID)"; \
		echo "content-release-dev: check it with: $(BIN) content pull --source content --trust content/keys --state <empty directory>"; \
	fi

## content-release: rebuild and sign content/index.json with the key in VFORGE_SIGNING_KEY (CI)
content-release: build
	@if [ -z "$$VFORGE_SIGNING_KEY" ]; then \
		echo "content-release: VFORGE_SIGNING_KEY is not set"; exit 2; fi
	$(VFORGE) release --content content --require-vscan \
		$(foreach id,$(REVOKE),--revoke $(id)) $(RELEASE_ARGS)

## content-draft: run the pipeline up to assembled detections in WORK, without publishing
# Calls the model unless VFORGE_BACKEND=replay. Exit status 1 means that some
# candidates were blocked or failed: WORK/run.json says which and why.
content-draft: build
	$(VFORGE) run --work $(WORK) --source $(SOURCE) --limit $(LIMIT) \
		$(foreach id,$(IDS),--id $(id)) --dry-run --require-vscan

## content-publish: open one pull request per detection in IDS, from WORK (needs git, gh and a token)
# Never the default branch, never signed.
content-publish:
	$(VFORGE) publish --work $(WORK) --repo . $(if $(BASE),--base $(BASE),) \
		$(foreach id,$(IDS),--id $(id))

## docker: build the scanner image
docker:
	$(DOCKER) build \
		$(if $(VERSION),--build-arg VERSION=$(VERSION),) \
		--build-arg REVISION=$(REVISION) \
		--build-arg CREATED=$(CREATED) \
		$(DOCKER_BUILD_ARGS) -t $(IMAGE) .

## e2e: run the lab end-to-end harness (needs Docker, the image from "make docker" and signed content)
# E2E_ARGS passes options through, for example E2E_ARGS="--fixtures ssh-vuln --modes docker".
e2e: build
	@if [ -x lab/run.sh ]; then \
		lab/run.sh --binary $(BIN) --image $(IMAGE) $(E2E_ARGS); \
	elif [ -f lab/e2e.py ]; then \
		$(PYTHON) lab/e2e.py --binary $(BIN) --image $(IMAGE) $(E2E_ARGS); \
	else echo "e2e: the lab harness does not exist yet"; fi

## clean: remove the built binary and the dist directory
# Fixed paths below this Makefile's directory. It does not touch .dev-keys,
# work, content, state or reports.
clean:
	rm -f "$(ROOT)bin/vscan"
	rm -rf "$(ROOT)dist"
