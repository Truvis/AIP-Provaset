# provaset build targets.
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
BIN     := bin/provaset
IMAGE   ?= provaset:dev
KEY_ID  ?= dev-1

# Development copy of the content: the detections of content/, signed with a
# development key. It is git-ignored, so that an index signed with a throwaway
# key cannot be committed by accident.
DEV_CONTENT := dist/content

# The lab signs its own copies, so that what "make content-release-dev" put into
# DEV_CONTENT, for example bundles of real feeds, never changes its results.
E2E_CONTENT := dist/e2e-content
LAB_CONTENT := dist/lab-content

# Directory of this Makefile, with a trailing slash. Used where a path must
# not depend on the working directory.
ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

DETECTIONS := $(sort $(wildcard content/detections/*.json content/detections/*/*/*.json))
EXAMPLES   := $(wildcard examples/detections/*.json)

# The pipeline (provaforge), run from the checkout without installing it. Its
# dependencies must be installed: pip install -e "./pipeline[dev]".
# PROVASET_BIN tells the assemble and release stages which scanner binary lints
# a detection. With --require-provaset they refuse to go on without it.
PROVAFORGE ?= PYTHONPATH="$(ROOT)pipeline$(if $(PYTHONPATH),:$(PYTHONPATH),)" PROVASET_BIN="$(ROOT)$(BIN)" $(PYTHON) -m provaforge.cli

# Pipeline inputs.
#   WORK    work directory (git-ignored)
#   SOURCE  where candidates come from: ids, kev or delta
#   IDS     CVE ids separated by spaces
#   LIMIT   most candidates to process in one run
#   BASE    branch that proposals are made against (default: the default branch)
#   REVOKE  detection ids to add to the index's revoked list at release
#   UNREVOKE  detection ids to take off that list
#   INDEX_OUT file that "content-release-index" writes the unsigned index to
#   PENDING   directory with the signed index of a release that is not merged yet
#   RELEASE_ARGS  extra options for "provaforge release", for example --expires-days 30
#   FEEDS_DIR     directory of the downloaded bulk feeds (git-ignored, about 700 MB)
#   GATHER        directory with what the makers of programs, Windows and devices said (git-ignored, about 150 MB)
#   GATHER_ARGS   extra options for "provaforge gather", for example --only windows
#   BUNDLES       directory with row bundles and their change report
#   BUNDLE_ARGS   extra options for "provaforge bundle", for example --only debian or --offline
#   LISTS         directory with the lists of public facts and their report
#   LIST_ARGS     extra options for "provaforge lists build", for example --only ports
#   CHECK_ARGS    extra options for "provaforge sources check", for example --every-open
#   BATCH         directory of a batch that a release takes: BATCH=dist/bundles for content-release-dev.
#                 No variable names who approved it. "make approve-batch" asks a person
#   DROP_BUNDLES  bundles in use that a release leaves out, for example rows/debian-12.jsonl.gz
WORK   ?= work
SOURCE ?= ids
IDS    ?=
LIMIT  ?= 3
BASE   ?=
REVOKE ?=
UNREVOKE ?=
INDEX_OUT ?= work/index.json
PENDING ?=
RELEASE_ARGS ?=
FEEDS_DIR ?= work/feeds
GATHER ?= work/gather
GATHER_ARGS ?=
BUNDLES ?= dist/bundles
BUNDLE_ARGS ?=
LISTS ?= dist/lists
LIST_ARGS ?=
CHECK_ARGS ?=
BATCH ?=
DROP_BUNDLES ?=

# Image labels. Extra "docker build" options, for example a proxy and its CA:
#   make docker DOCKER_BUILD_ARGS="--network host --build-arg HTTPS_PROXY=$$HTTPS_PROXY --secret id=build_ca,src=/path/to/ca-bundle.crt"
VERSION  ?= $(shell sed -n 's/^const EngineVersion = "\(.*\)"$$/\1/p' internal/model/doc.go 2>/dev/null)
REVISION ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
CREATED  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
DOCKER_BUILD_ARGS ?=

# Extra options for the two runs of the lab harness and for the demo.
E2E_ARGS  ?= --fixtures 'ssh-*,cups-*,nginx-vuln-*,nginx-own-unit,nginx-fixed-on,nginx-backport,alpine,rpm'
COVERAGE_ARGS ?=
CONSOLE_E2E_ARGS ?=
CONSOLE_BROWSER_ARGS ?=
KIT_ARGS ?=
DEMO_ARGS ?=

.PHONY: all help build test vet fmt-check schema-check lint-content lint-examples \
	check-packaging check-scripts pytest dev-keys content-release-dev content-release \
	content-release-index content-bundle content-lists sources-doc sources-check approve-batch approve-version-data lock content-draft content-publish docker e2e e2e-detections e2e-coverage console-e2e demo clean \
	console-demo console-ui-test readme-pictures console-browser console-kit

all: vet test build

## help: list the targets
help:
	@sed -n 's/^## /  /p' $(firstword $(MAKEFILE_LIST))

## build: compile the scanner into bin/provaset (static, no cgo)
build:
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN) ./cmd/provaset

## test: run the Go test suite
test:
	$(GO) test ./...

## vet: run go vet and fail on unformatted Go files
vet: fmt-check
	$(GO) vet ./...

fmt-check:
	@out="$$(gofmt -l cmd internal lab schema)"; \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

## console-demo: run the console with sample data on http://localhost:8041/demo
console-demo:
	$(GO) run ./internal/tools/consoledemo

## console-ui-test: open every console page in a browser (needs Playwright and PROVASET_AXE, see lab/console_ui/README.md)
console-ui-test:
	node lab/console_ui/check.js
	node lab/console_ui/check.js --no-script --widths 1440,390
	node lab/console_ui/behave.js

## readme-pictures: take the pictures of README.md again, into docs/images (needs Playwright)
readme-pictures:
	node lab/console_ui/pictures.js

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

.PHONY: lint-added lint-tests
ADDED_PART := dist/added
REAL_TESTS := $(sort $(filter-out %.proof.json,$(wildcard content/tests/*.json)))

## lint-tests: check that no real test could do harm and that each one has its proof (docs/REAL_TESTS.md)
lint-tests: build
ifeq ($(strip $(REAL_TESTS)),)
	@echo "lint-tests: no real tests in content/tests"
else
	$(BIN) lint-test $(REAL_TESTS)
endif
	PYTHONPATH="$(ROOT)pipeline" $(PYTHON) -m provaforge.realtests check --content content

## lint-added: lint the detections that a program has made and the ledger, as they go into the part that may only add
lint-added: build lint-tests
	PYTHONPATH="$(ROOT)pipeline" $(PYTHON) -m provaforge.ledger --content content check
	PYTHONPATH="$(ROOT)pipeline" $(PYTHON) -m provaforge.added build --content content --part $(ADDED_PART)
	$(BIN) lint --only-add $(ADDED_PART)/detections/*.json

## lint-examples: lint the worked example detections in examples/detections
lint-examples: build
ifeq ($(strip $(EXAMPLES)),)
	@echo "lint-examples: no detections in examples/detections"
else
	$(BIN) lint $(EXAMPLES)
endif

.PHONY: lint-taxonomy catalogue content-intel lint-intel

## content-intel: read the threat reports of tti.truv.is, write content/intel/tti.json and work/intel/report.md (needs the network)
# The first run asks for every report, about 6 minutes with one request a second.
# Later ones ask for what changed. INTEL_ARGS passes options through, for example
# INTEL_ARGS=--offline. Exit status 1 of provaforge means: the links are written, and
# the report has something to look at first.
INTEL_ARGS ?=
INTEL_WORK ?= work/intel
content-intel:
	$(PROVAFORGE) intel --content content --work "$(INTEL_WORK)" $(INTEL_ARGS)

## lint-intel: check the links to threat reports, the decisions about them and our own claims about attacks (no network)
lint-intel:
	$(PROVAFORGE) intel --check --content content
	$(PROVAFORGE) attacks check --content content

## lint-taxonomy: check ids, places and words of the detections against content/taxonomy.yaml
lint-taxonomy:
	$(PROVAFORGE) catalogue --check --content content

## catalogue: build the searchable catalogue and the coverage list in dist/catalogue, signed with the development key
# A list of work in progress. CATALOGUE_ARGS passes options through, for example
# CATALOGUE_ARGS="--index dist/content" for the catalogue of a signed release or
# CATALOGUE_ARGS="--bundles dist/bundles" to count what the feeds cover.
CATALOGUE_ARGS ?=
catalogue: dev-keys
	$(PROVAFORGE) catalogue --content content --out dist/catalogue --key-file .dev-keys/$(KEY_ID).private.json $(CATALOGUE_ARGS)

.PHONY: lint-fingerprints outside-lab outside-record

## lint-fingerprints: try every rule for recognising devices on every recording
lint-fingerprints:
	$(GO) run ./internal/tools/fingerprints check

## outside-lab: prove on a real wire what the search for devices sends (needs Docker and root)
outside-lab:
	$(PYTHON) lab/outside/run.py

## outside-record: record what real servers say, in containers (needs Docker). RELEASES="debian-13" for one of them
RELEASES ?=
outside-record:
	$(PYTHON) lab/outside/record.py $(RELEASES)

## check-packaging: check the Dockerfile, compose files, workflows, examples and docs
# The second command is the checker's own test: it breaks a copy of the files
# one rule at a time and expects each break to be reported.
check-packaging:
	$(PYTHON) .github/scripts/check_packaging.py
	$(PYTHON) .github/scripts/test_check_packaging.py

## check-scripts: test the scripts in scripts/ with stand-ins for Docker (no Docker, no root, no network)
# "make check-packaging" reads the same scripts for what they must never do,
# and runs shellcheck on them when it is installed.
check-scripts:
	$(PYTHON) scripts/tests/test_scripts.py
	$(PYTHON) scripts/tests/test_console.py
	$(PYTHON) scripts/tests/test_helper.py
	$(PYTHON) scripts/tests/test_proxmox.py

## pytest: run the pipeline tests (no network, no API key)
# Runs from the root, so that PYTHON=.venv/bin/python works. The tests of the
# detection engine that ask the scanner need PROVASET_BIN and are skipped
# without it.
pytest:
	$(PYTHON) -m pytest -c pipeline/pyproject.toml --rootdir pipeline pipeline/tests pipeline/provaforge/forge pipeline/provaforge/daily

## lock: rewrite the pinned requirements that the workflows with a secret install (needs uv)
lock:
	uv pip compile pipeline/pyproject.toml --python-version 3.12 --python-platform x86_64-manylinux_2_28 --only-binary :all: \
		--generate-hashes --no-header --upgrade --quiet -o pipeline/requirements.lock
	printf 'cryptography\n' | uv pip compile - --constraints pipeline/requirements.lock --python-version 3.12 \
		--python-platform x86_64-manylinux_2_28 --only-binary :all: --generate-hashes --no-header --upgrade --quiet \
		-o pipeline/requirements-signing.lock

## dev-keys: generate a development signing key pair under .dev-keys/ (git-ignored)
dev-keys:
	@if [ -f .dev-keys/$(KEY_ID).private.json ]; then \
		echo "dev-keys: .dev-keys/$(KEY_ID).private.json already exists"; \
	else $(GO) run ./internal/tools/devkeys -out .dev-keys -key-id $(KEY_ID); fi

## content-release-dev: copy the detections to dist/content and sign them with the development key
# For your own lab only. content/ is not touched. --allow-unreviewed lets
# detections through that no person has reviewed yet and prints a warning that
# names them. It works only with a key id that starts with "dev-" and never
# lets a draft through. The release stage lints every detection with bin/provaset
# first. Each run raises content_version by one. Bundles that dist/content
# holds stay in it. To put the ones of "make content-bundle" in, set
# BATCH=dist/bundles. After "make approve-batch" the index names who approved
# them, and without it reports say that no one did.
# The catalogue, from which the console takes product groups and tags, goes
# next to the index. A release without one is complete too.
content-release-dev: build dev-keys
	@set -e; \
	mkdir -p $(DEV_CONTENT)/detections; \
	for f in $(DEV_CONTENT)/detections/*.json; do \
		if [ -e "$$f" ] && [ ! -e "content/detections/$${f##*/}" ]; then \
			echo "content-release-dev: $$f is no longer in content/detections. Run 'make clean' first."; exit 2; \
		fi; \
	done; \
	cp content/detections/*.json $(DEV_CONTENT)/detections/; \
	cp content/platforms.json $(DEV_CONTENT)/platforms.json; \
	if [ -f content/retired.json ]; then cp content/retired.json $(DEV_CONTENT)/retired.json; fi; \
	if [ -f $(DEV_CONTENT)/intel/tti.json ] && [ ! -f content/intel/tti.json ]; then \
		echo "content-release-dev: $(DEV_CONTENT)/intel/tti.json is no longer in content/intel. Run 'make clean' first."; exit 2; \
	fi; \
	mkdir -p $(DEV_CONTENT)/intel; cp content/intel/* $(DEV_CONTENT)/intel/; \
	mkdir -p $(DEV_CONTENT)/claims; cp -R content/claims/. $(DEV_CONTENT)/claims/; \
	$(PROVAFORGE) release --content $(DEV_CONTENT) --key-file .dev-keys/$(KEY_ID).private.json --require-provaset \
		$(if $(BATCH),--bundles "$(BATCH)",) $(foreach path,$(DROP_BUNDLES),--drop-bundle $(path)) \
		--allow-unreviewed $(foreach id,$(REVOKE),--revoke $(id)) $(foreach id,$(UNREVOKE),--unrevoke $(id)) $(RELEASE_ARGS); \
	$(PROVAFORGE) catalogue --content content --index $(DEV_CONTENT) --out $(DEV_CONTENT) --key-file .dev-keys/$(KEY_ID).private.json \
		$(if $(BATCH),--bundles $(DEV_CONTENT),) \
		|| echo "content-release-dev: there is no catalogue for this release. The console works without its groups and tags."; \
	$(GO) run ./internal/tools/fingerprints pack -index $(DEV_CONTENT) -out $(DEV_CONTENT) -key-file .dev-keys/$(KEY_ID).private.json -allow-unreviewed; \
	echo "content-release-dev: $(DEV_CONTENT) is signed with development key $(KEY_ID)"; \
	echo "content-release-dev: check it with: $(BIN) content pull --source $(DEV_CONTENT) --trust $(DEV_CONTENT)/keys --state <empty directory>"

## content-release-index: check the content and write the next index, unsigned, to INDEX_OUT
# What the release workflow runs in a job without any secret. content/ is not
# changed. The bundles that the index names are copied next to it.
# "python -m provaforge.signing" checks and signs the file in another job.
content-release-index: build
	@mkdir -p "$(dir $(INDEX_OUT))"
	$(PROVAFORGE) release --content content --index-out "$(INDEX_OUT)" --require-provaset \
		$(if $(PENDING),--pending "$(PENDING)",) $(if $(BATCH),--bundles "$(BATCH)",) $(foreach path,$(DROP_BUNDLES),--drop-bundle $(path)) \
		$(foreach id,$(REVOKE),--revoke $(id)) $(foreach id,$(UNREVOKE),--unrevoke $(id)) $(RELEASE_ARGS)

## content-release: rebuild and sign content/index.json in one step with the key in PROVAFORGE_SIGNING_KEY
# For a trusted machine. The workflow builds and signs in separate jobs.
content-release: build
	@if [ -z "$$PROVAFORGE_SIGNING_KEY" ]; then \
		echo "content-release: PROVAFORGE_SIGNING_KEY is not set"; exit 2; fi
	$(PROVAFORGE) release --content content --require-provaset $(if $(BATCH),--bundles "$(BATCH)",) $(foreach path,$(DROP_BUNDLES),--drop-bundle $(path)) \
		$(foreach id,$(REVOKE),--revoke $(id)) $(foreach id,$(UNREVOKE),--unrevoke $(id)) $(RELEASE_ARGS)

## content-bundle: make row bundles for all supported releases and their change report in BUNDLES (needs the network)
# Reads the bulk feeds: about 700 MB at the first run, afterwards what changed.
# Compares with the release in DEV_CONTENT when there is one. Signs nothing and
# changes no content. Exit status 1 of provaforge means: the output is complete,
# and the report has something to look at first, for example a feed that failed.
# Takes what "make content-gather" has made as well: run that first.
content-bundle:
	@mkdir -p $(DEV_CONTENT); if [ ! -f $(DEV_CONTENT)/platforms.json ]; then cp content/platforms.json $(DEV_CONTENT)/platforms.json; fi
	$(PROVAFORGE) bundle --out "$(BUNDLES)" --content $(DEV_CONTENT) --downloads "$(FEEDS_DIR)" $(if $(wildcard $(GATHER)/rows),--gathered "$(GATHER)",) --with-kernel-parts --with-applies $(BUNDLE_ARGS)

.PHONY: content-gather

## content-gather: ask the makers for what is new about programs, Windows and network devices, for content-bundle (needs the network)
# The first run takes one to two hours, because single documents are asked for
# with a pause between them. It can be stopped, and the next one goes on there.
# A maker that does not answer is named, and what it said before stays in use.
content-gather:
	$(PROVAFORGE) gather --work "$(GATHER)" $(GATHER_ARGS) || [ $$? -eq 1 ]

## content-lists: make the lists of public facts and their report in LISTS (needs the network)
# End of support, attacked flaws, public code, updates of Windows, libraries,
# malware, devices, names and settings, from the connected sources of
# sources/register.yaml. About 2.5 GB on the wire at the first run. Signs
# nothing, and no scanner reads these files yet.
content-lists:
	$(PROVAFORGE) lists build --out "$(LISTS)" --downloads "$(FEEDS_DIR)" $(LIST_ARGS)

## sources-doc: write docs/SOURCES.md from sources/register.yaml
sources-doc:
	$(PROVAFORGE) sources doc

## sources-check: ask every source in use whether it still answers with the same terms and form (needs the network)
# At most three requests for each source, two seconds apart.
sources-check:
	$(PROVAFORGE) sources check $(CHECK_ARGS)

## approve-batch: read the summary of the batch in BUNDLES and approve it for your own lab (asks in a terminal)
# The approval goes into dist/content, which git ignores.
approve-batch:
	$(PROVAFORGE) approve --bundles "$(BUNDLES)" --in-use $(DEV_CONTENT) --content $(DEV_CONTENT)

## approve-version-data: read the summary of the batch that is offered as a pull request and approve it (asks in a terminal)
# Run it on the branch of the pull request, version-data/offer. It writes
# content/approvals/<id>/approval.json and shows the commands that commit it.
# docs/RUNBOOK.md section 3.9 has all steps.
approve-version-data:
	$(PROVAFORGE) approve --content content

## content-draft: run the pipeline up to assembled detections in WORK, without publishing
# Calls the model unless PROVAFORGE_BACKEND=replay. Exit status 1 means that some
# candidates were blocked or failed: WORK/run.json says which and why.
content-draft: build
	$(PROVAFORGE) run --work $(WORK) --source $(SOURCE) --limit $(LIMIT) \
		$(foreach id,$(IDS),--id $(id)) --dry-run --require-provaset

## content-publish: open one pull request per detection in IDS, from WORK (needs git, gh and a token)
# Never the default branch, never signed.
content-publish:
	$(PROVAFORGE) publish --work $(WORK) --repo . $(if $(BASE),--base $(BASE),) \
		$(foreach id,$(IDS),--id $(id))

## docker: build the scanner image
docker:
	$(DOCKER) build \
		$(if $(VERSION),--build-arg VERSION=$(VERSION),) \
		--build-arg REVISION=$(REVISION) \
		--build-arg CREATED=$(CREATED) \
		$(DOCKER_BUILD_ARGS) -t $(IMAGE) .

## e2e: run the lab end-to-end harness, both parts (needs Docker and the image from "make docker")
e2e: e2e-detections e2e-coverage

## e2e-detections: the sample detections on their fixtures (lab/expected.yaml)
# Signs a copy of content/ again first, so the lab always tests the detections
# as they are now. Without E2E_ARGS these are the first 21 fixtures, in all modes. All 411 fit on
# no ordinary machine at once: E2E_ARGS="--part 3/12 --inside --modes docker,user,rootfs" takes a
# twelfth of them, and GitHub runs the parts side by side. E2E_ARGS="--fixtures ssh-vuln" takes one.
e2e-detections: build dev-keys
	$(MAKE) --no-print-directory content-release-dev DEV_CONTENT=$(E2E_CONTENT) BATCH=
	$(PYTHON) lab/e2e.py --binary $(BIN) --image $(IMAGE) --content $(E2E_CONTENT) $(E2E_ARGS)

## e2e-coverage: version rows and settings facts on their fixtures (lab/coverage.yaml)
# The content is lab/content. COVERAGE_ARGS passes options through.
e2e-coverage: build dev-keys
	$(PYTHON) lab/make_content.py --key-file .dev-keys/$(KEY_ID).private.json --out $(LAB_CONTENT)
	$(PYTHON) lab/e2e.py --binary $(BIN) --image $(IMAGE) --content $(LAB_CONTENT) --modes docker,rootfs,ssh \
		--fixtures-file lab/fixtures/coverage.yaml --expected lab/coverage.yaml --out lab/.out/coverage $(COVERAGE_ARGS)

## console-e2e: the web console with real machines, without a browser (needs Docker and the image ssh-vuln of the lab)
# CONSOLE_E2E_ARGS="-race" builds the binary with the race detector.
# CONSOLE_E2E_ARGS="-release dist/content" proves the findings of version data
# too, with a release of "make content-release-dev" that has bundles.
console-e2e:
	$(GO) run ./lab/console_e2e $(CONSOLE_E2E_ARGS)

## console-browser: the web console with real machines in a real browser, as a person uses it (see lab/console_browser/README.md)
# CONSOLE_BROWSER_ARGS="--bundles dist/bundles --shots DIR" passes options through.
console-browser:
	PYTHON="$(PYTHON)" node lab/console_browser/run.js --image $(IMAGE) $(CONSOLE_BROWSER_ARGS)

## console-kit: the scripts for the console for real, in a fresh Ubuntu and a fresh Debian system (needs Docker, privileged containers and 6 GB)
# KIT_ARGS passes options through, for example KIT_ARGS=--with-lists. See lab/console_kit/run.sh.
console-kit:
	lab/console_kit/run.sh ubuntu $(KIT_ARGS)
	lab/console_kit/run.sh debian $(KIT_ARGS)

## demo: the signed content loop and the pipeline loop, start to end (needs Docker and "make docker")
# Works in a temporary directory with its own throwaway keys and cleans up
# after itself. docs/DEMO.md shows a run.
demo: build
	PYTHON="$(PYTHON)" lab/demo.sh --binary $(BIN) --image $(IMAGE) $(DEMO_ARGS)

## clean: remove the built binary and the dist directory
# Fixed paths below this Makefile's directory. It does not touch .dev-keys,
# work, content, state or reports.
clean:
	rm -f "$(ROOT)bin/provaset"
	rm -rf "$(ROOT)dist"
