# For people who work on Provaset

`README.md` says how to run it. This page says how to build and test it, and how a check gets to a scanner.

## The parts

- **`provaset`**, a scanner written in Go. It runs as a Docker container or as a plain static binary. It pulls signed detection content, collects typed facts from targets with read-only collectors, evaluates the detections locally and writes a report.
- **`provaforge`**, a content pipeline written in Python. It finds CVEs, gathers evidence, builds version rows from structured feeds, lets a model draft configuration conditions, validates the result and proposes it as a pull request. A separate release step builds and signs the content index.
- **`content/`**, the detections: one JSON file each, a signed index and the public keys. For now it lives in this repository, and scanners read it from the branch `content-live` over a GitHub raw URL, or from a directory.
- **Version rows**, made by `provaforge bundle` from the feeds of ten Linux distributions, and by `provaforge gather` for programs, Windows, network devices and VMware. Titles, severities and the CISA catalogue of known exploited flaws are beside them. One person approves each batch on a summary of its changes, and only then does a release key sign it.
- **Real tests**, in `content/tests/`: harmless questions that show whether the door of a flaw is open. `docs/REAL_TESTS.md` is their contract.
- **Links to threat reports**, made by `provaforge intel` from the reports of TRUV.IS Threat Tracking Intel. When a report proves that a CVE is exploited, a finding names it, beside the CISA catalogue and never in its place. `docs/INTEL.md` says when.
- **`lab/`**, Docker targets in vulnerable, fixed, backported and feature-off states, a harness that compares every verdict with one written down beforehand, and a demo of both loops: content signing and the pipeline.

## Build and test

You need Go 1.27, Python 3.11 or later, GNU make, and Docker for the image and the lab.

```sh
make build            # bin/provaset, static, no cgo
make test             # Go tests
make vet              # gofmt check and go vet
python3 -m venv .venv && . .venv/bin/activate
pip install -e "./pipeline[dev]"
make pytest           # pipeline tests, no network and no API key
make schema-check     # JSON Schemas and their fixtures
make check-packaging  # Dockerfile, compose files, scripts, workflows, examples, docs
make check-scripts    # the scripts in scripts/, with stand-ins for Docker
bin/provaset version
```

`make help` lists every target. The targets that run Python use `python3`. Keep the virtual environment active, or pass `PYTHON=.venv/bin/python`.

## Sign the sample content with a development key

A scanner loads only content named in a signed index. For local work, sign with a throwaway key:

```sh
make dev-keys             # .dev-keys/dev-1.private.json and .public.json (git-ignored)
make lint-content         # schema, CEL type-check, lint rules, embedded tests
make content-release-dev  # copies the detections to dist/content and signs the copy
```

`content-release-dev` lints every detection, refuses drafts, and writes the index, its signature and the development public key to `dist/content`, which git ignores. `content/` itself holds no signed index until the first real release (`docs/RUNBOOK.md` section 3). No person has reviewed the samples, so the target switches the review gate off and prints a warning that names them. That works only with a key whose id starts with `dev-`. Never serve content signed this way to scanners outside your own lab.

## Check the versions of all packages

The single detections cover 19 CVEs. The version rows cover the rest of what the distributions publish. They are made from the public feeds, which takes 1.4 GB of downloads at the first run and 5 to 30 minutes:

```sh
make content-gather                                    # programs, Windows and network devices: one to two hours the first time. For Linux packages alone leave it out
make content-bundle                                    # writes dist/bundles, signs nothing
make approve-batch                                     # shows what changed on one page and asks for your name. In a lab you can leave it out
make content-release-dev BATCH=dist/bundles            # signs a copy with the development key
bin/provaset scan --target local: --content dist/content --format table
```

The table shows what to install and not one line per CVE. From a Debian 12 container of June 2024:

```
  updates: 22 updates would end 154 findings
  PRIORITY  PACKAGE      INSTALLED          UPDATE TO                 FINDINGS  KEV
  high      openssl      3.0.11-1~deb12u2   3.0.22-1~deb12u2          48        0
  high      gnutls28     3.7.9-2+deb12u2    3.7.9-2+deb12u7           21        0
  ...
  no fix published: 130 findings in 25 packages
```

`--all` and the JSON report list every CVE. A report says which release has no version data, how old the data is, what could not be compared, and when a release gets no fixes any more. `docs/RUNBOOK.md` section 3.4 says what to look at before you give your name for a batch, and section 3.6 how version data gets into a real release.

## Run the lab

```sh
make docker    # the scanner image, provaset:dev (behind a proxy: see below)
make e2e       # two to five minutes when the fixture images are built
make demo      # about 50 seconds
```

`make e2e` runs the harness twice, first on the detections with the first 21 machines of the lab, and then on version rows and settings (`lab/coverage.yaml`). GitHub runs all 411 machines in twelve parts, when somebody starts the workflow `ci` with the lab. It signs copies of the content under `dist/`, builds the fixture containers and checks that each one is in the state it claims. It then scans each fixture up to four ways: live through a `docker:` target with the binary, as an exported root filesystem with the image, over SSH with the image where the fixture runs sshd, and over HTTP with the image where it runs nginx. It compares every verdict with one in `lab/expected.yaml` or `lab/coverage.yaml`. `make e2e E2E_ARGS="--fixtures ssh-vuln --modes docker"` narrows a run. See `lab/README.md`.

`make demo` runs the two loops of the project from start to end: signed content is pulled over HTTPS and used by the service in its container, tampered content is refused, and three pipeline drafts go through a proposal, the review gate, a release and a scan. `docs/DEMO.md` shows its commands and their output.

Behind a proxy that inspects TLS, the image build needs the proxy and its CA certificate, because it downloads Go modules:

```sh
make docker DOCKER_BUILD_ARGS="--network host --build-arg HTTPS_PROXY=$HTTPS_PROXY --secret id=build_ca,src=/path/to/ca-bundle.crt"
```

The CA is mounted for the build only and is not part of the image. The harness passes the proxy of your environment to the fixture builds itself (`lab/README.md`).

Both need Docker and the Python environment above, and scan nothing but containers and files they make themselves.

## How content flows

```
 provaforge (central)                 GitHub                         provaset (your site)

 discover, research, rows,
 extract, assemble, publish  -->  pull request, one per detection
                                    |
                                  a person reviews and merges
                                    |
                                  release step in CI: lint, rebuild
                                  index.json, sign index.json.sig,
                                  open a second pull request
                                    |
                                  a person reviews and merges
                                    |
                                  raw URL of content/  ------->  content pull: verify,
                                                                 lint, self-test, activate
                                                                   |
                                                                 scan, then report
```

1. **Propose.** The pipeline writes `content/detections/<id>.json` on a new branch and opens a pull request. Version rows come from distribution and vendor feeds. Only the exposure condition, the mitigations and the test scenarios are drafted by a model, and every one of them carries a verbatim quote from the source.
2. **Review.** A person checks the proposal against `docs/AUTHORING.md` section 8, adds their name to `provenance.reviewed_by` and merges it.
3. **Release.** `.github/workflows/content-release.yml` lints the content and rebuilds `content/index.json` in a job without secrets, signs it in a job that holds the key and little else, and opens a second pull request with the index and its signature. A person merges it.
4. **Pull.** Each scanner fetches the index and the signature from the raw URL, verifies them against its own copy of the public key and activates the new set.
5. **Scan.** The scanner collects facts, evaluates every loaded detection and writes the report. Nothing about a target is sent anywhere.

The scanner calls out for content only. Research, drafting and signing stay central.

## The review gate

Four things stand between a model's draft and a scanner, and none of them is the model:

- **The pipeline cannot release.** `provaforge publish` never writes to the default branch and never signs. `.github/workflows/content-propose.yml` has no access to the signing key, starts by hand only, and stays off until a repository variable enables it.
- **A person merges.** Protect the default branch so that every change to `content/` needs an approving review from someone other than the author. That is a repository setting. `docs/RUNBOOK.md` section 1 lists the settings this design relies on.
- **The release step wants a name.** `provaforge release` refuses to sign anything while one detection names no reviewer or has tier `draft`. The development override works with a `dev-` key only, and the scanner marks every finding from an unreviewed detection.
- **The scanner checks for itself.** A detection that is not in the signed index is not loaded. One that is signed but asks for a fact outside the closed catalogue, or fails its own embedded tests, is skipped and reported.

A program can also make checks and real tests that no person has read. They come in a part of their own, which may add a finding and never hide one. That part is off (`docs/RUNBOOK.md` section 7.3), and the daily run that fills it is not in this repository yet.

And one rule limits what reviewed content can do: only lab-validated content (tier `T1`, with fixtures and a named approver) may lower the priority of a finding. Advisory-derived content adds evidence and changes nothing else.

## Repository layout

```
cmd/provaset/         command line entry point
internal/             scanner packages: model, vercmp, eval, rows, kernels, collect, content, probe, report, scan
schema/               JSON Schemas for detections, the index, bundles, facts and reports
content/              detections, real tests, public keys, and the lists that a person keeps
pipeline/             provaforge, the content pipeline (Python)
lab/                  Docker fixtures and the end-to-end harness
scripts/              install, scan and test targets for a person who tries the scanner
examples/             configurations, compose files, the worked example detection
sources/              the register of every data source, which the pipeline obeys
docs/                 contract, architecture, authoring guide, security notes, runbook, limits
design/               the approved look of the console
.github/workflows/    ci, image, the releases of content and of version data
Dockerfile            scanner image: static binary on an empty base, non-root
compose.yaml          the console with its helpers, for Docker Compose, Dockhand, Portainer
.env.example          its variables
Makefile              build, test, lint, release and lab targets
```


## Try compose.yaml

`lab/stack/run.sh` does with `compose.yaml` what a person does in Dockhand or Portainer: the two variables, a deploy, the first sign-in, a scan of an old machine, a second deploy, a backup that comes back, a new machine, a reverse proxy. It takes the published images, or two of your own:

```sh
SCRIPTS_DIR=$PWD/scripts; . scripts/lib/common.sh
build_images provaset-own:try provaset-own:tools-try
lab/stack/run.sh --image provaset-own --tag try
```

`ci` does this for every pull request, and `image` with the published images after every change of `main`. `.github/scripts/check_packaging.py` holds the file to its rules: which container may see which volume, and that the README has the same text.

## Documentation

| File | Read it for |
| --- | --- |
| `docs/CONSOLE_GUIDE.md` | The web console for the person who installs and uses it |
| `docs/COMMAND_LINE.md` | The scanner without the console: mounted disks, SSH, a service, exit codes |
| `docs/WINDOWS_SSH.md`, `docs/WINDOWS_TESTING.md` | Windows over the network, and from a recorded file |
| `docs/DEVICES.md` | Firewalls, switches, storage and VMware: each way in, and what was tried |
| `docs/REAL_TESTS.md` | The harmless tests: what they ask, what they never do, how to switch them off |
| `docs/SPEC.md` | The build contract: formats, fact catalogue, verdict table, trust rules, command line |
| `docs/ARCHITECTURE.md` | Components, data flow, trust boundaries |
| `docs/AUTHORING.md` | How to write and review a detection, with a worked example |
| `docs/CONTENT_LAYOUT.md` | Where detections lie, how they are sorted, and what is built from them |
| `docs/SECURITY.md` | Threats per trust boundary, the verification order, what the prototype lacks |
| `docs/RUNBOOK.md` | Keys, releases, rotation, revocation, verification failures |
| `docs/INTEL.md` | When a threat report is linked to a CVE, and what is shown of it |
| `docs/VM_TESTING.md` | From an empty virtual machine to the first scan, and a test plan with expected results |
| `docs/PROXMOX_LAB.md` | A lab of three virtual machines on a Proxmox VE server, from one block of text to paste |
| `docs/DEMO.md` | Both loops, start to end, with real output |
| `docs/LIMITS.md` | What this does not do, and the open licence questions |
| `docs/API.md` | The Go API between packages |
| `docs/CONSOLE.md`, `docs/CONSOLE_API.md`, `docs/openapi.yaml` | The contract of the console, its Go side, and the API for programs |
| `docs/REVIEW.md` | Findings of the reviews and attacks, with what was done about each |
| `docs/CHANGELOG.md` | What changes for you after an update |
| `docs/THIRD_PARTY.md` | Third-party code and licences |
| `docs/SOURCES.md` | Every public list we use or could use: publisher, licence, what we owe, state |
| `examples/README.md` | Configuration reference and the Docker examples |
