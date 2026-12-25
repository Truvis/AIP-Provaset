# vscan

A vulnerability scanner for Linux hosts that checks more than the installed version. Each detection says which package versions are affected and, where the vendor states it, which configuration makes the flaw reachable. The scanner reports both, with the evidence it read.

`vscan` and `vforge` are working names. This is a prototype: read `docs/LIMITS.md` before relying on any result.

## What this is

- **`vscan`**, a scanner written in Go. It runs as a Docker container or as a plain static binary. It pulls signed detection content, collects typed facts from targets with read-only collectors, evaluates the detections locally and writes a report.
- **`vforge`**, a content pipeline written in Python. It finds CVEs, gathers evidence, builds version rows from structured feeds, uses Claude to draft configuration conditions, validates the result and proposes it as a pull request. A separate release step builds and signs the content index.
- **`content/`**, the detections: one JSON file each, a signed index and the public keys. For now it lives in this repository, and scanners read it from a GitHub raw URL or from a directory.
- **`lab/`**, Docker targets in vulnerable, fixed, backported and feature-off states, and a harness that proves each sample detection end to end.

What a finding can say:

| Verdict | Meaning |
| --- | --- |
| `exposed` | Affected version, and the vulnerable configuration is present (or the advisory states no condition) |
| `affected_not_exposed` | Affected version, and the evidence shows the precondition is false or a mitigation is applied |
| `affected_exposure_unknown` | Affected version, and a fact needed to decide could not be read. The finding names it |
| `version_unknown` | The package is installed and the content has no row for this distribution and release |
| `potential` | A remote banner matches an affected version. Unconfirmed |
| `not_affected` | The installed version is fixed. Counted, not listed |

Every affected finding is reported at vendor severity. Unknown is never reported as fixed or as not exposed.

## What this is not

- **Not Nessus parity.** The content set is a few sample detections. No scanner covers every CVE, and this one covers very few.
- **Not for Windows, macOS or network devices.** Linux only: distributions that use dpkg, rpm or apk.
- **Not an agent that researches at your site.** No model and no research runs in the scanner. It executes signed, declarative content and nothing else.
- **Not an exploitation tool.** Collection is read-only. Remote checks are non-destructive HTTP fingerprints. There is no exploit code and nothing evasive.
- **Not production ready.** One signing key, one content origin, unsigned binaries, AI-drafted content that needs human review, and data sources whose licence terms for commercial use are unresolved. See `docs/LIMITS.md` and `docs/SECURITY.md`.

Scan only systems you are authorised to scan.

## Quick start

You need Go 1.27, Python 3.11 or later, GNU make, and Docker for the image and the lab.

### Build and test

```sh
make build            # bin/vscan, static, no cgo
make test             # Go tests
make vet              # gofmt check and go vet
pip install -e "./pipeline[dev]"
make pytest           # pipeline tests, no network and no API key
make schema-check     # JSON Schemas and their fixtures
make check-packaging  # Dockerfile, compose files, workflows, examples, docs
bin/vscan version
```

`make help` lists every target.

### Sign the sample content with a development key

A scanner loads only content named in a signed index. For local work, sign with a throwaway key:

```sh
make dev-keys             # .dev-keys/dev-1.private.json and .public.json (git-ignored)
make lint-content         # schema, CEL type-check, lint rules, embedded tests
make content-release-dev  # rebuilds content/index.json and signs it with the development key
```

`content-release-dev` lints every detection, refuses drafts, and writes the development public key to `content/keys/dev-1.json` so the scanner can check the result. Never serve content signed this way to scanners you do not own.

### Run the lab

```sh
make docker    # the harness runs the image for the offline and the SSH scans
make e2e
```

The lab builds the fixture containers and checks that each one is in the state it claims. It then scans each fixture up to three ways: live through a `docker:` target with the binary, as an exported root filesystem with the image, and over SSH with the image where the fixture runs sshd. It compares every verdict with `lab/expected.yaml`. It needs Docker, PyYAML and signed content (the step above), and it scans nothing but containers it starts itself. `make e2e E2E_ARGS="--fixtures ssh-vuln --modes docker"` narrows a run. See `lab/README.md`.

### Scan a mounted filesystem

Any directory that holds a Linux root filesystem works: a mounted disk, an unpacked image, or the host's `/` mounted into the container.

```sh
# Plain binary, content straight from the checkout
bin/vscan scan --target rootfs:/mnt/image --content content --format table

# Container, scanning the Docker host through a read-only mount
make docker
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v /:/host:ro -v "$PWD/content:/content:ro" \
  vscan:dev scan --target rootfs:/host --content /content --format table
```

An offline scan reads packages, files and configuration. It reports runtime facts (listeners, processes, active units, sysctl) as unknown, so some findings come back as `affected_exposure_unknown`. `examples/host-rootfs/` has the same thing as a service.

### Scan over SSH

```sh
bin/vscan scan --target ssh://vscan@host1.example.internal \
  --ssh-key /path/to/id_ed25519 --known-hosts /path/to/known_hosts \
  --content content --format table
```

The host key must already be in `known_hosts`. The key comes from a file or from an SSH agent, never from the command line. `examples/README.md` shows how to prepare the scan account, the key and the container mounts.

### Pull signed content from a URL

```sh
mkdir -p /var/lib/vscan/state /etc/vscan/trust
cp content/keys/release-2027-01.json /etc/vscan/trust/   # the release key only, once, after checking its fingerprint

bin/vscan content pull \
  --source https://raw.githubusercontent.com/OWNER/REPO/main/content \
  --trust /etc/vscan/trust --state /var/lib/vscan/state
bin/vscan content status --state /var/lib/vscan/state

bin/vscan scan --target local: --state /var/lib/vscan/state --format json --output report.json
```

Trust the release key only. A development key (`dev-1.json`) signs lab content and must not be installed on a scanner that pulls from anywhere else. `docs/RUNBOOK.md` section 2 covers key handling. For a private repository, put a token in the `VSCAN_CONTENT_TOKEN` environment variable. It is sent to the source host only.

The pull verifies the index signature against the keys in the trust directory before it parses anything, rejects a rollback, checks the size and hash of every detection, lints it and runs its embedded tests. Exit code 3 means the content could not be trusted. `docs/RUNBOOK.md` section 6 says what to do then.

### Run as a service

```sh
make docker
cp examples/vscan.yaml /etc/vscan/vscan.yaml      # edit content.source and targets
VSCAN_CONFIG=/etc/vscan/vscan.yaml VSCAN_TRUST_DIR=/etc/vscan/trust docker compose up -d
docker compose logs -f scanner
docker compose cp scanner:/data/reports ./reports
```

`vscan run` pulls content on an interval with jitter, scans the configured targets on a schedule and writes one report per round. The configuration keys are listed in `examples/README.md`.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No `exposed` or `potential` finding |
| 1 | At least one `exposed` or `potential` finding |
| 2 | Usage or runtime error |
| 3 | Content verification failure |

A scan whose only findings are `affected_exposure_unknown` or `version_unknown` exits 0. They are in the report. Gate automation on the report's counts, not on the exit code alone.

## How content flows

```
 vforge (central)                 GitHub                         vscan (your site)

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
2. **Review.** A person checks the proposal against `docs/AUTHORING.md` section 8 and merges it.
3. **Release.** `.github/workflows/content-release.yml` lints the content, rebuilds `content/index.json`, signs it and opens a second pull request with the index and its signature. A person merges it.
4. **Pull.** Each scanner fetches the index and the signature from the raw URL, verifies them against its own copy of the public key and activates the new set.
5. **Scan.** The scanner collects facts, evaluates every loaded detection and writes the report. Nothing about a target is sent anywhere.

The scanner calls out for content only. Research, drafting and signing stay central.

## The review gate

Three things stand between a model's draft and a scanner, and none of them is the model:

- **The pipeline cannot release.** `vforge publish` never writes to the default branch and never signs. `.github/workflows/content-propose.yml` has no access to the signing key, starts by hand only, and stays off until a repository variable enables it.
- **A person merges.** Protect the default branch so that every change to `content/` needs an approving review from someone other than the author. That is a repository setting. `docs/RUNBOOK.md` section 1 lists the settings this design relies on.
- **The scanner checks for itself.** A detection that is not in the signed index is not loaded. One that is signed but asks for a fact outside the closed catalogue, or fails its own embedded tests, is skipped and reported.

And one rule limits what reviewed content can do: only lab-validated content (tier `T1`, with fixtures and a named approver) may lower the priority of a finding. Advisory-derived content adds evidence and changes nothing else.

## Where the limits are

`docs/LIMITS.md` has the full list. The ones that matter most:

- Coverage is the handful of detections in `content/detections/`. This is not parity with Nessus or any commercial scanner.
- Linux only, with a closed catalogue of facts. A new kind of fact needs an engine release.
- Version data from the Debian tracker carries no stated licence. Ubuntu and Alpine data are CC BY-SA 4.0. Microsoft data is not used. These terms are unresolved for a commercial product.
- AI-authored content must be reviewed by a person before release.
- No finding is lowered without lab validation and a named approver.
- Content signing uses a single key. `docs/SECURITY.md` section 4 lists what a production design adds.

## Repository layout

```
cmd/vscan/            command line entry point
internal/             scanner packages: model, vercmp, eval, collect, content, probe, report, scan
schema/               JSON Schemas for detections, the index, facts and reports
content/              detections, signed index, public keys
pipeline/             vforge, the content pipeline (Python)
lab/                  Docker fixtures and the end-to-end harness
examples/             configurations, compose files, the worked example detection
docs/                 contract, architecture, authoring guide, security notes, runbook, limits
.github/workflows/    ci, content-release, content-propose
Dockerfile            scanner image: static binary on an empty base, non-root
docker-compose.yml    the scanner as a service
Makefile              build, test, lint, release and lab targets
```

## Documentation

| File | Read it for |
| --- | --- |
| `docs/SPEC.md` | The build contract: formats, fact catalogue, verdict table, trust rules, command line |
| `docs/ARCHITECTURE.md` | Components, data flow, trust boundaries |
| `docs/AUTHORING.md` | How to write and review a detection, with a worked example |
| `docs/SECURITY.md` | Threats per trust boundary, the verification order, what the prototype lacks |
| `docs/RUNBOOK.md` | Keys, releases, rotation, revocation, verification failures |
| `docs/LIMITS.md` | What this does not do, and the open licence questions |
| `docs/API.md` | The Go API between packages |
| `docs/THIRD_PARTY.md` | Third-party code and licences |
| `examples/README.md` | Configuration reference and the Docker examples |
