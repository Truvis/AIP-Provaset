# Provaset

A vulnerability scanner for your network with a web console. It reads the versions **and** the settings of a machine, and says what to fix first.

## Deploy it

**You need** a machine with Debian 12, Debian 13 or Ubuntu 24.04, 2 processors, 4 GB of memory and 25 GB of free disk. A virtual machine is fine. Log in as a normal user who may use `sudo`.

**1. Get Provaset.**

```sh
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Truvis/AIP-Provaset.git provaset
cd provaset
```

**2. Install it.** This installs Docker when it is missing, and fetches the images that GitHub has built from this source code, about 100 MB. That takes one to three minutes.

```sh
scripts/install.sh --yes
```

**3. Get the version data.** It says which version of each package has the fix. About 700 MB the first time, 4 to 9 minutes.

```sh
scripts/get-version-data.sh
```

**4. Start the console** for the computers in your network. Read the warning and answer `y`.

```sh
scripts/start-console.sh --open "$(hostname -I | awk '{print $1}')"
```

It asks which networks may be scanned, and then shows the address of the console, the fingerprint of its certificate and a **setup token**. Keep a copy of the master key that it names.

**5. Open the address** in your browser, for example `https://192.168.1.20:8443`. The browser warns, because the console made its certificate itself: compare the fingerprint, then go on. Type the setup token and choose a name and a password.

**6. Add the first machine** in the console. It shows one block of commands for that machine, which makes a read-only account for the scanner.

| Afterwards | |
| --- | --- |
| Update Provaset | `git pull` and then `scripts/update-console.sh`. It makes a backup first, and goes back when the new version does not start |
| New version data | `scripts/get-version-data.sh`, best every night |
| Stop and start | `scripts/stop-console.sh`, `scripts/start-console.sh` |
| Checks for attacked flaws, built every day by a program and read by nobody | `scripts/take-daily-checks.sh`, when the repository has them (`docs/RUNBOOK.md` section 7.3). They can find more and hide nothing |
| Open it only for yourself | Leave `--open` away in step 4. The script shows the way through SSH |
| Something does not work | `scripts/check-machine.sh`, and `docs/CONSOLE_GUIDE.md` section 16 |

Never open the console to the internet: it holds the keys to your machines. `docs/CONSOLE_GUIDE.md` is the guide for everything after this.

**Only the image:** `ghcr.io/truvis/provaset:latest` is the scanner with the console, for x86-64. GitHub builds it from the branch `main`, and `gh attestation verify oci://ghcr.io/truvis/provaset:latest --repo Truvis/AIP-Provaset` proves where it comes from. The scripts above are still the way to go, because they also make the keys and sign the content that the scanner needs. On other processors they build the images themselves.

## What it checks

The feeds of the distributions say which installed packages lack which security update, for tens of thousands of CVEs. Where a vendor states a condition, a detection looks further: it says which package versions are affected and, where the vendor states it, which configuration makes the flaw reachable. The scanner reports both, with the evidence it read.

Provaset is the product, `provaset` its scanner and console, `provaforge` the pipeline that drafts detections. This is a prototype: read `docs/LIMITS.md` before relying on any result.

## What this is

- **`provaset`**, a scanner written in Go. It runs as a Docker container or as a plain static binary. It pulls signed detection content, collects typed facts from targets with read-only collectors, evaluates the detections locally and writes a report.
- **`provaforge`**, a content pipeline written in Python. It finds CVEs, gathers evidence, builds version rows from structured feeds, uses Claude to draft configuration conditions, validates the result and proposes it as a pull request. A separate release step builds and signs the content index.
- **`content/`**, the detections: one JSON file each, a signed index and the public keys. For now it lives in this repository, and scanners read it from the branch `content-live` over a GitHub raw URL, or from a directory.
- **Version rows**, made by `provaforge bundle` from the feeds of Debian, Ubuntu, Red Hat and Alpine, with titles, severities and the CISA catalogue of known exploited flaws. They cover about 60,000 CVEs with a fix. One person approves each batch on a summary of its changes, and only then does a release key sign it.
- **Links to threat reports**, made by `provaforge intel` from the reports of TRUV.IS Threat Tracking Intel. When a report proves that a CVE is exploited, a finding names it, beside the CISA catalogue and never in its place. `docs/INTEL.md` says when.
- **`lab/`**, Docker targets in vulnerable, fixed, backported and feature-off states, a harness that compares every verdict with one written down beforehand, and a demo of both loops: content signing and the pipeline.

What a finding can say:

| Verdict | Meaning |
| --- | --- |
| `exposed` | Affected version, and the vulnerable configuration is present (or the advisory states no condition) |
| `affected_not_exposed` | Affected version, and the evidence shows the precondition is false or a mitigation is applied |
| `affected_exposure_unknown` | Affected version, and a fact needed to decide could not be read. The finding names it |
| `version_unknown` | The software is installed and the content cannot place its version: there is no row for this distribution and release, an offline scan found a program whose version it cannot ask for, or the distribution itself has not decided yet |
| `potential` | A remote banner matches an affected version. Unconfirmed |
| `not_affected` | The installed version is fixed. Counted, not listed |

Every affected finding is reported at vendor severity. Unknown is never reported as fixed or as not exposed. A finding from a detection that no person has reviewed is marked as such.

## What this is not

- **Not Nessus parity.** Version checks cover the packages of the Linux distributions in `docs/LIMITS.md` section 3, 66 server programs and 63 libraries that no distribution packages, and nothing else on a Linux machine. The single detections are 19. No scanner covers every CVE.
- **Not proven on Windows and on devices.** The scanner reads a Windows machine over SSH after one script has set it up (`docs/WINDOWS_SSH.md`), or a file that the machine records about itself (`docs/WINDOWS_TESTING.md`), and asks 40 systems of firewalls, switches, storage and VMware for their version (`docs/DEVICES.md`). Windows was tried on fresh machines of GitHub Actions and on none that people use, and the devices on written answers and simulators only (`docs/LIMITS.md` section 2). The web console can add Windows machines and no devices yet. macOS is not read at all.
- **Not an agent that researches at your site.** No model and no research runs in the scanner. It executes signed, declarative content and nothing else.
- **Not an exploitation tool.** Collection is read-only. Remote checks are non-destructive HTTP fingerprints. There is no exploit code and nothing evasive.
- **Not production ready.** One signing key, one content origin, unsigned binaries, and 19 detections that a model wrote and no person has reviewed. See `docs/LIMITS.md` and `docs/SECURITY.md`.

Scan only systems you are authorised to scan.

## For developers

**To run Provaset, follow "Deploy it" above.** `docs/VM_TESTING.md` goes further: scans of this machine, of others over SSH, of images and web servers without the console, and a list of things to try. This section is for developers.

You need Go 1.27, Python 3.11 or later, GNU make, and Docker for the image and the lab.

### Build and test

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

### Sign the sample content with a development key

A scanner loads only content named in a signed index. For local work, sign with a throwaway key:

```sh
make dev-keys             # .dev-keys/dev-1.private.json and .public.json (git-ignored)
make lint-content         # schema, CEL type-check, lint rules, embedded tests
make content-release-dev  # copies the detections to dist/content and signs the copy
```

`content-release-dev` lints every detection, refuses drafts, and writes the index, its signature and the development public key to `dist/content`, which git ignores. `content/` itself holds no signed index until the first real release (`docs/RUNBOOK.md` section 3). No person has reviewed the samples, so the target switches the review gate off and prints a warning that names them. That works only with a key whose id starts with `dev-`. Never serve content signed this way to scanners outside your own lab.

### Check the versions of all packages

The samples cover seven CVEs. The version rows cover the rest of what the distributions publish. They are made from the public feeds, which takes about 700 MB of downloads at the first run and four to nine minutes:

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

### Run the lab

```sh
make docker    # the scanner image, provaset:dev (behind a proxy: see below)
make e2e       # two to five minutes when the fixture images are built
make demo      # about 50 seconds
```

`make e2e` runs the harness twice, first on the sample detections and then on version rows and settings (`lab/coverage.yaml`). It signs copies of the content under `dist/`, builds the fixture containers and checks that each one is in the state it claims. It then scans each fixture up to four ways: live through a `docker:` target with the binary, as an exported root filesystem with the image, over SSH with the image where the fixture runs sshd, and over HTTP with the image where it runs nginx. It compares every verdict with one in `lab/expected.yaml` or `lab/coverage.yaml`. `make e2e E2E_ARGS="--fixtures ssh-vuln --modes docker"` narrows a run. See `lab/README.md`.

`make demo` runs the two loops of the project from start to end: signed content is pulled over HTTPS and used by the service in its container, tampered content is refused, and three pipeline drafts go through a proposal, the review gate, a release and a scan. `docs/DEMO.md` shows its commands and their output.

Behind a proxy that inspects TLS, the image build needs the proxy and its CA certificate, because it downloads Go modules:

```sh
make docker DOCKER_BUILD_ARGS="--network host --build-arg HTTPS_PROXY=$HTTPS_PROXY --secret id=build_ca,src=/path/to/ca-bundle.crt"
```

The CA is mounted for the build only and is not part of the image. The harness passes the proxy of your environment to the fixture builds itself (`lab/README.md`).

Both need Docker and the Python environment above, and scan nothing but containers and files they make themselves.

### Scan a mounted filesystem

Any directory that holds a Linux root filesystem works: a mounted disk, an unpacked image, or the host's `/` mounted into the container.

```sh
# Plain binary, with the content signed above
bin/provaset scan --target rootfs:/mnt/image --content dist/content --format table

# Container, scanning the Docker host through a read-only mount
make docker
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v /:/host:ro -v "$PWD/dist/content:/content:ro" \
  provaset:dev scan --target rootfs:/host --content /content --format table
```

`--content` checks the signature against the keys inside the directory, which shows that it is intact and not who made it. Add `--trust <dir>`, or pull into a state directory as below, to check it against your own keys.

An offline scan reads packages, files and configuration. It reports runtime facts (listeners, processes, active units, sysctl) as unknown, so some findings come back as `affected_exposure_unknown`. Which kernel runs is not known either, so the oldest installed one is compared. When containers are stored on the disk, the report says that nobody looked into them. For a machine that runs, a scan over SSH tells more. `examples/host-rootfs/` has the same thing as a service.

### Scan over SSH

```sh
bin/provaset scan --target ssh://provaset@host1.example.internal \
  --ssh-key /path/to/id_ed25519 --known-hosts /path/to/known_hosts \
  --content dist/content --format table
```

The host key must already be in `known_hosts`. The key comes from a file or from an SSH agent, never from the command line. `examples/README.md` shows how to prepare the scan account, the key and the container mounts.

### Pull signed content from a URL

This needs a content repository with a first release in it (`docs/RUNBOOK.md` section 3.2). To try the same commands before that, use `--source dist/content --trust dist/content/keys`.

```sh
mkdir -p /var/lib/provaset/state /etc/provaset/trust
cp content/keys/release-2027-01.json /etc/provaset/trust/   # the release key only, once, after checking its fingerprint

bin/provaset content pull \
  --source https://raw.githubusercontent.com/OWNER/REPO/content-live/content \
  --trust /etc/provaset/trust --state /var/lib/provaset/state
bin/provaset content status --state /var/lib/provaset/state

mkdir -p reports          # git-ignored: a report describes a real host
bin/provaset scan --target local: --state /var/lib/provaset/state --format json --output reports/report.json
```

Trust the release key only. A development key (`dev-1.json`) signs lab content and must not be installed on a scanner that pulls from anywhere else. `docs/RUNBOOK.md` section 2 covers key handling. For a private repository, put a token in the `PROVASET_CONTENT_TOKEN` environment variable. It is sent to the source host only.

The pull verifies the index signature against the keys in the trust directory before it parses anything, rejects a rollback, checks the size and hash of every detection, lints it and runs its embedded tests. Exit code 3 means the content could not be trusted. `docs/RUNBOOK.md` section 6 says what to do then.

### Run as a service

```sh
make docker
cp examples/provaset.yaml /etc/provaset/provaset.yaml      # edit content.source and targets
PROVASET_CONFIG=/etc/provaset/provaset.yaml PROVASET_TRUST_DIR=/etc/provaset/trust docker compose up -d
docker compose logs -f scanner
docker compose cp scanner:/data/reports ./reports
```

Before the first release, try the service with the content you signed above. The compose file mounts it at `/content`:

```sh
sed 's#^  source: .*#  source: /content#' examples/provaset.yaml > dist/provaset.yaml   # then edit targets
export PROVASET_CONFIG="$PWD/dist/provaset.yaml"
export PROVASET_CONTENT_DIR="$PWD/dist/content" PROVASET_TRUST_DIR="$PWD/dist/content/keys"
docker compose up -d
```

`provaset run` pulls content on an interval with jitter, scans the configured targets on a schedule and writes one report per round. The configuration keys are listed in `examples/README.md`.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No `exposed` or `potential` finding |
| 1 | At least one `exposed` or `potential` finding, also when another target could not be scanned |
| 2 | Usage or runtime error, or a target that could not be scanned |
| 3 | Content verification failure |

A scan whose only findings are `affected_exposure_unknown` or `version_unknown` exits 0. They are in the report. Gate automation on the report's counts, not on the exit code alone. The report, the table and standard error always name a target that failed.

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

And one rule limits what reviewed content can do: only lab-validated content (tier `T1`, with fixtures and a named approver) may lower the priority of a finding. Advisory-derived content adds evidence and changes nothing else.

## Where the limits are

`docs/LIMITS.md` has the full list. The ones that matter most:

- Version checks say that an update is missing and not that the flaw can be reached. Only a handful of detections in `content/detections/` look at the configuration. This is not parity with Nessus or any commercial scanner.
- Amazon Linux 2, Oracle Linux and Fedora have no version data of ours. The scanner reads the advisories that their package manager keeps on the machine and says so. The rows of Amazon Linux 2023 know only flaws that have an update. Software from other repositories, from source or from a language package manager has none at all.
- With version rows nearly every host has findings without a fix, so `provaset scan` exits with 1. Gate automation on the counts.
- Linux first, with a closed catalogue of facts. Windows and devices by their version only, and never tried on a real server or appliance. A new kind of fact needs an engine release.
- Microsoft's own update data is not connected yet. `docs/SOURCES.md` names every source with its licence: Debian's tracker states none, and the rows of Ubuntu and Alpine are share-alike files of their own (CC BY-SA 4.0).
- AI-authored content must be reviewed by a person before release. None of the 19 detections has been.
- A third-party package with the same name as a distribution's package can be judged by the wrong row. A detection drafted by the pipeline can call a vulnerable nginx.org build `not_affected` for that reason.
- No finding is lowered without lab validation and a named approver.
- Content signing uses a single key. `docs/SECURITY.md` section 4 lists what a production design adds.

## Repository layout

```
cmd/provaset/            command line entry point
internal/             scanner packages: model, vercmp, eval, rows, kernels, collect, content, probe, report, scan
schema/               JSON Schemas for detections, the index, bundles, facts and reports
content/              detections, signed index, public keys
pipeline/             provaforge, the content pipeline (Python)
lab/                  Docker fixtures and the end-to-end harness
scripts/              install, scan and test targets for a person who tries the scanner
examples/             configurations, compose files, the worked example detection
sources/              the register of every data source, which the pipeline obeys
docs/                 contract, architecture, authoring guide, security notes, runbook, limits
.github/workflows/    ci, content-release, content-propose, content-intel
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
| `docs/CONTENT_LAYOUT.md` | Where detections lie, how they are sorted, and what is built from them |
| `docs/SECURITY.md` | Threats per trust boundary, the verification order, what the prototype lacks |
| `docs/RUNBOOK.md` | Keys, releases, rotation, revocation, verification failures |
| `docs/INTEL.md` | When a threat report is linked to a CVE, and what is shown of it |
| `docs/VM_TESTING.md` | From an empty virtual machine to the first scan, and a test plan with expected results |
| `docs/PROXMOX_LAB.md` | A lab of three virtual machines on a Proxmox VE server, from one block of text to paste |
| `docs/DEMO.md` | Both loops, start to end, with real output |
| `docs/LIMITS.md` | What this does not do, and the open licence questions |
| `docs/API.md` | The Go API between packages |
| `docs/REVIEW.md` | Findings of the reviews and attacks, with what was done about each |
| `docs/CHANGELOG.md` | What changes for you after an update |
| `docs/THIRD_PARTY.md` | Third-party code and licences |
| `docs/SOURCES.md` | Every public list we use or could use: publisher, licence, what we owe, state |
| `examples/README.md` | Configuration reference and the Docker examples |
