# The scanner on the command line

The program behind the web console also works by itself: on a mounted disk, over SSH, as a service. `README.md` has the way to the console, and `docs/VM_TESTING.md` the scripts that do most of this page for you.

`bin/provaset` comes from `make build`, and `dist/content` from `make content-release-dev` (`docs/DEVELOPING.md`).

## What a finding can say

| Verdict | Meaning |
| --- | --- |
| `exposed` | Affected version, and the vulnerable configuration is present (or the advisory states no condition) |
| `affected_not_exposed` | Affected version, and the evidence shows the precondition is false or a mitigation is applied |
| `affected_exposure_unknown` | Affected version, and a fact needed to decide could not be read. The finding names it |
| `version_unknown` | The software is installed and the content cannot place its version: there is no row for this distribution and release, an offline scan found a program whose version it cannot ask for, or the distribution itself has not decided yet |
| `potential` | A remote banner matches an affected version. Unconfirmed |
| `not_affected` | The installed version is fixed. Counted, not listed |

Every affected finding is reported at vendor severity. Unknown is never reported as fixed or as not exposed. A finding from a detection that no person has reviewed is marked as such.

## Scan a mounted filesystem

Any directory that holds a Linux root filesystem works: a mounted disk, an unpacked image, or the host's `/` mounted into the container.

```sh
# Plain binary, with the content of "make content-release-dev"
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

## Scan over SSH

```sh
bin/provaset scan --target ssh://provaset@host1.example.internal \
  --ssh-key /path/to/id_ed25519 --known-hosts /path/to/known_hosts \
  --content dist/content --format table
```

The host key must already be in `known_hosts`. The key comes from a file or from an SSH agent, never from the command line. `examples/README.md` shows how to prepare the scan account, the key and the container mounts.

## Scan a device

Firewalls, switches, storage and VMware are asked for their version. `docs/DEVICES.md` has the steps, and says on what each way was tried.

## Pull signed content from a URL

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

## Run as a service

```sh
make docker
cp examples/provaset.yaml /etc/provaset/provaset.yaml      # edit content.source and targets
PROVASET_CONFIG=/etc/provaset/provaset.yaml PROVASET_TRUST_DIR=/etc/provaset/trust docker compose -f examples/scanner/docker-compose.yml up -d
docker compose -f examples/scanner/docker-compose.yml logs -f scanner
docker compose -f examples/scanner/docker-compose.yml cp scanner:/data/reports ./reports
```

Before the first release, try the service with the content of `make content-release-dev`. The compose file mounts it at `/content`:

```sh
sed 's#^  source: .*#  source: /content#' examples/provaset.yaml > dist/provaset.yaml   # then edit targets
export PROVASET_CONFIG="$PWD/dist/provaset.yaml"
export PROVASET_CONTENT_DIR="$PWD/dist/content" PROVASET_TRUST_DIR="$PWD/dist/content/keys"
docker compose -f examples/scanner/docker-compose.yml up -d
```

`provaset run` pulls content on an interval with jitter, scans the configured targets on a schedule and writes one report per round. The configuration keys are listed in `examples/README.md`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No `exposed` or `potential` finding |
| 1 | At least one `exposed` or `potential` finding, also when another target could not be scanned |
| 2 | Usage or runtime error, or a target that could not be scanned |
| 3 | Content verification failure |

A scan whose only findings are `affected_exposure_unknown` or `version_unknown` exits 0. They are in the report. Gate automation on the report's counts, not on the exit code alone. The report, the table and standard error always name a target that failed.
