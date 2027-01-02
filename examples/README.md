# Examples

| Path | What it shows |
| --- | --- |
| `provaset.yaml` | The reference configuration for `provaset run`, with every key explained and one target of each kind |
| `devices.yaml` | The file for `devices_file` and `provaset scan --devices`: approved identities and places of secrets for firewalls, gateways, storage and VMware |
| `rules.yaml` | The file for `rules_file` and `provaset scan --rules`: where real tests run and where not |
| `console.yaml` | The reference configuration for `provaset console`, with every key explained. `provaset console init --dir <dir>` writes it with your paths |
| `console/` | The web console in one container: `docker-compose.yml`, and `docker-compose.open.yml` for an address that others reach. `scripts/start-console.sh` makes what they need, `docs/CONSOLE_GUIDE.md` explains the use |
| `scanner/` | The scanner as a service without a console. Until version 0.7.0 this was `docker-compose.yml` in the root. The `compose.yaml` that is there now is the console for Docker Compose, Dockhand and Portainer |
| `host-rootfs/` | Scan the Docker host by mounting its root filesystem read-only at `/host` and using the `rootfs:` target |
| `ssh/` | Scan live hosts over SSH with a key file and a `known_hosts` file mounted read-only |
| `detections/PROVASET-EXAMPLE-0001.json` | The worked example from `docs/AUTHORING.md`. Synthetic, and linted in CI |

All commands below are run from the repository root. Build the image first with `make docker`.

Content must be signed before any example can load it. `content/` holds a signed index once the first release has been made (`docs/RUNBOOK.md` section 3.2). Until then, sign a copy for your own lab with `make content-release-dev`, which writes it to `dist/content`, and check it with:

```sh
bin/provaset content pull --source dist/content --trust dist/content/keys --state "$(mktemp -d)"
```

The commands below use that copy. After a release, leave the two `PROVASET_*_DIR` variables out and mount `content` in place of `dist/content`.

Every compose file for the scanner mounts a content directory at `/content` (`PROVASET_CONTENT_DIR`, default `content/`) and the trusted keys at `/trust` (`PROVASET_TRUST_DIR`, default `content/keys/`). The directory is read only when `content.source` is `/content`. Every compose file also sets a memory limit of 2560 MB. A scan needs far less: it is there for a target that sends hostile data.

## Configuration reference

`provaset run --config <file>` reads one YAML file. `provaset.yaml` in this directory is the commented reference. In short:

| Key | Type | Meaning |
| --- | --- | --- |
| `version` | integer | Format version of the file. Always `1` |
| `content.source` | string | `https://` base URL, directory path or `file://` URL of the content base |
| `content.added_source` | string | Where the detections are that a program has made and that may only add, in the forms of `content.source`. Without it `added/` in the source. Asked for only when `content.trust_dir` has a key in `only-add/` (`docs/SPEC.md` section 7.7) |
| `content.trust_dir` | path | Directory of trusted public keys |
| `content.state_dir` | path | Content state, and the list of devices that refused their login (`provaset logins`). Must survive restarts |
| `content.pull_interval` | duration | Time between pulls |
| `content.pull_jitter` | duration | Random extra wait of 0 to this value, added to each pull interval |
| `content.max_content_age` | duration | Stale content generated longer ago than this is refused. `0` means never refuse |
| `scan.interval` | duration | Time between scan rounds |
| `scan.jitter` | duration | Random extra wait of 0 to this value, added to each scan interval |
| `scan.on_start` | boolean | Scan once right after the first successful pull |
| `scan.strict` | boolean | Never lower a finding |
| `scan.threat_reports` | boolean | Show links to published threat reports that prove the exploitation of a CVE, and let them raise a finding in the order of work |
| `ssh.key_file` | path | Private key for every `ssh://` target. Without it the agent at `SSH_AUTH_SOCK` is used |
| `ssh.known_hosts_file` | path | Host keys the scanner accepts |
| `rules_file` | path | Where real tests run (`docs/REAL_TESTS.md`), `rules.yaml` in this directory. May be left out |
| `devices_file` | path | Approved identities and places of secrets of devices, `devices.yaml` in this directory. May be left out |
| `report.dir` | path | One report file per scan round is written here |
| `report.format` | `json` or `table` | Report format |
| `targets` | list of strings | `local:`, `rootfs:/path`, `ssh://user@host[:port]`, `docker:<container>`, `http://host[:port]` or `https://host[:port]`, and the forms for devices in `docs/SPEC.md` section 8.5 |

These keys may be left out: `content.added_source`, `content.pull_jitter` (default `0`), `content.max_content_age` (`0`), `scan.jitter` (`0`), `scan.on_start` (`true`), `scan.strict` (`false`), `scan.threat_reports` (`true`), `report.format` (`json`) and the `ssh` section when there is no `ssh://` target. All others are required.

An interval counts from the end of one pull or round to the start of the next. Each round writes `report-<UTC start time>.json` (`.txt` for a table). `SIGINT` and `SIGTERM` stop the service with exit code 0, and a round that is interrupted leaves no report. `docs/SPEC.md` section 8.3 has the exact rules.

Durations use Go syntax (`90s`, `10m`, `6h`). Unknown keys are an error. No secret goes in this file: the content token comes from the `PROVASET_CONTENT_TOKEN` environment variable and the SSH key is named by its path.

## Scan the Docker host (`host-rootfs/`)

```sh
export PROVASET_CONTENT_DIR="$PWD/dist/content" PROVASET_TRUST_DIR="$PWD/dist/content/keys"
docker compose -f examples/host-rootfs/docker-compose.yml up -d
docker compose -f examples/host-rootfs/docker-compose.yml logs -f scanner
docker compose -f examples/host-rootfs/docker-compose.yml cp scanner:/data/reports ./reports
```

The container gets the host's `/` read-only at `/host`, the content directory read-only at `/content`, and no network. It runs as uid 65532 with every capability dropped.

One scan, no service and no state directory:

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v /:/host:ro -v "$PWD/dist/content:/content:ro" \
  provaset:dev scan --target rootfs:/host --content /content --format table
```

The same works for any directory that holds a root filesystem, for example an unpacked container image or a mounted disk image: replace `/` with that directory.

A `rootfs:` scan is offline. It reads packages, files and configuration. When nothing at all can be identified, for example because the mount is missing and the directory is empty, the target is reported as failed and the exit code is 2. It cannot see listeners, running processes, active units or sysctl values, so it reports them as unknown, and a detection that depends on one of them returns `affected_exposure_unknown`. A file only root can read is unknown too, because the scanner does not run as root. The compose file has a commented opt-in for that case and explains the trade.

## Scan hosts over SSH (`ssh/`)

On each target, create an unprivileged account for the scanner and install the public key:

```sh
sudo useradd --system --create-home --shell /bin/sh provaset
sudo install -d -m 0700 -o provaset -g provaset /home/provaset/.ssh
sudo install -m 0600 -o provaset -g provaset provaset.pub /home/provaset/.ssh/authorized_keys
```

On the machine that runs the scanner, create the key and the `known_hosts` file:

```sh
install -d -m 0700 examples/ssh/secrets
ssh-keygen -t ed25519 -N "" -C provaset -f examples/ssh/secrets/id_ed25519
cp examples/ssh/known_hosts.example examples/ssh/secrets/known_hosts
# Edit secrets/known_hosts: one line per target, with the host key read
# from the target itself. See the comments in the file.

# The image runs as uid 65532 and must be able to read both files.
sudo chown -R 65532:65532 examples/ssh/secrets
sudo chmod 0400 examples/ssh/secrets/id_ed25519
```

Edit `examples/ssh/provaset.yaml` (content source and targets). For content that you signed yourself, set `source: /content` and name the directories:

```sh
export PROVASET_CONTENT_DIR="$PWD/dist/content" PROVASET_TRUST_DIR="$PWD/dist/content/keys"
docker compose -f examples/ssh/docker-compose.yml up -d
```

After the first release, use the raw URL of your repository as the source and leave the variables out.

Things to know:

- The scanner refuses a host whose key is not in `known_hosts`. The command-line flag `--ssh-insecure-host-key` exists for the lab only, prints a warning and has no equivalent in the configuration file.
- The key above has no passphrase, so protect the directory. `examples/ssh/.gitignore` keeps `secrets/` out of version control. An encrypted key works too: export its passphrase as `PROVASET_SSH_KEY_PASSPHRASE` in the shell that runs `docker compose`. The scanner never takes a passphrase from the command line or the configuration file.
- Collection is read-only. An unprivileged account cannot read every file: what it cannot read is reported as unknown, never as absent.
- The scan account's logins appear in the target's own logs. Use a dedicated account so that they can be told apart.

With the plain binary, without Docker:

```sh
bin/provaset scan --target ssh://provaset@host1.example.internal \
  --ssh-key examples/ssh/secrets/id_ed25519 \
  --known-hosts examples/ssh/secrets/known_hosts \
  --state /var/lib/provaset/state --format table
```

## The general service (`scanner/`)

The same service without target-specific mounts. Point it at your own configuration and trust directory:

```sh
PROVASET_CONFIG=/etc/provaset/provaset.yaml PROVASET_TRUST_DIR=/etc/provaset/trust docker compose -f examples/scanner/docker-compose.yml up -d
```

To use content that you signed yourself, set `content.source: /content` in your configuration and export `PROVASET_CONTENT_DIR` and `PROVASET_TRUST_DIR` as above.

For a private content repository, export `PROVASET_CONTENT_TOKEN` in the shell that runs `docker compose`. The compose file passes the variable by name and never stores its value.

Reports are written to the `reports` volume. Copy them out with `docker compose -f examples/scanner/docker-compose.yml cp scanner:/data/reports ./reports`. To write them straight to a host directory, replace the volume with a bind mount of a directory owned by uid 65532.
