def sub(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:100])
        text = text.replace(old, new)
    open(path, "w").write(text)

sub(".github/scripts/test_check_packaging.py", [('"\\ne2e: build\\n", "\\nend2end: build\\n"', '"\\ne2e: content-release-dev\\n", "\\nend2end: content-release-dev\\n"')])
sub("internal/content/testdata/vectors/README.md", [
("1. Build the private key in memory from the secret key printed in RFC 8032\n   section 7.1 (TEST 1). No private key file is stored here, not even this one.",
 "1. Build the private key in memory from `key.seed_hex` in `vectors.json`, the\n   32 byte seed that the RFC prints. No private key file is stored here."),
])

sub("README.md", [
("- **`lab/`**, Docker targets in vulnerable, fixed, backported and feature-off states, and a harness that proves each sample detection end to end.",
 "- **`lab/`**, Docker targets in vulnerable, fixed, backported and feature-off states, a harness that compares every verdict with one written down beforehand, and a demo of both loops: content signing and the pipeline."),
("| `version_unknown` | The package is installed and the content has no row for this distribution and release |",
 "| `version_unknown` | The software is installed and the content cannot place its version: there is no row for this distribution and release, or an offline scan found a program whose version it cannot ask for |"),
("Every affected finding is reported at vendor severity. Unknown is never reported as fixed or as not exposed.",
 "Every affected finding is reported at vendor severity. Unknown is never reported as fixed or as not exposed. A finding from a detection that no person has reviewed is marked as such."),
("""- **Not production ready.** One signing key, one content origin, unsigned binaries, AI-drafted content that needs human review, and data sources""",
 """- **Not production ready.** One signing key, one content origin, unsigned binaries, seven sample detections that a model wrote and no person has reviewed, and data sources"""),
("""make build            # bin/vscan, static, no cgo
make test             # Go tests
make vet              # gofmt check and go vet
pip install -e "./pipeline[dev]"
make pytest           # pipeline tests, no network and no API key
""", """make build            # bin/vscan, static, no cgo
make test             # Go tests
make vet              # gofmt check and go vet
python3 -m venv .venv && . .venv/bin/activate
pip install -e "./pipeline[dev]"
make pytest           # pipeline tests, no network and no API key
"""),
("""`make help` lists every target.
""", """`make help` lists every target. The targets that run Python use `python3`. Keep the virtual environment active, or pass `PYTHON=.venv/bin/python`.
"""),
("""make content-release-dev  # rebuilds content/index.json and signs it with the development key
```

`content-release-dev` lints every detection, refuses drafts, and writes the development public key to `content/keys/dev-1.json` so the scanner can check the result. Never serve content signed this way to scanners you do not own.
""", """make content-release-dev  # copies the detections to dist/content and signs the copy
```

`content-release-dev` lints every detection, refuses drafts, and writes the index, its signature and the development public key to `dist/content`, which git ignores. `content/` itself holds no signed index until the first real release (`docs/RUNBOOK.md` section 3). No person has reviewed the samples, so the target switches the review gate off and prints a warning that names them. That works only with a key whose id starts with `dev-`. Never serve content signed this way to scanners outside your own lab.
"""),
("""make docker    # the harness runs the image for the offline and the SSH scans
make e2e
```

The lab builds the fixture containers and checks that each one is in the state it claims. It then scans each fixture up to three ways: live through a `docker:` target with the binary, as an exported root filesystem with the image, and over SSH with the image where the fixture runs sshd. It compares every verdict with `lab/expected.yaml`. It needs Docker, PyYAML and signed content (the step above), and it scans nothing but containers it starts itself. `make e2e E2E_ARGS="--fixtures ssh-vuln --modes docker"` narrows a run. See `lab/README.md`.
""", """make docker    # the scanner image, vscan:dev
make e2e       # about 50 seconds when the fixture images are built
make demo      # about 50 seconds
```

`make e2e` signs `dist/content`, builds the fixture containers and checks that each one is in the state it claims. It then scans each fixture up to four ways: live through a `docker:` target with the binary, as an exported root filesystem with the image, over SSH with the image where the fixture runs sshd, and over HTTP with the image where it runs nginx. It compares every verdict with `lab/expected.yaml`. `make e2e E2E_ARGS="--fixtures ssh-vuln --modes docker"` narrows a run. See `lab/README.md`.

`make demo` runs the two loops of the project from start to end: signed content is pulled over HTTPS and used by the service in its container, tampered content is refused, and three pipeline drafts go through a proposal, the review gate, a release and a scan. `docs/DEMO.md` shows its commands and their output.

Both need Docker and the Python environment above, and scan nothing but containers and files they make themselves.
"""),
("""# Plain binary, content straight from the checkout
bin/vscan scan --target rootfs:/mnt/image --content content --format table
""", """# Plain binary, with the content signed above
bin/vscan scan --target rootfs:/mnt/image --content dist/content --format table
"""),
("""  -v /:/host:ro -v "$PWD/content:/content:ro" \\
""", """  -v /:/host:ro -v "$PWD/dist/content:/content:ro" \\
"""),
("An offline scan reads packages, files and configuration. It reports runtime facts",
 "`--content` checks the signature against the keys inside the directory, which shows that it is intact and not who made it. Add `--trust <dir>`, or pull into a state directory as below, to check it against your own keys.\n\nAn offline scan reads packages, files and configuration. It reports runtime facts"),
("""  --ssh-key /path/to/id_ed25519 --known-hosts /path/to/known_hosts \\
  --content content --format table
""", """  --ssh-key /path/to/id_ed25519 --known-hosts /path/to/known_hosts \\
  --content dist/content --format table
"""),
("""### Pull signed content from a URL

```sh
""", """### Pull signed content from a URL

This needs a content repository with a first release in it (`docs/RUNBOOK.md` section 3.2). To try the same commands before that, use `--source dist/content --trust dist/content/keys`.

```sh
"""),
("| 1 | At least one `exposed` or `potential` finding |\n| 2 | Usage or runtime error |",
 "| 1 | At least one `exposed` or `potential` finding, also when another target could not be scanned |\n| 2 | Usage or runtime error, or a target that could not be scanned |"),
("They are in the report. Gate automation on the report's counts, not on the exit code alone.",
 "They are in the report. Gate automation on the report's counts, not on the exit code alone. The report, the table and standard error always name a target that failed."),
("2. **Review.** A person checks the proposal against `docs/AUTHORING.md` section 8 and merges it.",
 "2. **Review.** A person checks the proposal against `docs/AUTHORING.md` section 8, adds their name to `provenance.reviewed_by` and merges it."),
("Three things stand between a model's draft and a scanner, and none of them is the model:",
 "Four things stand between a model's draft and a scanner, and none of them is the model:"),
("""- **The scanner checks for itself.** A detection""",
 """- **The release step wants a name.** `vforge release` refuses to sign anything while one detection names no reviewer or has tier `draft`. The development override works with a `dev-` key only, and the scanner marks every finding from an unreviewed detection.
- **The scanner checks for itself.** A detection"""),
("- AI-authored content must be reviewed by a person before release.\n",
 "- AI-authored content must be reviewed by a person before release. None of the seven samples has been.\n- A third-party package with the same name as a distribution's package can be judged by the wrong row. A detection drafted by the pipeline can call a vulnerable nginx.org build `not_affected` for that reason.\n"),
("| `docs/RUNBOOK.md` | Keys, releases, rotation, revocation, verification failures |\n",
 "| `docs/RUNBOOK.md` | Keys, releases, rotation, revocation, verification failures |\n| `docs/DEMO.md` | Both loops, start to end, with real output |\n"),
])

sub("docs/API.md", [
("`make help` lists them. The ones for Go work: `build`, `test`, `vet` (with a gofmt check), `schema-check`, `lint-content`, `lint-examples`, `dev-keys`. Only `clean` deletes anything: the built binary and `dist/`.",
 "`make help` lists them. The ones for Go work: `build`, `test`, `vet` (with a gofmt check), `schema-check`, `lint-content`, `lint-examples`, `dev-keys`. `content-release-dev` signs a copy of the detections in `dist/content`. `e2e` does that too and then runs the lab over all fixtures. `demo` runs the signed content loop and the pipeline loop (`docs/DEMO.md`). Only `clean` deletes anything: the built binary and `dist/`."),
("Every package below is written and tested.\n",
 "Every package below is written and tested on its own. Status of the whole, on 25 December 2026: `make e2e` passes on 14 fixtures in all four modes, and `make demo` passes. `docs/LIMITS.md` section 7 lists what is known not to work.\n"),
("| `internal/collect` | Transports and fact collectors |",
 "| `internal/collect` | Transports and fact collectors. All four transports are run by the lab, `local:` by its unit tests and by hand only |"),
])

sub("examples/README.md", [
("""Content must be signed before any example can load it. A fresh checkout holds a signed index under `content/` once the first release has been made (`docs/RUNBOOK.md` section 3). Check with:

```sh
bin/vscan content pull --source content --trust content/keys --state "$(mktemp -d)"
```
""", """Content must be signed before any example can load it. `content/` holds a signed index once the first release has been made (`docs/RUNBOOK.md` section 3.2). Until then, sign a copy for your own lab with `make content-release-dev`, which writes it to `dist/content`, and check it with:

```sh
bin/vscan content pull --source dist/content --trust dist/content/keys --state "$(mktemp -d)"
```

The commands below use that copy. After a release, leave the two `VSCAN_*_DIR` variables out and mount `content` in place of `dist/content`.
"""),
("""docker compose -f examples/host-rootfs/docker-compose.yml up -d
docker compose -f examples/host-rootfs/docker-compose.yml logs -f scanner
""", """export VSCAN_CONTENT_DIR="$PWD/dist/content" VSCAN_TRUST_DIR="$PWD/dist/content/keys"
docker compose -f examples/host-rootfs/docker-compose.yml up -d
docker compose -f examples/host-rootfs/docker-compose.yml logs -f scanner
"""),
("the content directory of this checkout read-only at `/content`, and no network.",
 "the content directory read-only at `/content`, and no network."),
("""  -v /:/host:ro -v "$PWD/content:/content:ro" \\
""", """  -v /:/host:ro -v "$PWD/dist/content:/content:ro" \\
"""),
])
sub("examples/host-rootfs/docker-compose.yml", [
("""# From the repository root, with the image built (make docker):
#
""", """# From the repository root, with the image built (make docker). The content has
# to be signed. Before the first release that is a copy made for the lab with
# "make content-release-dev":
#
#   export VSCAN_CONTENT_DIR="$PWD/dist/content" VSCAN_TRUST_DIR="$PWD/dist/content/keys"
"""),
("""#     -v /:/host:ro -v "$PWD/content:/content:ro" \\
""", """#     -v /:/host:ro -v "$PWD/dist/content:/content:ro" \\
"""),
])
