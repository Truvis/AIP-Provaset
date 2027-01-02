#!/usr/bin/env python3
"""Self-test for check_packaging.py.

    python3 .github/scripts/test_check_packaging.py

It copies the files the checker reads into a temporary directory, confirms
that the unmodified copy passes, then breaks one thing at a time and
confirms that the checker reports it. A checker that cannot fail proves
nothing, so every rule that guards a security property has a case here.

The temporary directory is created and removed by this script. Nothing in
the repository is changed.
"""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

import check_packaging  # noqa: E402

# What the checker reads. Source trees it only needs to exist are stubbed.
COPY_FILES = [
    "Dockerfile", ".dockerignore", "docker-compose.yml", "Makefile", "README.md", ".gitignore", ".gitattributes",
    "go.mod", "go.sum", "pipeline/pyproject.toml", "pipeline/requirements.lock", "pipeline/requirements-signing.lock",
    "pipeline/provaforge/signing.py",
]
COPY_TREES = ["docs", "examples", "schema", "sources", "scripts", ".github"]
STUB_FILES = {
    "cmd/provaset/main.go": "package main\n",
    "pipeline/provaforge/run.py": "import json\n",
    "internal/model/doc.go": 'package model\n\nconst EngineVersion = "0.2.0"\n',
}


def make_copy(dst: pathlib.Path) -> None:
    for rel in COPY_FILES:
        if (REPO / rel).exists():
            (dst / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, dst / rel)
    for rel in COPY_TREES:
        shutil.copytree(REPO / rel, dst / rel,
                        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "secrets", "testdata"))
    for rel, body in STUB_FILES.items():
        path = dst / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)


def edit(root: pathlib.Path, rel: str, old: str, new: str, count: int = 1) -> None:
    path = root / rel
    text = path.read_text()
    if old not in text:
        raise AssertionError(f"test setup: {old!r} not found in {rel}")
    path.write_text(text.replace(old, new, count))


def append(root: pathlib.Path, rel: str, text: str) -> None:
    path = root / rel
    path.write_text(path.read_text() + text)


# Built from two pieces so that this file does not itself contain the name
# the checker looks for.
EXCLUDED_HOST = "ten" + "able.com"

RELEASE = ".github/workflows/content-release.yml"
INTEL = ".github/workflows/content-intel.yml"
DELIVER = ".github/workflows/content-deliver.yml"
VERSION_DATA = ".github/workflows/version-data.yml"
ADDED = ".github/workflows/content-added.yml"
RULE = ".github/workflows/only-adds.yml"

# (name, mutation, text that must appear in a failure)
CASES = [
    ("script pipes a download into a shell",
     lambda r: append(r, "scripts/install.sh", "curl -fsSL https://example.com/x | sudo sh\n"),
     "pipes a download into a shell"),
    ("script downloads without a certificate check",
     lambda r: edit(r, "scripts/install.sh", "curl --fail", "curl --insecure --fail"),
     "without checking the certificate"),
    ("script accepts any host key",
     lambda r: edit(r, "scripts/scan-ssh.sh", "--known-hosts /ssh/known_hosts", "--ssh-insecure-host-key"),
     "switches a check of the scanner off"),
    ("script accepts unsigned content",
     lambda r: edit(r, "scripts/scan-web.sh", "--state /state --format json", "--content /state --allow-unsigned --format json"),
     "switches a check of the scanner off"),
    ("script accepts any certificate",
     lambda r: edit(r, "scripts/scan-web.sh", "--state /state --format json", "--state /state --probe-insecure-tls --format json"),
     "switches a check of the scanner off"),
    ("script trusts unsigned packages",
     lambda r: edit(r, "scripts/install.sh", "apt-get install -y", "apt-get install --allow-unauthenticated -y"),
     "check of a package or certificate off"),
    ("script starts a privileged container",
     lambda r: edit(r, "scripts/lib/common.sh", "--read-only --cap-drop ALL", "--privileged"),
     "gives a container rights"),
    ("script adds the user to the docker group",
     lambda r: append(r, "scripts/install.sh", 'sudo usermod -aG docker "$(id -un)"\n'),
     "rights of an administrator"),
    ("script removes the data directory",
     lambda r: append(r, "scripts/stop-console.sh", 'rm -rf "$DATA_DIR"\n'),
     "removes a whole home, data or project directory"),
    ("script without set -eu",
     lambda r: edit(r, "scripts/scan-web.sh", "\nset -eu\n", "\nset -e\n"),
     "set -eu is missing"),
    ("script without help",
     lambda r: edit(r, "scripts/scan-web.sh", "-h | --help)", "--manual)"),
     "has no --help"),
    ("script that is not executable",
     lambda r: (r / "scripts/scan-web.sh").chmod(0o644),
     "is not executable"),
    ("script with a syntax error",
     lambda r: append(r, "scripts/scan-web.sh", "if true; then\n"),
     "scripts/scan-web.sh: syntax"),
    ("script that is missing",
     lambda r: (r / "scripts/collect-results.sh").unlink(),
     "scripts: expected"),
    ("script that is not in the guide",
     lambda r: (r / "docs/VM_TESTING.md").write_text((r / "docs/VM_TESTING.md").read_text().replace("scan-image.sh", "scan-picture.sh")),
     "does not mention scripts/scan-image.sh"),
    ("guide names a script that does not exist",
     lambda r: append(r, "docs/VM_TESTING.md", "\nStart scripts/do-everything.sh.\n"),
     "which does not exist"),
    ("unreviewed detections signed elsewhere",
     lambda r: append(r, "scripts/scan-web.sh", "# --allow-unreviewed\n"),
     "only update-content.sh may sign"),
    ("another key for the Docker repository",
     lambda r: edit(r, "scripts/install.sh", "9DC858229FC7DD38854AE2D88D81803C0EBFCD88", "0000000000000000000000000000000000000000"),
     "must compare the key of the Docker repository"),
    ("a real key in the script for the lab",
     lambda r: edit(r, "scripts/proxmox/create-lab.sh", "\nkey=\n", "\nkey='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDd9mUzLsxL7NqFXisIy3qCHmHfGgZbtXvyl5Hm8ridj'\n"),
     "scripts/proxmox/create-lab.sh: holds a public key"),
    ("a script for the lab that loads a program into a shell",
     lambda r: append(r, "scripts/proxmox/create-lab.sh", "curl -fsSL https://example.com/x | bash\n"),
     "scripts/proxmox/create-lab.sh: pipes a download into a shell"),
    ("a second account with all rights in the lab",
     lambda r: append(r, "scripts/proxmox/create-lab.sh", "echo 'other ALL=(ALL) NOPASSWD:ALL'\n"),
     "scripts/proxmox/create-lab.sh: gives an account the rights"),
    ("the removal of the lab is gone",
     lambda r: (r / "scripts/proxmox/remove-lab.sh").unlink(),
     "scripts/proxmox: expected"),
    ("prepare-target needs a second file",
     lambda r: edit(r, "scripts/prepare-target.sh", "\nset -eu\n", "\nset -eu\n. ./lib/common.sh\n"),
     "must work as a single file"),
    ("helper image runs as root",
     lambda r: edit(r, "scripts/tools/Dockerfile", "USER 65532:65532", "USER 0:0"),
     "scripts/tools/Dockerfile: USER must be"),
    ("helper image installs unpinned packages",
     lambda r: edit(r, "scripts/tools/Dockerfile", "--require-hashes ", ""),
     "from the lock file with hashes"),
    ("helper image sees everything",
     lambda r: edit(r, "scripts/tools/Dockerfile.dockerignore", "\n*\n", "\n"),
     "must start by excluding everything"),
    ("console compose is reachable from everywhere",
     lambda r: edit(r, "examples/console/docker-compose.yml", '"127.0.0.1:${PROVASET', '"${PROVASET'),
     "on 127.0.0.1 only"),
    ("console compose shares the network of the machine",
     lambda r: edit(r, "examples/console/docker-compose.yml", "    read_only: true\n", "    read_only: true\n    network_mode: host\n"),
     "network_mode must not be set"),
    ("console compose lets the console write to its key",
     lambda r: edit(r, "examples/console/docker-compose.yml", "        target: /console/master.key\n        read_only: true\n", "        target: /console/master.key\n"),
     "/console/master.key must be mounted read-only"),
    ("console compose puts everything into one volume",
     lambda r: edit(r, "examples/console/docker-compose.yml", "-data}:/console/data", "-data}:/console"),
     "may write to /console/data and /console/state only"),
    ("console compose leaves a volume behind",
     lambda r: edit(r, "examples/console/docker-compose.yml", "      - /data:ro,size=64k\n", ""),
     "leaves a volume behind"),
    ("console compose without its own health check",
     lambda r: edit(r, "examples/console/docker-compose.yml", '"console", "health"', '"content", "status"'),
     "the health check must be"),
    ("console compose kills the console",
     lambda r: edit(r, "examples/console/docker-compose.yml", "stop_grace_period: 40s", "stop_grace_period: 1s"),
     "stop_grace_period must be at least"),
    ("console compose for an open port adds more than a port",
     lambda r: append(r, "examples/console/docker-compose.open.yml", "    privileged: true\n"),
     "may only publish the port"),
    ("dockerfile with a data directory of root",
     lambda r: edit(r, "Dockerfile", "chmod 0700 /rootfs/console/data", "chmod 0755 /rootfs/console/data"),
     "must belong to 65532 with mode 0700"),
    ("the guide of the console leaves a script out",
     lambda r: edit(r, "docs/CONSOLE_GUIDE.md", "scripts/reset-admin.sh", "scripts/reset.sh", -1),
     "does not mention scripts/reset-admin.sh"),
    ("compose privileged",
     lambda r: edit(r, "docker-compose.yml", "    read_only: true\n", "    read_only: true\n    privileged: true\n"),
     "privileged must not be set"),
    ("compose writable root filesystem",
     lambda r: edit(r, "docker-compose.yml", "    read_only: true\n", "    read_only: false\n"),
     "read_only must be true"),
    ("compose keeps capabilities",
     lambda r: edit(r, "examples/ssh/docker-compose.yml", "      - ALL\n", "      - NET_RAW\n"),
     "cap_drop must be [ALL]"),
    ("compose runs as root",
     lambda r: edit(r, "docker-compose.yml", "    restart: unless-stopped\n", "    restart: unless-stopped\n    user: \"0:0\"\n"),
     "must not run as uid 0"),
    ("compose host mount is writable",
     lambda r: edit(r, "examples/host-rootfs/docker-compose.yml",
                    "        source: /\n        target: /host\n        read_only: true\n",
                    "        source: /\n        target: /host\n        read_only: false\n"),
     "/host must be read-only"),
    ("compose mounts the Docker socket",
     lambda r: edit(r, "docker-compose.yml", "    volumes:\n", "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"),
     "Docker socket"),
    ("compose without a memory limit",
     lambda r: edit(r, "examples/ssh/docker-compose.yml", "    mem_limit: 2560m\n", ""),
     "no mem_limit"),
    ("compose without the content mount",
     lambda r: edit(r, "docker-compose.yml", "        target: /content\n", "        target: /elsewhere\n"),
     "no mount at /content"),
    ("dockerfile without GOMEMLIMIT",
     lambda r: edit(r, "Dockerfile", "ENV GOMEMLIMIT=1GiB", "ENV OTHER=1"),
     "must set GOMEMLIMIT"),
    ("compose stores a token value",
     lambda r: edit(r, "docker-compose.yml", "      - PROVASET_CONTENT_TOKEN\n", "      - PROVASET_CONTENT_TOKEN=abc\n"),
     "environment must not carry values"),
    ("compose runs another command",
     lambda r: edit(r, "docker-compose.yml", 'command: ["run", "--config", "/config/provaset.yaml"]', 'command: ["version"]'),
     "command must be"),
    ("dockerfile runs as root",
     lambda r: edit(r, "Dockerfile", "USER 65532:65532", "USER 0:0"),
     "USER must be a numeric id that is not 0"),
    ("dockerfile without healthcheck",
     lambda r: edit(r, "Dockerfile", "HEALTHCHECK --interval=5m", "# HEALTHCHECK --interval=5m"),
     "no HEALTHCHECK"),
    ("dockerfile with cgo",
     lambda r: edit(r, "Dockerfile", "CGO_ENABLED=0", "CGO_ENABLED=1"),
     "CGO_ENABLED=0"),
    ("dockerfile on a full base image",
     lambda r: edit(r, "Dockerfile", "FROM scratch", "FROM debian:12"),
     "final image must be minimal"),
    ("dockerfile copies a missing path",
     lambda r: edit(r, "Dockerfile", "COPY schema/ ./schema/", "COPY schemas/ ./schemas/"),
     "does not exist in the repository"),
    ("dockerfile copies an ignored path",
     lambda r: edit(r, "Dockerfile", "COPY schema/ ./schema/", "COPY schema/ ./schema/\nCOPY docs/ ./docs/"),
     "excluded by .dockerignore"),
    ("dockerignore lets keys in",
     lambda r: edit(r, ".dockerignore", "!schema/\n", "!schema/\n!.dev-keys/\n"),
     ".dev-keys must stay out"),
    ("dockerignore lets all scripts in",
     lambda r: edit(r, ".dockerignore", "!scripts/windows/embed.go\n", "!scripts/\n"),
     "scripts must stay out"),
    ("dockerignore forgets the script for Windows",
     lambda r: edit(r, ".dockerignore", "!scripts/windows/Prepare-ProvasetTarget.ps1\n", ""),
     "excluded by .dockerignore"),
    ("workflow action on a branch",
     lambda r: edit(r, ".github/workflows/ci.yml", "actions/checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8", "actions/checkout@v6.0.1"),
     "is not pinned by commit"),
    ("workflow third-party action",
     lambda r: edit(r, ".github/workflows/ci.yml", "actions/setup-go@4dc6199c7b1a012772edbd06daecab0f50c9053c", "someone/setup-go@4dc6199c7b1a012772edbd06daecab0f50c9053c"),
     "not a first-party action"),
    ("ci gets a write permission",
     lambda r: edit(r, ".github/workflows/ci.yml", "permissions:\n  contents: read\n", "permissions:\n  contents: write\n"),
     "top-level permissions must not grant write"),
    ("ci uses a secret",
     lambda r: edit(r, ".github/workflows/ci.yml", "      - name: Build\n        run: go build ./...\n",
                    "      - name: Build\n        env:\n          K: ${{ secrets.PROVAFORGE_SIGNING_KEY }}\n        run: go build ./...\n"),
     "uses secrets it should not"),
    ("ci keeps the token in the checkout",
     lambda r: edit(r, ".github/workflows/ci.yml", "persist-credentials: false", "persist-credentials: true"),
     "persist-credentials: false"),
    ("release without the path filter",
     lambda r: edit(r, ".github/workflows/content-release.yml", '      - "content/detections/**"\n', '      - "content/**"\n'),
     "limited to content/detections/**"),
    ("release on pull requests",
     lambda r: edit(r, ".github/workflows/content-release.yml", "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n"),
     "triggers must be push and workflow_dispatch"),
    ("release without the bot guard",
     lambda r: edit(r, ".github/workflows/content-release.yml", "      && github.actor != 'github-actions[bot]'\n", ""),
     "skip pushes made by the Actions bot"),
    ("release on every branch",
     lambda r: edit(r, RELEASE, "    branches:\n      - main\n", ""),
     "push must be limited to the default branch"),
    ("release signs without lint",
     lambda r: edit(r, RELEASE, "run: make lint-content", "run: echo skipped"),
     "linted before it is signed"),
    ("release key in job env",
     lambda r: edit(r, RELEASE, "    environment: content-release\n",
                    "    environment: content-release\n    env:\n      PROVAFORGE_SIGNING_KEY: ${{ secrets.PROVAFORGE_SIGNING_KEY }}\n"),
     "sets a secret in job-level env"),
    ("release key in the index job",
     lambda r: edit(r, RELEASE, "          REVOKE_IDS: ${{ steps.revoke.outputs.ids }}\n",
                    "          REVOKE_IDS: ${{ steps.revoke.outputs.ids }}\n          K: ${{ secrets.PROVAFORGE_SIGNING_KEY }}\n"),
     "only the sign job may see a secret"),
    ("release key without the environment",
     lambda r: edit(r, RELEASE, "    environment: content-release\n", ""),
     "must use the content-release environment"),
    ("release key given to an action",
     lambda r: edit(r, RELEASE, "          name: unsigned-index\n          path: ${{ runner.temp }}/unsigned\n",
                    "          name: unsigned-index\n          path: ${{ runner.temp }}/unsigned\n          token: ${{ secrets.PROVAFORGE_SIGNING_KEY }}\n"),
     "presence check and the signing step only"),
    ("release sign job can write",
     lambda r: edit(r, RELEASE, "    environment: content-release\n    permissions:\n      contents: read\n",
                    "    environment: content-release\n    permissions:\n      contents: write\n"),
     "index and sign jobs must be read-only"),
    ("release sign job installs the pipeline",
     lambda r: edit(r, RELEASE, "-r pipeline/requirements-signing.lock", "-r pipeline/requirements.lock"),
     "requirements-signing.lock only"),
    ("release sign job builds something",
     lambda r: edit(r, RELEASE, "          python -m provaforge.signing --index", "          make build\n          python -m provaforge.signing --index"),
     "may run Python and provaforge.signing only"),
    ("release signer revokes what the index job says",
     lambda r: edit(r, RELEASE, "          IN_REVOKE: ${{ inputs.revoke }}\n          IN_UNREVOKE: ${{ inputs.unrevoke }}\n          IN_DROP: ${{ inputs.drop_bundles }}\n          SKIP",
                    "          IN_REVOKE: ${{ needs.index.outputs.ids }}\n          IN_UNREVOKE: ${{ inputs.unrevoke }}\n          IN_DROP: ${{ inputs.drop_bundles }}\n          SKIP"),
     "the ids to revoke and to restore from the inputs"),
    ("release signer without the names",
     lambda r: edit(r, RELEASE, '--revoke "$IN_REVOKE" ', ""),
     "the ids to revoke and to restore from the inputs"),
    ("release installs without hashes",
     lambda r: edit(r, RELEASE, "pip install --require-hashes --only-binary", "pip install --only-binary"),
     "from a lock file with hashes"),
    ("release upgrades pip",
     lambda r: edit(r, RELEASE, "          python -m pip install --require-hashes",
                    "          python -m pip install --upgrade pip\n          python -m pip install --require-hashes"),
     "from a lock file with hashes"),
    ("release action by tag",
     lambda r: edit(r, RELEASE, "actions/checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8", "actions/checkout@v6.0.1"),
     "must be pinned by commit"),
    ("release restores a cache",
     lambda r: edit(r, RELEASE, "          cache: false\n", ""),
     "must set cache: false"),
    ("release forgets the pending index",
     lambda r: edit(r, RELEASE, ' PENDING="$RUNNER_TEMP/pending"', ""),
     "pending release must count"),
    ("release pushes before it verifies",
     lambda r: edit(r, RELEASE, "bin/provaset content pull --source content --trust content/keys", "echo content pull"),
     "must be verified with the scanner"),
    ("release publishes in spite of a failure",
     lambda r: edit(r, RELEASE, "    if: needs.sign.outputs.signed == 'true'\n", "    if: always()\n"),
     "publish must depend on sign"),
    ("propose installs without hashes",
     lambda r: edit(r, ".github/workflows/content-propose.yml", "pip install --require-hashes --only-binary :all: --no-deps -r pipeline/requirements.lock",
                    "pip install -e ./pipeline"),
     "from a lock file with hashes"),
    ("lock without a hash",
     lambda r: edit(r, "pipeline/requirements-signing.lock", "    --hash=sha256:", "    # sha256:", count=1000),
     "not pinned by version and hash"),
    ("signing lock grows",
     lambda r: append(r, "pipeline/requirements-signing.lock", "httpx==0.28.1 --hash=sha256:" + "0" * 64 + "\n"),
     "more than cryptography needs"),
    ("lock lacks a dependency",
     lambda r: edit(r, "pipeline/pyproject.toml", '    "httpx>=0.27",\n', '    "httpx>=0.27",\n    "left-pad>=1",\n'),
     "lacks ['left-pad']"),
    ("propose on a schedule",
     lambda r: edit(r, ".github/workflows/content-propose.yml", "on:\n  workflow_dispatch:\n", "on:\n  schedule:\n    - cron: \"0 3 * * *\"\n  workflow_dispatch:\n"),
     "only trigger must be workflow_dispatch"),
    ("release without the switch",
     lambda r: edit(r, ".github/workflows/content-release.yml", "vars.PROVAFORGE_RELEASE_ENABLED == 'true'\n      && ", ""),
     "content-release.yml: the repository variable switch is missing"),
    ("propose without the switch",
     lambda r: edit(r, ".github/workflows/content-propose.yml", "vars.PROVAFORGE_PROPOSE_ENABLED == 'true' && inputs.confirm_spend", "inputs.confirm_spend"),
     "repository variable switch is missing"),
    ("propose confirmed by default",
     lambda r: edit(r, ".github/workflows/content-propose.yml",
                    'description: "I understand that this run calls a paid model API"\n        type: boolean\n        default: false',
                    'description: "I understand that this run calls a paid model API"\n        type: boolean\n        default: true'),
     "confirm_spend must default to false"),
    ("propose pastes an input into a script",
     lambda r: edit(r, ".github/workflows/content-propose.yml", "          make content-draft WORK=work", "          echo ${{ inputs.cve_ids }} && make content-draft WORK=work"),
     "pastes an input or event field into a script"),
    ("propose gives the publish job the API key",
     lambda r: edit(r, ".github/workflows/content-propose.yml", "          GH_TOKEN: ${{ github.token }}\n",
                    "          GH_TOKEN: ${{ github.token }}\n          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}\n"),
     "publish job must not see the API key"),
    ("propose draft job can write",
     lambda r: edit(r, ".github/workflows/content-propose.yml", "    permissions:\n      contents: read\n", "    permissions:\n      contents: write\n"),
     "draft job must be read-only"),
    ("release signer believes the index job about approvals",
     lambda r: edit(r, RELEASE, '--content content --bundles "$RUNNER_TEMP/unsigned"', '--content "$RUNNER_TEMP/unsigned"'),
     "the signer must read the approvals from the reviewed checkout"),
    ("release puts files of the index job into the signer's checkout",
     lambda r: edit(r, RELEASE, "          name: unsigned-index\n          path: ${{ runner.temp }}/unsigned\n", "          name: unsigned-index\n          path: content\n"),
     "files of other jobs must stay out of the checkout that the signer reads"),
    ("release copies an approval before it signs",
     lambda r: edit(r, RELEASE, "          python -m provaforge.signing --index", '          cp -R "$RUNNER_TEMP/unsigned/approvals" content/\n          python -m provaforge.signing --index'),
     "the sign job must not change the checkout before it signs"),
    ("release takes a file out that the index job names",
     lambda r: edit(r, RELEASE, "          IN_DROP: ${{ inputs.drop_bundles }}\n          SKIP", "          IN_DROP: ${{ needs.index.outputs.drop }}\n          SKIP"),
     "what may be taken out from the inputs of the run"),
    ("release forgets an approved batch",
     lambda r: edit(r, RELEASE, ' BATCH="$batch"', ""),
     "an approved batch must be collected"),
    ("release goes on without a file that the scanner refuses",
     lambda r: edit(r, RELEASE, 'select(.status != "current" or .skipped != null)', "select(false)"),
     "that the scanner does not take must stop"),
    ("the run without a person brings its own rule",
     lambda r: edit(r, RULE, "  pull_request_target:\n", "  pull_request:\n"),
     "the rule must come from the default branch"),
    ("the rule looks at the branch of the pull request",
     lambda r: edit(r, RULE, "          persist-credentials: false\n", "          persist-credentials: false\n          ref: ${{ github.event.pull_request.head.sha }}\n"),
     "one checkout of the default branch"),
    ("the rule starts something else",
     lambda r: edit(r, RULE, '          python3 -m provaforge.onlyadds', '          make lint-added\n          python3 -m provaforge.onlyadds'),
     "the program of the default branch judges, and nothing else runs"),
    ("another workflow uses the trigger of the rule",
     lambda r: edit(r, ".github/workflows/ci.yml", "  pull_request:\n", "  pull_request_target:\n"),
     "ci.yml: pull_request_target must not be used"),
    ("a new test does not start the signing",
     lambda r: edit(r, ADDED, '      - "content/tests/**"\n', ""),
     "content-added.yml: a new check, a new test"),
    ("the part that only adds is on by default",
     lambda r: edit(r, ADDED, "vars.PROVAFORGE_ADDED_ENABLED == 'true'\n      && ", ""),
     "content-added.yml: job check must be off by default"),
    ("the part that only adds is signed with the key for releases",
     lambda r: edit(r, ADDED, "PROVAFORGE_SIGNING_KEY: ${{ secrets.PROVAFORGE_ADDING_KEY }}", "PROVAFORGE_SIGNING_KEY: ${{ secrets.PROVAFORGE_SIGNING_KEY }}"),
     "content-added.yml: uses secrets it should not"),
    ("the job with the adding key builds the scanner",
     lambda r: edit(r, ADDED, "          python -m provaforge.added sign", "          make build\n          python -m provaforge.added sign"),
     "the job with the key must not build or start the scanner"),
    ("the adding key is no secret of its environment",
     lambda r: edit(r, ADDED, "    environment: content-added\n", ""),
     "only job sign may use the environment content-added"),
    ("release is not started by an approval",
     lambda r: edit(r, RELEASE, '      - "content/approvals/*/approval.json"\n', ""),
     "content/intel/provaset.json and the approvals, found"),
    *[(f"a workflow approves: {name}", lambda r, line=line: edit(r, VERSION_DATA, "          python -m provaforge.cli offer --bundles", f"          {line}\n          python -m provaforge.cli offer --bundles"),
       "version-data.yml: job offer approves version data. Only a person does that") for name, line in {
        "the command": "provaforge approve --bundles x",
        "a terminal that is none": 'script -qc "python -m provaforge.cli approve" /dev/null',
        "make": "make approve-version-data",
        "two spaces": "python -m provaforge.cli  approve",
        "a line break": "python -m provaforge.cli \\\n            approve",
        "an option in between": "python -m provaforge.cli --content content approve",
        "quotes": "python -m provaforge.cli 'approve'",
        "a variable": "cmd=approve; python -m provaforge.cli $cmd",
        "the library": "python -c 'from provaforge.approval import record; record(...)'",
        "a copy": 'cp "$RUNNER_TEMP/a.json" content/approvals/1234/a.json',
        "a file written in Python": """python -c 'open("content/approvals/1234/approval.json","w")'""",
        "a redirect": 'echo "{}" > content/approvals/x/approval.json',
        "a patch": "git apply approval.patch",
        "capitals": "python -c 'import provaforge.signing as s; print(s.APPROVAL_FILE)'",
    }.items()],
    ("a workflow approves through its environment",
     lambda r: edit(r, VERSION_DATA, "      DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}\n", "      DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}\n      STEP: approve\n"),
     "version-data.yml: job offer approves version data"),
    ("a workflow approves with make",
     lambda r: edit(r, RELEASE, "run: make lint-content", "run: make lint-content approve-version-data"),
     "content-release.yml: job index approves version data"),
    ("a script approves",
     lambda r: append(r, "scripts/update-content.sh", 'contained "$TOOLS_IMAGE" python3 -m provaforge.cli approve --bundles /bundles\n'),
     "scripts/update-content.sh: approves version data"),
    ("a tool approves",
     lambda r: append(r, "scripts/tools/show_batch.py", 'WORD = "approve"\n'),
     "scripts/tools/show_batch.py: approves version data"),
    ("the pipeline approves by itself",
     lambda r: append(r, "pipeline/provaforge/run.py", "from .approval import approve, record\n"),
     "pipeline/provaforge/run.py: only provaforge approve writes an approval"),
    ("git changes the line ends of what a person approved",
     lambda r: edit(r, ".gitattributes", "/content/** -text", "/content/** text=auto"),
     ".gitattributes: git must not change line ends below content/"),
    ("offer works with the checkout of the start",
     lambda r: edit(r, VERSION_DATA, "          ref: ${{ github.event.repository.default_branch }}\n", ""),
     "the offer job must check out the default branch of now"),
    ("a pull request of a fork counts as the release",
     lambda r: edit(r, RELEASE, "| select(.isCrossRepository | not)", ""),
     "a pull request from a fork must not count as ours"),
    ("release signer takes the pending release from the index job",
     lambda r: edit(r, RELEASE, "          name: unsigned-index\n          path: ${{ runner.temp }}/unsigned\n", "          name: unsigned-index\n          path: ${{ runner.temp }}/unsigned\n      - uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v7.0.0\n        with:\n          name: pending-index\n          path: ${{ runner.temp }}/earlier\n"),
     "the sign job must read the pending release itself"),
    ("release signer changes its checkout with git",
     lambda r: edit(r, RELEASE, "          python -m provaforge.signing --index", '          git checkout version-data/offer -- content\n          python -m provaforge.signing --index'),
     "the sign job must not change the checkout before it signs"),
    ("release leaves an approved batch out by itself",
     lambda r: edit(r, RELEASE, "SKIP: ${{ (inputs.skip_version_data || inputs.drop_bundles != '') && '--skip-version-data' || '' }}", "SKIP: --skip-version-data"),
     "only the person who starts the run may leave an approved batch out"),
    ("the release forgets a kind of version data",
     lambda r: edit(r, RELEASE, "for part in rows meta attacks applies signals.json.gz kernel.jsonl.gz; do", "for part in rows meta attacks signals.json.gz kernel.jsonl.gz; do"),
     "must copy every kind of version data"),
    ("git takes a kind of version data",
     lambda r: edit(r, ".gitignore", "/content/applies/\n", ""),
     "content/applies/ is version data"),
    ("nobody can take a wrong condition out",
     lambda r: edit(r, RELEASE, "|applies/[a-z0-9]", "|apply/[a-z0-9]"),
     "drop_bundles must take every kind"),
    ("nobody can accept a smaller kernel map",
     lambda r: edit(r, VERSION_DATA, "|kernel\\.jsonl\\.gz", ""),
     "accept_move must take every kind"),
    ("signing learns a new kind and the workflows do not",
     lambda r: edit(r, "pipeline/provaforge/signing.py", r"|kernel\.jsonl\.gz|", r"|kernel\.jsonl\.gz|sounds/[a-z]{1,9}\.jsonl\.gz|"),
     "content/sounds/ is version data"),
    ("another target approves",
     lambda r: edit(r, "Makefile", "test:\n\t$(GO) test ./...\n", "test: approve-batch\n\t$(GO) test ./...\n"),
     "target test approves version data"),
    ("version data without the switch",
     lambda r: edit(r, VERSION_DATA, "vars.PROVAFORGE_VERSION_DATA_ENABLED == 'true'\n      && ", ""),
     "version-data.yml: the repository variable switch is missing"),
    ("version data on every push",
     lambda r: edit(r, VERSION_DATA, "on:\n  schedule:", "on:\n  push:\n  schedule:"),
     "version-data.yml: triggers must be schedule and workflow_dispatch"),
    ("version data read with a token",
     lambda r: edit(r, VERSION_DATA, "          IN_ACCEPT: ${{ inputs.accept_move }}\n", "          IN_ACCEPT: ${{ inputs.accept_move }}\n          GH_TOKEN: ${{ github.token }}\n"),
     "the read job must have no secret and no token"),
    ("version data read with a secret",
     lambda r: edit(r, VERSION_DATA, "          IN_ACCEPT: ${{ inputs.accept_move }}\n", "          IN_ACCEPT: ${{ inputs.accept_move }}\n          K: ${{ secrets.PROVAFORGE_SIGNING_KEY }}\n"),
     "version-data.yml: uses secrets it should not"),
    ("version data read by a job that can write",
     lambda r: edit(r, VERSION_DATA, "    permissions:\n      contents: read\n", "    permissions:\n      contents: write\n"),
     "version-data.yml: the read job must be read-only"),
    ("version data read with the token in the checkout",
     lambda r: edit(r, VERSION_DATA, "persist-credentials: false", "persist-credentials: true"),
     "must not keep the token in its checkout"),
    ("version data read and offered in one job",
     lambda r: edit(r, VERSION_DATA, '          python -m provaforge.cli offer --bundles', '          python -m provaforge.cli bundle --out x\n          python -m provaforge.cli offer --bundles'),
     "the job that can write must not read the public lists"),
    ("version data pushed without the report",
     lambda r: edit(r, VERSION_DATA, '          python -m provaforge.cli offer --bundles', '          git push origin HEAD:version-data/next\n          python -m provaforge.cli offer --bundles'),
     "only provaforge offer may push"),
    ("version data pastes an input into a script",
     lambda r: edit(r, VERSION_DATA, "          for group in $IN_ACCEPT; do", "          for group in ${{ inputs.accept_move }}; do"),
     "pastes an input or event field into a script"),
    ("version data action by tag",
     lambda r: edit(r, VERSION_DATA, "actions/checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8", "actions/checkout@v6.0.1"),
     "must be pinned by commit"),
    ("delivery without the switch",
     lambda r: edit(r, DELIVER, "vars.PROVAFORGE_RELEASE_ENABLED == 'true'\n      && ", ""),
     "content-deliver.yml: the repository variable switch"),
    ("delivery of every change",
     lambda r: edit(r, DELIVER, '      - "content/index.json"\n', '      - "content/**"\n'),
     "content-deliver.yml: push must be limited to the signed index"),
    ("delivery without the checks",
     lambda r: edit(r, DELIVER, "python -m provaforge.cli deliver --provaset-bin bin/provaset", "git push --force origin HEAD:content-live"),
     "only provaforge deliver may push"),
    ("delivery with a secret",
     lambda r: edit(r, DELIVER, "          PYTHONPATH: pipeline\n", "          PYTHONPATH: pipeline\n          K: ${{ secrets.PROVAFORGE_SIGNING_KEY }}\n"),
     "content-deliver.yml: uses secrets it should not"),
    ("a workflow that nobody knows",
     lambda r: (r / ".github/workflows/other.yml").write_text((r / DELIVER).read_text()),
     "workflows: expected"),
    ("makefile clean widened",
     lambda r: edit(r, "Makefile", '\trm -rf "$(ROOT)dist"\n', '\trm -rf "$(ROOT)dist"\n\trm -rf content\n'),
     "clean must remove only the binary and dist"),
    ("makefile another target deletes",
     lambda r: edit(r, "Makefile", "test:\n\t$(GO) test ./...\n", "test:\n\trm -rf work\n\t$(GO) test ./...\n"),
     "target test must not delete anything"),
    ("makefile target removed",
     lambda r: edit(r, "Makefile", "\ne2e: e2e-detections e2e-coverage\n", "\nend2end: e2e-detections e2e-coverage\n"),
     "target e2e is missing"),
    ("makefile syntax error",
     lambda r: append(r, "Makefile", "\nifeq (\n"),
     "make -n"),
    ("config unknown key",
     lambda r: edit(r, "examples/provaset.yaml", "  on_start: true\n", "  on_start: true\n  cron: \"0 * * * *\"\n"),
     "unknown keys in scan"),
    ("config bad duration",
     lambda r: edit(r, "examples/ssh/provaset.yaml", "  pull_interval: 1h\n", "  pull_interval: hourly\n"),
     "not a Go duration"),
    ("config holds a secret",
     lambda r: edit(r, "examples/ssh/provaset.yaml", "ssh:\n", "ssh:\n  # password: hunter2\n"),
     "must not hold a secret"),
    ("config bad target",
     lambda r: edit(r, "examples/host-rootfs/provaset.yaml", "  - rootfs:/host\n", "  - /host\n"),
     "not a target"),
    ("doc with an em dash",
     lambda r: append(r, "README.md", "\nOne thing \u2014 another.\n"),
     "contains an em dash"),
    ("first page hides that no person has approved anything",
     lambda r: edit(r, "README.md", "No person has approved a check or version data", "The checks are good"),
     "README.md: does not mention: No person has approved a check or version data"),
    ("first page without a picture that it shows",
     lambda r: (r / "docs/images/scan-dark.webp").unlink(),
     "README.md: shows docs/images/scan-dark.webp, which does not exist"),
    ("first page with a picture that is too large",
     lambda r: (r / "docs/images/scan-dark.webp").write_bytes(b"x" * 260_000),
     "docs/images/scan-dark.webp: 260000 bytes"),
    ("picture without a dark one",
     lambda r: append(r, "README.md", '\n<img src="docs/images/scan-light.webp" width="932" alt="A scan">\n'),
     "stands outside of <picture>"),
    ("picture that nobody can see large",
     lambda r: edit(r, "README.md", '<a href="docs/images/scan-light.webp">\n<picture>', '<a href="docs/images/scan-light.webp"><picture>'),
     "GitHub makes it small"),
    ("picture without a text",
     lambda r: edit(r, "README.md", 'alt="A scan of 41 machines', 'alt="A scan" title="A scan of 41 machines'),
     "a picture needs a dark <source>"),
    ("picture that nothing shows",
     lambda r: (r / "docs/images/old-light.webp").write_bytes(b"x"),
     "docs/images/old-light.webp: README.md does not show it"),
    ("first page leads to a heading that is gone",
     lambda r: edit(r, "docs/DEVICES.md", "## 0. Ask one device", "## 0. One device"),
     "docs/DEVICES.md has no heading for #0-ask-one-device"),
    ("doc names a missing file",
     lambda r: append(r, "docs/LIMITS.md", "\nSee `docs/NOPE.md`.\n"),
     "names a path that does not exist"),
    ("doc with broken json",
     lambda r: append(r, "docs/ARCHITECTURE.md", "\n```json\n{\"a\": }\n```\n"),
     "json block does not parse"),
    ("security doc loses a STRIDE row",
     lambda r: edit(r, "docs/SECURITY.md", "| R | No record of what was signed |", "| X | No record of what was signed |"),
     "lacks rows for ['R']"),
    ("limits doc loses the licence statement",
     lambda r: edit(r, "docs/LIMITS.md", "CC BY-SA 4.0", "an open licence", count=10),
     "does not mention: CC BY-SA 4.0"),
    ("worked example drifts from the guide",
     lambda r: edit(r, "examples/detections/PROVASET-EXAMPLE-0001.json", '"fixed": "2.4.1-1+deb12u2"', '"fixed": "2.4.1-1+deb12u3"'),
     "differs from"),
    ("worked example breaks the schema",
     lambda r: edit(r, "examples/detections/PROVASET-EXAMPLE-0001.json", '"tier": "T3"', '"tier": "T9"'),
     "does not validate against schema/detection.schema.json"),
    ("worked example points at a real host",
     lambda r: edit(r, "examples/detections/PROVASET-EXAMPLE-0001.json", "https://example.com/tracker/", "https://tracker.example.org/", count=20),
     "every URL must be under example.com"),
    ("private key in an example",
     lambda r: (r / "examples" / "key.json").write_text(
         '{"key_id": "x", "algorithm": "ed25519", "private_key": "' + "A" * 43 + '="}\n'),
     "a provaset private key file"),
    ("pem key in a doc",
     lambda r: append(r, "docs/RUNBOOK.md", "\n-----BEGIN OPENSSH " + "PRIVATE KEY-----\n"),
     "a PEM private key"),
    ("link to an excluded vendor",
     lambda r: append(r, "docs/LIMITS.md", "\nCompare with https://www." + EXCLUDED_HOST + "/.\n"),
     "refers to " + EXCLUDED_HOST),
    ("required file removed",
     lambda r: (r / "docs" / "RUNBOOK.md").rename(r / "docs" / "RUNBOOK.txt"),
     "missing file: docs/RUNBOOK.md"),
    ("threat reports read without the switch",
     lambda r: edit(r, INTEL, "vars.PROVAFORGE_INTEL_ENABLED == 'true'", "true"),
     "content-intel.yml: the repository variable switch is missing"),
    ("threat reports read every hour",
     lambda r: edit(r, INTEL, '"23 4 * * *"', '"23 * * * *"'),
     "at most once a day"),
    ("threat reports read by the job that can write",
     lambda r: edit(r, INTEL, "          make lint-intel\n", "          make lint-intel content-intel\n"),
     "must not read the site"),
    ("links pushed without a check",
     lambda r: edit(r, INTEL, "          make lint-intel\n", ""),
     "checked again before they are pushed"),
    ("links pushed to the default branch",
     lambda r: edit(r, INTEL, 'git push --force origin "$INTEL_BRANCH"', 'git push origin "$DEFAULT_BRANCH"'),
     "content-intel.yml: must never push to the default branch"),
    ("the job that reads the site can write",
     lambda r: edit(r, INTEL, "    permissions:\n      contents: read\n", "    permissions:\n      contents: write\n"),
     "content-intel.yml: the read job must be read-only"),
    ("a secret in the workflow for threat reports",
     lambda r: edit(r, INTEL, "          PYTHONPATH: pipeline\n", "          PYTHONPATH: pipeline\n          KEY: ${{ secrets.PROVAFORGE_SIGNING_KEY }}\n"),
     "content-intel.yml: uses secrets it should not"),
    ("a cache by tag",
     lambda r: edit(r, INTEL, "actions/cache@caa296126883cff596d87d8935842f9db880ef25", "actions/cache@v5.1.0"),
     "must be pinned by commit"),
]


class CheckerSelfTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="provaset-check-")
        cls.shellcheck, check_packaging.SHELLCHECK = check_packaging.SHELLCHECK, None
        cls.base = pathlib.Path(cls.tmp.name) / "base"
        cls.base.mkdir()
        make_copy(cls.base)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()
        check_packaging.SHELLCHECK = cls.shellcheck
        # Leave the module pointing at the real tree again.
        check_packaging.ROOT = REPO

    def fresh(self, name: str) -> pathlib.Path:
        dst = pathlib.Path(self.tmp.name) / name.replace(" ", "-")
        shutil.copytree(self.base, dst)
        return dst

    def test_unmodified_copy_passes(self) -> None:
        count, failures, _notes, _sections = check_packaging.run(self.fresh("clean copy"))
        self.assertEqual(failures, [])
        self.assertGreater(count, 500)

    def test_each_mutation_is_reported(self) -> None:
        for name, mutate, expected in CASES:
            with self.subTest(case=name):
                root = self.fresh(name)
                mutate(root)
                _count, failures, _notes, _sections = check_packaging.run(root)
                self.assertTrue(failures, f"{name}: the checker reported nothing")
                self.assertTrue(any(expected in f for f in failures),
                                f"{name}: no failure mentions {expected!r}; got {failures[:5]}")

    def test_shellcheck_findings_are_reported(self) -> None:
        if self.shellcheck is None:
            self.skipTest("shellcheck is not installed")
        root = self.fresh("shellcheck")
        append(root, "scripts/scan-web.sh", "rm -- $url\n")
        check_packaging.SHELLCHECK = self.shellcheck
        try:
            failures = check_packaging.run(root)[1]
        finally:
            check_packaging.SHELLCHECK = None
        self.assertTrue(any("shellcheck" in f and "SC2086" in f for f in failures), failures[:5])

    def test_files_that_git_ignores_are_not_part_of_the_repository(self) -> None:
        """examples/README.md tells the user to put a key and known_hosts into examples/ssh/secrets."""
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        root = self.fresh("ignored files")
        subprocess.run(["git", "init", "--quiet", str(root)], check=True)
        secrets = root / "examples" / "ssh" / "secrets"
        secrets.mkdir()
        key = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n"
        (secrets / "id_ed25519").write_text(key)
        (secrets / "known_hosts").write_text("host.example ssh-ed25519 AAAA\tno newline at the end")
        self.assertEqual(check_packaging.run(root)[1], [])
        # A new file that is not ignored is looked at, committed or not.
        (root / "examples" / "ssh" / "id_ed25519").write_text(key)
        self.assertTrue(any("PEM private key" in f for f in check_packaging.run(root)[1]))

    def test_case_names_are_unique(self) -> None:
        names = [name for name, _m, _e in CASES]
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main(verbosity=1)
