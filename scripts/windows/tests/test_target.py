"""Windows over SSH, without a Windows: the set-up against a played machine, and what it sets up behind a real SSH server.

Needs Docker, the image of test_windows.py and the package list of Alpine for the first run, which adds the SSH
server of OpenSSH (target.Dockerfile). The containers have no network and are removed.

A run here does not show that the set-up works on Windows. It shows that the settings hold in the program that the SSH
server of Windows is made of, that everything is taken back, and that the scanner and the programs fit together.

    python3 -m pytest scripts/windows/tests/test_target.py
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from test_windows import HERE, IMAGE, available

ROOT = HERE.parents[2]
PLAYED = "provaset-ws-windows:test"
SENT = "/usr/share\\Provaset\\facts.json"  # on Linux this is one file in /usr with a long name


def image() -> str:
    """The image that plays Windows. Skips when it is not there and cannot be made."""
    if not available():
        pytest.skip(f"needs Docker and the image {IMAGE}")
    if subprocess.run(["docker", "image", "inspect", PLAYED], capture_output=True).returncode == 0:
        return PLAYED
    command = ["docker", "build", "-q", "--network", "host", "-t", PLAYED, "-f", str(HERE / "target.Dockerfile")]
    for name in "HTTPS_PROXY", "HTTP_PROXY":
        if os.environ.get(name):
            command += ["--build-arg", f"{name}={os.environ[name]}"]
    if os.environ.get("SSL_CERT_FILE"):
        command += ["--secret", f"id=build_ca,src={os.environ['SSL_CERT_FILE']}"]
    done = subprocess.run([*command, str(HERE)], capture_output=True, text=True, timeout=600)
    if done.returncode:
        pytest.skip("the image with the SSH server cannot be made: " + done.stderr[-300:])
    return PLAYED


def prepare(part: str, out: Path | None = None, **environment: str) -> str:
    name = "provaset-ws-target-" + uuid.uuid4().hex[:8]
    command = ["docker", "run", "--rm", "--name", name, "--network", "none", "--memory", "2g", "--cpus", "2", "-v", f"{HERE.parent}:/src:ro"]
    command += ["-v", f"{out}:/out"] if out else ["--tmpfs", "/out"]
    for key, value in environment.items():
        command += ["-e", f"{key}={value}"]
    try:
        done = subprocess.run([*command, image(), "pwsh", "-NoProfile", "-File", "/src/tests/target.ps1", "-Only", part], capture_output=True, text=True, timeout=1500)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    assert done.returncode == 0 and "0 failed" in done.stdout, "\n".join(line for line in done.stdout.splitlines() if not line.startswith("ok"))[-6000:] + done.stderr
    return done.stdout


@pytest.mark.parametrize("part", ["round", "refusals", "trouble", "failures"])
def test_the_set_up_on_a_played_machine(part: str) -> None:
    prepare(part)


def test_every_script_has_only_its_own_files() -> None:
    """What the page for a person says about the script is what the script does."""
    script = (HERE.parent / "Prepare-ProvasetTarget.ps1").read_text(encoding="ascii")
    assert re.findall(r"-ExecutionPolicy (\w+)", script) and set(re.findall(r"-ExecutionPolicy (\w+)", script)) == {"RemoteSigned"}
    page = (ROOT / "docs" / "WINDOWS_SSH.md").read_text(encoding="ascii")
    assert len(page.split()) <= 700, f"the page for the owner has {len(page.split())} words"
    for word in "-Key", "-From", "-Check", "-Undo", "-WhatIf", "Get-FileHash", "Unblock-File", "20 minutes":
        assert word in page, word
    for words in "Done. The scanner can read this machine now", "STOPPED", "Reason:", "BAD":
        assert words in page and words in script, words
    assert set(re.findall(r"-ExecutionPolicy (\w+)", page)) == {"RemoteSigned"}


class Machine:
    """The played Windows with its SSH server."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.name = folder, "provaset-ws-sshd-" + uuid.uuid4().hex[:8]

    def run(self, *command: str, **options) -> subprocess.CompletedProcess:
        return subprocess.run(["docker", "exec", *options.pop("flags", []), self.name, *command], capture_output=True, text=True, timeout=options.pop("timeout", 120), **options)

    def task(self) -> int:
        return self.run("/played/task.sh").returncode

    def ssh(self, *words: str, key: str = "key", program: str = "ssh") -> subprocess.CompletedProcess:
        options = ["-F", "none", "-i", f"/set/{key}", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
        return self.run("timeout", "60", program, *options, *words)

    def scan(self, *words: str, command: str = "scan") -> subprocess.CompletedProcess:
        more = ["--content", "/content", "--allow-unsigned"] if command == "scan" else []
        return self.run("/provaset", command, "--target", "ssh+windows://provaset@127.0.0.1", "--ssh-key", "/set/key", "--known-hosts", "/set/known_hosts", *more, *words)


@pytest.fixture(scope="module")
def machine(tmp_path_factory: pytest.TempPathFactory):
    played = image()
    if not shutil.which("go"):
        pytest.skip("needs Go")
    folder = tmp_path_factory.mktemp("windows")
    binary = folder / "provaset"
    subprocess.run(["go", "build", "-o", str(binary), "./cmd/provaset"], cwd=ROOT, check=True, env={**os.environ, "CGO_ENABLED": "0"}, timeout=900)
    given = folder / "set"
    given.mkdir()
    for name in "key", "other_key", "ssh_host_ed25519_key":
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "SYSTEM@PVS-HOST-77", "-f", str(given / name)], check=True)
    prepare("export", given, PVT_KEY=" ".join((given / "key.pub").read_text().split()[:2]), PVT_FROM="127.0.0.1")
    host = (given / "ssh_host_ed25519_key.pub").read_text().strip()
    (given / "known_hosts").write_text("127.0.0.1 " + " ".join(host.split()[:2]) + "\n")
    # The reader of the played machine sees what the set-up has made of it.
    told = json.loads((HERE / "machines" / "server-2022-administrator.json").read_text())
    safe = {"owner": "S-1-5-32-544", "rules": [["Allow", "S-1-5-18", 2032127], ["Allow", "S-1-5-32-544", 2032127]]}
    told.update(account="system", task="S-1-5-18", acl={path: safe for path in ("C:\\Program Files\\Provaset", "C:\\ProgramData\\Provaset\\facts.json", "C:\\ProgramData\\ssh\\sshd_config", "C:\\ProgramData\\ssh\\provaset_authorized_keys")})
    told["files"]["C:\\ProgramData\\ssh\\sshd_config"] = (given / "sshd_config").read_text().splitlines()
    told["files"]["C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub"] = [host]
    (given / "machine.json").write_text(json.dumps(told))
    it = Machine(given)
    subprocess.run(["docker", "run", "-d", "--rm", "--name", it.name, "--network", "none", "--memory", "2g", "--cpus", "2", "-v", f"{HERE.parent}:/src:ro", "-v", f"{given}:/set:ro", "-v", f"{binary}:/provaset:ro", "-v", f"{ROOT / 'content'}:/content:ro", played, "sh", "/src/tests/target_server.sh"], check=True, capture_output=True)
    try:
        for _ in range(100):
            if "Server listening" in subprocess.run(["docker", "logs", it.name], capture_output=True, text=True).stderr:
                break
            time.sleep(0.2)
        yield it
    finally:
        subprocess.run(["docker", "rm", "-f", it.name], capture_output=True)


def test_before_the_task_has_run(machine: Machine) -> None:
    machine.run("rm", "-f", SENT)
    done = machine.scan()
    assert done.returncode == 2 and "its task has written nothing yet" in done.stdout, done.stdout + done.stderr


def test_a_scan_reads_the_machine(machine: Machine) -> None:
    assert machine.task() == 0
    done = machine.scan()
    target = json.loads(done.stdout)["targets"][0]
    assert not target.get("error"), target["error"]
    assert target["transport"] == "ssh" and target["id"] == "127.0.0.1"
    assert target["facts_summary"]["os"]["pretty_name"].startswith("Windows Server 2022"), target["facts_summary"]
    assert any("the machine wrote its facts on" in line for line in target["incomplete"])
    # The set-up is as it should be, so nothing is said about it.
    assert not any("SSH server" in line or "administrator may change" in line for line in target["incomplete"]), target["incomplete"]
    facts = machine.scan(command="facts")
    assert facts.returncode == 0 and json.loads(facts.stdout)["os"]["build"] == "10.0.20348.6016", facts.stderr
    for word in "MARKER", "mustermann", "PVS-HOST", "EXAMPLECORP":
        assert word not in done.stdout + facts.stdout


def test_the_document_is_replaced_in_one_step_and_an_error_leaves_the_old_one(machine: Machine) -> None:
    assert machine.task() == 0 and machine.task() == 0
    before = machine.run("cat", SENT).stdout
    assert json.loads(before)["host_keys"] == [" ".join((machine.folder / "ssh_host_ed25519_key.pub").read_text().split()[:2])]
    broken = machine.run("env", "PVS_MACHINE=/set/no-such-file", "pwsh", "-NoProfile", "-File", "/played/Save-ProvasetFacts.ps1")
    assert broken.returncode == 2 and machine.run("cat", SENT).stdout == before
    assert re.fullmatch(r"[A-Za-z]{1,60}", machine.run("cat", SENT.replace("facts.json", "facts.error")).stdout)
    assert machine.task() == 0 and machine.run("ls", SENT.replace("facts.json", "facts.error")).returncode != 0


REFUSED = "-----PROVASET REFUSED-----"


def test_the_key_opens_one_document_and_nothing_else(machine: Machine) -> None:
    """Test W3 of docs/WINDOWS_TESTING.md, against the same settings in OpenSSH."""
    assert machine.task() == 0
    at = "provaset@127.0.0.1"
    for words in ([at], [at, "whoami"], [at, "facts"], [at, "facts-0123"], [at, "facts-" + "0" * 32 + "; whoami"], [at, "facts-" + "0" * 32 + "\nwhoami"], [at, "$(whoami)"], [at, "powershell.exe -Command whoami"], ["-s", at, "sftp"], ["-o", "SendEnv=PATH", "-o", "SetEnv=SSH_ORIGINAL_COMMAND=x COR_PROFILER=x", at, "whoami"]):
        done = machine.ssh(*words)
        assert done.stdout.strip() == REFUSED and done.returncode == 3, (words, done.stdout, done.stderr)
    # A terminal is refused, and then ssh gives up by itself.
    for words in (["-tt", at], ["-tt", at, "cmd.exe"]):
        done = machine.ssh(*words)
        assert "PTY allocation request failed" in done.stderr and done.stdout.strip() in ("", REFUSED), (words, done.stdout, done.stderr)
    # The one right question gets the document, and the answer repeats it.
    once = "0123456789abcdef" * 2
    good = machine.ssh(at, "facts-" + once).stdout.splitlines()
    assert good[0].startswith(f"-----BEGIN PROVASET FACTS 1 {once} 20") and good[-1] == f"-----END PROVASET FACTS {once}-----"
    # No file transfer.
    moved = machine.run("sh", "-c", f"echo ls | timeout 30 sftp -b - -F none -i /set/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null {at}")
    assert moved.returncode != 0 and "facts" not in moved.stdout
    assert machine.run("sh", "-c", f"timeout 30 scp -O -F none -i /set/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null {at}:/etc/passwd /tmp/stolen; test -s /tmp/stolen").returncode != 0
    # No connection through the machine, in no direction.
    through = machine.ssh("-W", "127.0.0.1:22", at)
    assert "SSH-2.0" not in through.stdout and through.returncode != 0
    for words in (["-R", "9999:127.0.0.1:22"], ["-R", "/tmp/x:127.0.0.1:22"], ["-D", "9998"]):
        done = machine.ssh("-o", "ExitOnForwardFailure=yes", *words, at, "whoami")
        assert done.stdout.strip() in ("", REFUSED), done.stdout
    machine.run("sh", "-c", f"timeout 5 ssh -F none -N -i /set/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -L 9997:127.0.0.1:22 {at} & sleep 2; (echo; sleep 1) | nc -w 2 127.0.0.1 9997 >/tmp/through; wait")
    assert machine.run("cat", "/tmp/through").stdout == ""


def test_nobody_else_gets_in(machine: Machine) -> None:
    at = "provaset@127.0.0.1"
    other = machine.ssh(at, key="other_key")
    assert other.returncode == 255 and "Permission denied (publickey)" in other.stderr
    # The right key from another address
    away = machine.ssh("-b", "127.0.0.2", at)
    assert away.returncode == 255 and "Permission denied" in away.stderr
    # No password is even asked for, so the right one does not help.
    password = machine.run("timeout", "30", "ssh", "-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no", at)
    assert password.returncode == 255 and "Permission denied (publickey)" in password.stderr
    # The server was put there for the scanner, so no other account gets in.
    assert machine.ssh("root@127.0.0.1").returncode == 255


def test_the_scanner_says_what_is_wrong(machine: Machine) -> None:
    assert machine.task() == 0
    document = machine.run("cat", SENT).stdout

    def with_text(text: str) -> str:
        subprocess.run(["docker", "exec", "-i", machine.name, "sh", "-c", f"cat > '{SENT}'"], input=text, text=True, check=True)
        done = machine.scan()
        assert done.returncode == 2, done.stdout
        return json.loads(done.stdout)["targets"][0]["error"]

    mine = json.loads(document)["host_keys"][0]
    other = "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + b"x" * 32).decode()
    assert "other host keys" in with_text(document.replace(mine, other))
    assert "The machine writes new ones every four hours" in with_text(re.sub(r'"collected_at": "\d{4}', '"collected_at": "2025', document))
    assert "cannot be used" in with_text(document[: len(document) // 2])
    assert "somebody who is no administrator may change the programs" in with_text(document.replace('"guard.program_writable_by_others": {"state":"ok","value":false}', '"guard.program_writable_by_others": {"state":"ok","value":true}'))
    assert machine.run("chmod", "600", SENT).returncode == 0
    assert "may not read the file" in with_text(document)
    machine.run("rm", "-f", SENT)
    # Another host key than the approved one: nothing is sent.
    known = machine.folder / "known_hosts"
    was = known.read_text()
    try:
        known.write_text("127.0.0.1 " + other + "\n")
        done = machine.scan()
        assert done.returncode == 2 and "is not the key recorded" in done.stdout, done.stdout + done.stderr
    finally:
        known.write_text(was)
