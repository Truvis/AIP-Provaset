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
    command = ["docker", "run", "--rm", "--name", name, "--network", "none", "--memory", "2g", "--cpus", "2", "--tmpfs", "/small:size=64k", "-v", f"{HERE.parent}:/src:ro"]
    command += ["-v", f"{out}:/out"] if out else ["--tmpfs", "/out"]
    for key, value in environment.items():
        command += ["-e", f"{key}={value}"]
    try:
        done = subprocess.run([*command, image(), "pwsh", "-NoProfile", "-File", "/src/tests/target.ps1", "-Only", part], capture_output=True, text=True, timeout=1500)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    assert done.returncode == 0 and "0 failed" in done.stdout, "\n".join(line for line in done.stdout.splitlines() if not line.startswith("ok"))[-6000:] + done.stderr
    return done.stdout


@pytest.mark.parametrize("part", ["round", "refusals", "trouble", "others", "files", "disk", "failures", "power"])
def test_the_set_up_on_a_played_machine(part: str) -> None:
    prepare(part)


def test_every_script_has_only_its_own_files() -> None:
    """What the page for a person says about the script is what the script does."""
    script = (HERE.parent / "Prepare-ProvasetTarget.ps1").read_text(encoding="ascii")
    assert re.findall(r"-ExecutionPolicy (\w+)", script) and set(re.findall(r"-ExecutionPolicy (\w+)", script)) == {"RemoteSigned"}
    page = (ROOT / "docs" / "WINDOWS_SSH.md").read_text(encoding="ascii")
    assert len(page.split()) <= 900, f"the page for the owner has {len(page.split())} words"
    for word in "-Key", "-From", "-Check", "-Undo", "-WhatIf", "Get-FileHash", "Unblock-File", "20 minutes":
        assert word in page, word
    for words in "Done. The scanner can read this machine now", "STOPPED", "Reason:", "BAD":
        assert words in page and words in script, words
    assert set(re.findall(r"-ExecutionPolicy (\w+)", page)) == {"RemoteSigned"}
    # The administrator starts it again later, so it never lies in a folder that every account can change.
    assert "C:\\Program Files\\ProvasetSetup" in page and "C:\\ProvasetSetup" not in page + (ROOT / "docs" / "WINDOWS_TESTING.md").read_text(encoding="ascii")
    for words in "ipconfig", "Bridged", "ADDRESS-OF-THE-SCANNER", "Windows has to restart", "there is no version data":
        assert words in page, words
    for words in "Windows has to restart", "does not lie where only administrators can change it", "ADDRESS-OF-THE-SCANNER":
        assert words in script, words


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
    # Since the set-up somebody has changed the settings for everybody: variables from outside, and an authority whose
    # signature opens every account. The block has to hold against both.
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(given / "ca")], check=True)
    subprocess.run(["ssh-keygen", "-q", "-s", str(given / "ca"), "-I", "someone", "-n", "provaset", str(given / "other_key.pub")], check=True)
    settings = given / "sshd_config"
    settings.write_bytes(b"AcceptEnv *\r\nTrustedUserCAKeys /set/ca.pub\r\n" + settings.read_bytes())
    host = (given / "ssh_host_ed25519_key.pub").read_text().strip()
    (given / "known_hosts").write_text("127.0.0.1 " + " ".join(host.split()[:2]) + "\n")
    # The reader of the played machine sees what the set-up has made of it.
    told = json.loads((HERE / "machines" / "server-2022-administrator.json").read_text())
    safe = {"owner": "S-1-5-32-544", "rules": [["Allow", "S-1-5-18", 2032127], ["Allow", "S-1-5-32-544", 2032127]]}
    told.update(account="system", task="S-1-5-18", acl={path: safe for path in ("C:\\Program Files\\Provaset", "C:\\ProgramData\\Provaset", "C:\\ProgramData\\ssh", "C:\\ProgramData\\Provaset\\facts.json", "C:\\ProgramData\\ssh\\sshd_config", "C:\\ProgramData\\ssh\\provaset_authorized_keys")})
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


def test_a_file_that_lies_there_already_is_not_used(machine: Machine) -> None:
    """Somebody has put a facts.new with rights of his own there. The task writes a new file."""
    new = SENT.replace("facts.json", "facts.new")
    assert machine.run("sh", "-c", f"rm -f '{SENT}'; echo x > '{new}'; chown provaset '{new}'; chmod 666 '{new}'").returncode == 0
    assert machine.task() == 0
    assert machine.run("stat", "-c", "%U %a", SENT).stdout == "root 644\n" and machine.run("ls", new).returncode != 0


def test_a_machine_that_can_no_longer_read_itself_says_so(machine: Machine) -> None:
    assert machine.task() == 0
    failed = machine.run("env", "PVS_MACHINE=/set/no-such-file", "pwsh", "-NoProfile", "-File", "/played/Save-ProvasetFacts.ps1")
    assert failed.returncode == 2
    error = SENT.replace("facts.json", "facts.error")
    word = machine.run("cat", error).stdout
    said = "\n".join(json.loads(machine.scan().stdout)["targets"][0]["incomplete"])
    assert f"it could not read itself the last time ({word})" in said and "writes new ones every four hours" not in said, said
    # The word goes over the network only in its closed form.
    machine.run("sh", "-c", f"echo 'x; erika.mustermann' > '{error}'")
    said = "\n".join(json.loads(machine.scan().stdout)["targets"][0]["incomplete"])
    assert "it could not read itself the last time (Unknown)" in said and "mustermann" not in said, said
    assert machine.task() == 0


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
    assert re.fullmatch(f"-----BEGIN PROVASET FACTS 2 {once} 20[0-9TZ:-]+Z ok-----", good[0]) and good[-1] == f"-----END PROVASET FACTS {once}-----"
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


def test_no_variable_from_outside_reaches_the_program(machine: Machine) -> None:
    done = machine.ssh("-o", "SetEnv=COR_ENABLE_PROFILING=1 COR_PROFILER_PATH=/tmp/x PSModulePath=/tmp/x", "provaset@127.0.0.1", "whoami")
    assert done.stdout.strip() == REFUSED
    got = machine.run("cat", "/tmp/environment").stdout
    assert "SSH_ORIGINAL_COMMAND=whoami" in got and "COR_" not in got and "PSModulePath" not in got, got


def test_one_session_for_each_login(machine: Machine) -> None:
    at, once = "provaset@127.0.0.1", "facts-" + "0" * 32
    ssh = "ssh -F none -i /set/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ControlPath=/tmp/one"
    done = machine.run("sh", "-c", f"{ssh} -o ControlMaster=yes -N {at} & sleep 2; ({ssh} {at} {once} >/tmp/first) & sleep 0.3; {ssh} {at} {once} >/tmp/second; wait %2; {ssh} -O exit {at}")
    assert "Session open refused by peer" in done.stderr, done.stderr
    assert machine.run("cat", "/tmp/first").stdout.startswith("-----BEGIN PROVASET FACTS 2 ")


def test_nobody_else_gets_in(machine: Machine) -> None:
    at = "provaset@127.0.0.1"
    other = machine.ssh(at, key="other_key")
    assert other.returncode == 255 and "Permission denied (publickey)" in other.stderr
    # A key that somebody signed whom this machine trusts. OpenSSH finds the signature beside the key by itself.
    signed = machine.ssh("-o", "CertificateFile=/set/other_key-cert.pub", at, "facts-" + "0" * 32, key="other_key")
    assert signed.returncode == 255 and "Permission denied (publickey)" in signed.stderr, signed.stdout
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
    # Whatever the document says about itself: the program looks who may change the file.
    for change, back in (["chmod", "o+w", SENT], ["chmod", "o-w", SENT]), (["chown", "provaset", SENT], ["chown", "root", SENT]):
        assert machine.run(*change).returncode == 0
        assert "somebody who is no administrator may change the file with the facts" in with_text(document)
        assert machine.run(*back).returncode == 0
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
