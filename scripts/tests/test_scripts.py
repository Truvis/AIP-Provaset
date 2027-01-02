#!/usr/bin/env python3
"""Tests of the scripts in scripts/ without Docker, without root and without a network.

    python3 scripts/tests/test_scripts.py        (or: make check-scripts)

Each test copies the project files that the scripts read into a temporary
directory, gives them a home directory of their own, and puts stand-ins for
docker, sudo, curl, gpg and ssh-keyscan first in PATH. The stand-ins write down
how they were called. So the tests show what the scripts would do and what they
refuse. They do not show that Docker, a real SSH server or the scanner works:
docs/VM_TESTING.md says how that was tested.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "tools"))
import show_batch  # noqa: E402
import show_report  # noqa: E402

SCRIPTS = sorted(p.name for p in (REPO / "scripts").glob("*.sh"))
ON_TARGET = "prepare-target.sh"
KEYGEN = shutil.which("ssh-keygen")
PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDd9mUzLsxL7NqFXisIy3qCHmHfGgZbtXvyl5Hm8ridj"
SETUP_TOKEN = "setup-token-that-nobody-may-see-in-a-file"

REPORT = {
    "schema_version": "1", "scanner_version": "0.1.0", "generated_at": "2026-12-25T00:00:00Z", "strict": False,
    "content": {"content_version": 3, "verified": True, "stale": False, "key_id": "dev-x", "age_seconds": 7200, "detections_loaded": 1, "detections_skipped": []},
    "targets": [{"target": "local:", "transport": "local", "unknown": [], "findings": [], "counts": {}, "detections_evaluated": 1, "detections_failed": []}],
}

# The stand-in for docker. Its behaviour is chosen by files in $FAKE. The file
# "console" is the container of the console: it is there while that runs, and it
# holds its log.
FAKE_DOCKER = r"""#!/bin/sh
printf '%s\n' "docker $*" >>"$FAKE/calls"
mounted() { printf '%s' "$*" | sed -n "s#.*source=\([^,]*\),target=$target.*#\1#p"; }
case "$1 $2" in
    "image inspect")
        case $* in *RootFS*) cat "$FAKE/image" ;; *io.provaset.source*) cat "$FAKE/source" ;; esac
        exit 0 ;;
    "build "*) [ ! -e "$FAKE/no-build" ] || { echo "ERROR: 502 Bad Gateway" >&2; exit 1; } ;;
    "pull "*) [ -e "$FAKE/source" ]; exit ;; # the source code that the ready images say they come from
    "tag provaset:last-console") echo layer-one >"$FAKE/image"; echo 0 >"$FAKE/health" ;; # the old program gets its name back
    "container inspect")
        [ -e "$FAKE/console" ] || exit 1
        case $* in *Running*) echo true ;; *RestartCount*) cat "$FAKE/restarts" ;; *Image*) echo sha256:one ;; esac
        exit 0 ;;
    "cp "*:/usr/local/bin/provaset) printf '#!/bin/sh\necho provaset\n' >"$FAKE/provaset"; tar -C "$FAKE" -c provaset; exit 0 ;;
    "network inspect") cat "$FAKE/network" 2>/dev/null; exit ;;
    "logs "*) cat "$FAKE/console" 2>/dev/null; exit 0 ;;
    "exec "*) exit "$(cat "$FAKE/health")" ;;
    "stop "* | "rm "*) rm -f "$FAKE/console"; exit 0 ;;
esac
[ "$1" != compose ] || case " $* " in
    *" version "*) exit 0 ;;
    *" up "*)
        if [ -s "$FAKE/up-error" ]; then cat "$FAKE/up-error" >&2; exit 1; fi
        cp "$FAKE/console-log" "$FAKE/console" 2>/dev/null || : >"$FAKE/console"
        echo 0 >"$FAKE/restarts"
        # A program that does not start, and that has touched the data before.
        if [ -e "$FAKE/bad-image" ] && cmp -s "$FAKE/bad-image" "$FAKE/image"; then
            echo 3 >"$FAKE/restarts"; echo 1 >"$FAKE/health"
            echo "changed by the program that does not start" >"$HOME/provaset-data/console/data/console.db"
        fi
        exit 0 ;;
esac
[ "$1" != run ] || case " $* " in
    *" show_report.py "* | *"/show_report.py "*) cat >/dev/null; echo "(the report in plain words)"; exit 0 ;;
    *"/show_batch.py "*) cat >/dev/null; cat "$FAKE/batch"; exit "$(cat "$FAKE/batch-code")" ;;
    *" provaforge.cli release "*)
        [ -e "$FAKE/signs" ] || exit 0
        target=/content; dir=$(mounted "$*")
        echo "index of $(ls "$dir/detections")" >"$dir/index.json"; echo signature >"$dir/index.json.sig"; exit 0 ;;
    *" provaforge.cli catalogue "*)
        target=/content; dir=$(mounted "$*"); target=/catalogue; out=$(mounted "$*")
        case $(cat "$FAKE/catalogue") in
            good) cat "$dir/index.json" "$dir/taxonomy.yaml" >"$out/catalogue.json"; echo signature >"$out/catalogue.json.sig" ;;
            unsigned) echo list >"$out/catalogue.json" ;;
            *) echo "a reason of the catalogue" >&2; exit 2 ;;
        esac
        exit 0 ;;
    *" provaforge.cli devices "*)
        target=/content; dir=$(mounted "$*"); target=/devices; out=$(mounted "$*")
        [ -e "$FAKE/devices" ] || { echo "a reason of the rules" >&2; exit 2; }
        { cat "$dir/index.json"; ls "$dir/fingerprints"; } >"$out/fingerprints.json"; echo signature >"$out/fingerprints.json.sig"; exit 0 ;;
    *" provaforge.cli gather "*) echo "a message about a maker" >&2; echo '{}'; exit "$(cat "$FAKE/gather-code")" ;;
    *" provaforge.cli bundle "*)
        target=/new; new=$(mounted "$*")/bundles
        mkdir -p "$new"; echo report >"$new/report.md"; echo '{}' >"$new/manifest.json"
        echo '{}'; echo "a message about a list" >&2; exit "$(cat "$FAKE/bundle-code")" ;;
    *" console init "*)
        target=/console; dir=$(mounted "$*")
        mkdir -p "$dir/trust"; echo a-master-key >"$dir/master.key"; chmod 0600 "$dir/master.key"
        cp "$FAKE/console.yaml" "$dir/console.yaml"; exit 0 ;;
    *" console check-config "*) cat "$FAKE/check"; [ ! -s "$FAKE/check" ]; exit ;;
    *" console backup "*) target=/backup; echo database >"$(mounted "$*")/console.db"; exit 0 ;;
    *" console rotate-master-key "*) exit "$(cat "$FAKE/rotate-code")" ;;
    *" console reset-password "*) echo one-time-password; exit 0 ;;
    *" content pull "*) cat "$FAKE/pulled" 2>/dev/null; exit 0 ;;
    *" scan --target "*) cat "$FAKE/report"; cat "$FAKE/messages" >&2; exit "$(cat "$FAKE/code")" ;;
esac
exit 0
"""

# A machine with one network of its own and one of Docker. With the file "neighbours"
# it is a virtual machine with a second adapter, as docs/VM_TESTING.md section 1.3
# describes it: only over that one its neighbours and its owner reach it.
FAKE_IP = r"""#!/bin/sh
[ ! -e "$FAKE/neighbours" ] || case "$*" in
    *default*) ;;
    *route*) printf '169.254.0.0/16 dev eth0 scope link metric 1000\n172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n'
        echo "192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.7"
        echo "198.51.100.0/24 dev eth1 proto kernel scope link src 198.51.100.7"
        exit ;;
    *addr*) printf '2: eth0    inet 192.0.2.7/24 brd 192.0.2.255 scope global eth0\n3: eth1    inet 198.51.100.7/24 brd 198.51.100.255 scope global eth1\n'
        exit ;;
esac
case "$*" in
    *default*) echo "default via 192.0.2.1 dev eth0 proto dhcp" ;;
    *route*) echo "192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.7" ;;
    *addr*) printf '2: eth0    inet 192.0.2.7/24 brd 192.0.2.255 scope global eth0\n3: docker0    inet 172.17.0.1/16 scope global docker0\n' ;;
esac
"""
# The console answers 200 at /setup until it has its first user.
FAKE_CURL = '#!/bin/sh\nprintf "%s\\n" "curl $*" >>"$FAKE/calls"\ncat "$FAKE/setup" 2>/dev/null || printf 200\n'


class Box:
    """A copy of the project, a home directory and the stand-ins."""

    def __init__(self, base: pathlib.Path) -> None:
        self.project, self.home, self.bin, self.fake = (base / n for n in ("project", "home", "bin", "fake"))
        for d in (self.home, self.bin, self.fake):
            d.mkdir()
        for tree in ("scripts", "examples", "content", "lab/fixtures"):
            shutil.copytree(REPO / tree, self.project / tree, ignore=shutil.ignore_patterns("__pycache__", "secrets"))
        for name in ("Dockerfile", "internal/model/doc.go"):
            (self.project / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / name, self.project / name)
        self.command("docker", FAKE_DOCKER)
        # sudo passes a call of docker on and only writes everything else down.
        self.command("sudo", '#!/bin/sh\nprintf "%s\\n" "sudo $*" >>"$FAKE/calls"\n[ "$1" != docker ] || exec "$@"\nexit 0\n')
        (self.fake / "report").write_text(json.dumps(REPORT))
        (self.fake / "messages").write_text("")
        for name in ("code", "health", "restarts", "gather-code", "bundle-code", "batch-code", "rotate-code"):
            (self.fake / name).write_text("0")
        (self.fake / "image").write_text("layer-one\n")
        (self.fake / "check").write_text("")
        (self.fake / "batch").write_text("Debian 12: 5 statements\n")
        shutil.copy2(REPO / "internal/console/console.yaml", self.fake / "console.yaml")
        self.command("ip", FAKE_IP)
        self.command("curl", FAKE_CURL)
        self.data = self.home / "provaset-data"

    def command(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o755)

    def env(self, **more: str) -> dict[str, str]:
        out = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home), "FAKE": str(self.fake), "LC_ALL": "C.UTF-8"}
        out.update(more)
        return out

    def run(self, script: str, *args: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.project / "scripts" / script), *args], env=self.env(**env), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)

    def answer(self, answer: str, script: str, *args: str, prompt: bytes = b"[y/N] ") -> tuple[int, str]:
        """Run a script on a terminal and type an answer when it asks."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe(str(self.project / "scripts" / script), [script, *args], self.env())
        seen, sent, end = b"", False, time.time() + 60
        while time.time() < end:
            if select.select([fd], [], [], 0.5)[0]:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                seen += data
                if not sent and prompt in seen:
                    os.write(fd, answer.encode() + b"\n")
                    sent = True
        os.close(fd)
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), seen.decode(errors="replace")

    def calls(self) -> list[str]:
        path = self.fake / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def installed(self) -> None:
        """The state after install.sh, as far as the scan scripts look at it."""
        for name in ("reports", "logs", "tmp", "ssh", "signing", "trust", "content", "state", "bin"):
            (self.data / name).mkdir(parents=True)
        (self.data / ".provaset-data").write_text("x\n")
        (self.data / "state/state.json").write_text("{}\n")
        (self.data / "ssh/id_ed25519").write_text("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc\n")
        (self.data / "ssh/id_ed25519.pub").write_text(PUBLIC_KEY + " provaset-scan\n")
        (self.data / "ssh/known_hosts").write_text("")
        (self.data / "trust/dev-x.json").write_text("{}\n")
        (self.data / "signing/dev-x.public.json").write_text("{}\n")
        (self.data / "signing/dev-x.private.json").write_text('{"private_key": "secret"}\n')
        self.data.chmod(0o700)

    def makers_asked(self) -> None:
        """As after a run of get-version-data.sh that has asked every maker to the end."""
        for name in ("network", "microsoft-windows", "programs"):
            (self.data / "version-data/work/rows" / name).mkdir(parents=True, exist_ok=True)


class ScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="provaset-scripts-")
        self.addCleanup(tmp.cleanup)
        self.box = Box(pathlib.Path(tmp.name))

    def tree(self) -> list[str]:
        return sorted(str(p.relative_to(self.box.home)) for p in self.box.home.rglob("*"))

    def assertRefused(self, result: subprocess.CompletedProcess, text: str, code: int = 2) -> None:
        self.assertEqual(result.returncode, code, result.stdout)
        self.assertIn(text, result.stdout)


class EveryScript(ScriptTest):
    def test_help_and_unknown_options(self) -> None:
        for name in SCRIPTS:
            with self.subTest(script=name):
                result = self.box.run(name, "--help")
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn("--help", result.stdout)
                self.assertIn("Exit code", result.stdout)
                self.assertNotIn("#!/bin/sh", result.stdout)
                self.assertRefused(self.box.run(name, "--no-such-option"), "--no-such-option")
        self.assertEqual(self.tree(), [])
        self.assertEqual(self.box.calls(), [])

    def test_what_a_script_names_in_the_console_is_there(self) -> None:
        """A button got another name, and update-content.sh went on naming the old one."""
        pages = "".join(p.read_text(encoding="utf-8") for p in (REPO / "internal" / "console" / "web").rglob("*") if p.suffix in (".html", ".go") and not p.name.endswith("_test.go"))
        named = []
        for name in SCRIPTS:
            named += re.findall(r'\\"([^"\\]+)\\" under Settings, ([A-Z][a-z]+(?: [a-z]+)*)', (REPO / "scripts" / name).read_text(encoding="utf-8"))
        self.assertTrue(named)
        for button, page in named:
            with self.subTest(button=button, page=page):
                self.assertTrue(re.search(rf"[>}}]{re.escape(button)}</button>", pages), "no page has a button of this name")
                self.assertIn(f'"{page}"', pages)

    def test_nothing_is_written_before_the_installation(self) -> None:
        arguments = {"restore-console.sh": ["--list"], "reset-admin.sh": ["anna"], "scan-ssh.sh": ["192.0.2.1"], "scan-web.sh": ["http://192.0.2.1"], "scan-recorded.sh": ["/etc/hostname"], "scan-image.sh": ["debian:12"], "install.sh": ["--dry-run"]}
        for name in SCRIPTS:
            if name == ON_TARGET:
                continue
            with self.subTest(script=name):
                result = self.box.run(name, *arguments.get(name, []))
                if name.startswith("scan-") or name in ("update-content.sh", "start-console.sh", "get-version-data.sh", "backup-console.sh", "update-console.sh", "reset-admin.sh", "change-master-key.sh"):
                    self.assertRefused(result, "not installed for this user yet")
                self.assertEqual(self.tree(), [], result.stdout)
        changing = [c for c in self.box.calls() if re.match(r"docker (run|build|create|pull|network create|compose .* up)\b|sudo (?!-n|docker )", c)]
        self.assertEqual(changing, [])

    def test_a_directory_of_somebody_else_is_left_alone(self) -> None:
        other = self.box.home / "documents"
        other.mkdir()
        (other / "letter").write_text("dear reader\n")
        for value, text in ((str(other), "was not made by these scripts"), ("relative", "full path"), (str(self.box.home / "a,b"), "character"),
                            (str(self.box.project / "data"), "inside the project"), (str(self.box.home / "a/../b"), "plain path")):
            with self.subTest(data=value):
                self.assertRefused(self.box.run("install.sh", "--yes", PROVASET_DATA=value), text)
                self.assertRefused(self.box.run("scan-this-machine.sh", PROVASET_DATA=value), text)
        self.assertEqual(self.tree(), ["documents", "documents/letter"])


# A stand-in for gh that keeps what GitHub would keep: environments with their reviewers and
# branches, secrets, and what an account may do. A PUT replaces an environment as a whole, so
# reviewers that it does not name are gone. The filters run through the real jq.
FAKE_GH = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
at = os.environ["FAKE"] + "/github.json"
state, args = json.load(open(at)), sys.argv[1:]
open(os.environ["FAKE"] + "/calls", "a").write("gh " + " ".join(args) + "\n")
def missing():
    print('{"message":"Not Found","status":"404"}'); print("gh: Not Found (HTTP 404)", file=sys.stderr); sys.exit(1)
def keep():
    json.dump(state, open(at, "w"))
if args[:2] == ["auth", "status"]:
    sys.exit(1 if os.path.exists(os.environ["FAKE"] + "/signed-out") else 0)
if args[:2] == ["secret", "set"]:
    state["envs"][args[args.index("--env") + 1]]["secrets"][args[2]] = json.load(sys.stdin)
    keep(); sys.exit(0)
method, path, filter, field, body, i = "GET", "", ".", "", {}, 1
while i < len(args):
    if args[i] == "-X": method = args[i + 1]; i += 1
    elif args[i] == "--jq": filter = args[i + 1]; i += 1
    elif args[i] == "-f": field = args[i + 1].split("=", 1)[1]; i += 1
    elif args[i] == "--input": body = json.load(sys.stdin); i += 1
    else: path = args[i]
    i += 1
if state.get("broken") and state["broken"] in path:
    print("gh: Server Error (HTTP 502)", file=sys.stderr); sys.exit(1)
parts = path.split("/")[3:]
if path == "user": out = {"login": "an-owner", "id": 7}
elif not parts: out = {"default_branch": "main"}
elif parts == ["actions", "secrets"]: out = {"secrets": [{"name": n} for n in state["repo_secrets"]]}
elif parts[0] == "collaborators": out = {"permission": state["people"][parts[1]]} if parts[1] in state["people"] else missing()
elif method == "PUT":
    old = state["envs"].get(parts[1], {"secrets": {}, "branches": []})
    people = [{"type": r["type"], "reviewer": {"login": "an-owner", "id": r["id"]}} for r in body.get("reviewers") or []]
    state["envs"][parts[1]] = {**old, "policy": body["deployment_branch_policy"], "reviewers": [] if state.get("no_reviewers") else people}
    keep(); sys.exit(0)
elif parts[1] not in state["envs"]: missing()
else:
    env = state["envs"][parts[1]]
    if method == "POST": env["branches"].append(field); keep(); sys.exit(0)
    rules = [{"type": "branch_policy"}] + ([{"type": "required_reviewers", "reviewers": env["reviewers"]}] if env["reviewers"] else [])
    out = {2: {"name": parts[1], "protection_rules": rules, "deployment_branch_policy": env["policy"]}, 3: {"secrets": [{"name": n} for n in env["secrets"]], "branch_policies": [{"name": b} for b in env["branches"]]}}[len(parts)]
sys.exit(subprocess.run(["jq", "-r", filter], input=json.dumps(out), text=True).returncode)
"""


@unittest.skipUnless(shutil.which("jq"), "the stand-in for gh needs jq")
class SigningKeys(ScriptTest):
    """The keys of the owner: a private half is in one file of the owner, and GitHub gets the
    one for releases only where a person has to let each use through."""

    def setUp(self) -> None:
        super().setUp()
        self.box.command("gh", FAKE_GH)
        self.github({"envs": {}, "repo_secrets": [], "people": {"an-owner": "admin", "a-robot": "write", "a-helper": "admin"}})
        self.month = time.strftime("%Y-%m", time.gmtime())
        self.keys = self.box.project / "content/keys"
        self.kept = self.box.home / "provaset-keys"

    def github(self, change: dict | None = None) -> dict:
        path = self.box.fake / "github.json"
        state = {**(json.loads(path.read_text()) if path.exists() else {}), **(change or {})}
        path.write_text(json.dumps(state))
        return state

    def secret(self, place: str, name: str) -> dict | None:
        return self.github()["envs"].get(place, {"secrets": {}})["secrets"].get(name)

    def make(self, *args: str) -> subprocess.CompletedProcess:
        return self.box.run("make-signing-keys.sh", *args, "an-owner/a-repo")

    def february(self) -> None:
        self.box.command("date", '#!/bin/sh\ncase $* in "-u +%Y-%m") echo 2099-02 ;; *) exec /bin/date "$@" ;; esac\n')

    def test_two_keys_and_github_gets_the_one_that_may_only_add(self) -> None:
        result = self.make()
        self.assertEqual(result.returncode, 0, result.stdout)
        for name, public in ((f"release-{self.month}", self.keys), (f"add-{self.month}", self.keys / "only-add")):
            private = self.kept / f"{name}.private.json"
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
            half = json.loads(private.read_text())
            other = json.loads((public / f"{name}.json").read_text())
            self.assertEqual((half["key_id"], other["key_id"], len(base64.b64decode(half["private_key"])), len(base64.b64decode(other["public_key"]))), (name, name, 32, 32))
            self.assertNotIn("private_key", other)
            self.assertNotIn(half["private_key"], result.stdout)
            self.assertNotIn(half["private_key"], "\n".join(self.box.calls()))
        self.assertEqual(self.secret("content-added", "PROVAFORGE_ADDING_KEY"), json.loads((self.kept / f"add-{self.month}.private.json").read_text()))
        self.assertEqual(self.github()["envs"]["content-added"]["branches"], ["main"])
        self.assertNotIn("content-release", self.github()["envs"])
        self.assertNotIn("PROVAFORGE_SIGNING_KEY", "\n".join(self.box.calls()))
        self.assertFalse([p for p in self.kept.iterdir() if p.suffix != ".json"])

    def test_the_key_for_releases_goes_only_behind_a_person(self) -> None:
        self.make()
        private = json.loads((self.kept / f"release-{self.month}.private.json").read_text())
        secret = lambda: self.secret("content-release", "PROVAFORGE_SIGNING_KEY")  # noqa: E731
        self.assertRefused(self.make("--send", "release"), "--run-as")
        self.assertRefused(self.make("--send", "release", "--run-as", "an-owner"), "an account of its own")
        self.assertRefused(self.make("--send", "release", "--run-as", "a-helper"), "may change every setting")
        self.assertRefused(self.make("--send", "release", "--run-as", "nobody-here"), "knows no account")
        self.assertIsNone(secret())
        good = self.github()
        environment = good["envs"]["content-release"]
        self.assertEqual([r["reviewer"]["login"] for r in environment["reviewers"]], ["an-owner"])
        for change, said in (({"reviewers": []}, "Nobody has to let"), ({"reviewers": [{"type": "Team", "reviewer": {"slug": "all"}}]}, "A team"), ({"branches": ["main", "daily/*"]}, "no other"),
                             ({"policy": None}, "no other"), ({"reviewers": [], "secrets": {"PROVAFORGE_SIGNING_KEY": {}}}, "make another one")):
            with self.subTest(change=change):
                self.github({"envs": {**good["envs"], "content-release": {**environment, **change}}})
                self.assertRefused(self.make("--send", "release", "--run-as", "a-robot"), said)
                self.assertFalse(secret())
        self.github(good)
        self.github({"broken": "environments/content-release"})
        self.assertRefused(self.make("--send", "release", "--run-as", "a-robot"), "did not answer")
        self.assertIsNone(secret())
        self.github({"broken": ""})
        result = self.make("--send", "release", "--run-as", "a-robot")
        self.assertEqual((result.returncode, secret()), (0, private), result.stdout)
        self.assertEqual(len([c for c in self.box.calls() if "-X PUT" in c and "content-release" in c]), 1)  # the reviewer stays

    def test_a_repository_without_reviewers_gets_no_key(self) -> None:
        """GitHub takes the request and keeps no reviewer. Only what it says afterwards counts."""
        self.make()
        self.github({"no_reviewers": True})
        self.assertRefused(self.make("--send", "release", "--run-as", "none"), "Nobody has to let")
        self.assertIsNone(self.secret("content-release", "PROVAFORGE_SIGNING_KEY"))

    def test_a_second_time_keeps_what_is_there(self) -> None:
        self.make()
        before = {p: p.read_text() for p in [*self.keys.rglob(f"*-{self.month}.json"), *self.kept.iterdir()]}
        self.assertEqual(len(before), 4)
        self.february()  # another month makes no other key
        result = self.make()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual({p: p.read_text() for p in [*self.keys.rglob("*-20*.json"), *self.kept.iterdir()]}, before)
        self.assertEqual(self.secret("content-added", "PROVAFORGE_ADDING_KEY")["key_id"], f"add-{self.month}")
        self.assertEqual(len([c for c in self.box.calls() if "-X PUT" in c]), 1)
        (self.kept / f"add-{self.month}.private.json").unlink()
        self.assertRefused(self.make(), "only one half is here")
        for path in before:
            path.unlink(missing_ok=True)
        self.assertRefused(self.make(), "GitHub has a key in the environment content-added already")
        self.assertFalse([*self.keys.rglob("*-20*.json"), *self.kept.iterdir()])

    def test_another_key_is_made_beside_the_old_one_and_sent_later(self) -> None:
        self.make()
        self.february()
        result = self.make("--rotate", "add")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("The old key is still in use", result.stdout)
        self.assertEqual(self.secret("content-added", "PROVAFORGE_ADDING_KEY")["key_id"], f"add-{self.month}")
        self.assertTrue((self.keys / f"only-add/add-{self.month}.json").exists() and (self.keys / "only-add/add-2099-02.json").exists())
        # The scanners do not have the new public half yet. Without an option the script gave GitHub the newest key all the same.
        result = self.make()
        self.assertEqual((result.returncode, self.secret("content-added", "PROVAFORGE_ADDING_KEY")["key_id"]), (0, f"add-{self.month}"), result.stdout)
        self.assertIn("--send add", result.stdout)
        self.assertEqual(self.make("--send", "add").returncode, 0)
        self.assertEqual(self.secret("content-added", "PROVAFORGE_ADDING_KEY")["key_id"], "add-2099-02")
        self.assertEqual(self.make("--rotate", "add").returncode, 0)
        self.assertTrue((self.kept / "add-2099-02-2.private.json").exists())

    def test_a_secret_of_the_whole_repository_is_refused(self) -> None:
        self.github({"repo_secrets": ["PROVAFORGE_SIGNING_KEY"]})
        self.assertRefused(self.make(), "for the whole repository")
        self.assertFalse(self.kept.exists() and [*self.kept.iterdir()])

    def test_a_pair_that_is_none_is_not_written(self) -> None:
        for name, body in (("pkey", 'case "$1" in pkey) exit 1;; esac'), ("genpkey", 'case "$1" in genpkey) exit 1;; esac'),
                           ("short", 'case "$1" in pkey) /usr/bin/openssl "$@"; for last; do :; done; : >"$last"; exit 0;; esac')):
            with self.subTest(name=name):
                self.box.command("openssl", f'#!/bin/sh\n{body}\nexec /usr/bin/openssl "$@"\n')
                self.assertRefused(self.make(), "openssl")
                self.assertFalse([*self.keys.rglob("*-20*.json"), *self.kept.iterdir()])
                self.assertEqual(self.github()["envs"], {})

    def test_without_github_it_says_what_to_paste(self) -> None:
        (self.box.fake / "signed-out").write_text("")
        result = self.make()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("new secret PROVAFORGE_ADDING_KEY", result.stdout)
        self.assertNotIn("new secret PROVAFORGE_SIGNING_KEY", result.stdout)
        self.assertFalse([c for c in self.box.calls() if "secret" in c])
        for private in self.kept.iterdir():
            self.assertNotIn(json.loads(private.read_text())["private_key"], result.stdout)
        self.assertRefused(self.make("--send", "release", "--run-as", "none"), "signed in")

    def test_a_name_that_is_none(self) -> None:
        for names in ((), ("x",), ("a/b/c",), ("a/b;id",), ("/b",), ("a/b", "c/d"), ("--send", "x", "a/b"), ("--send", "add", "--rotate", "add", "a/b"), ("--send", "release", "--run-as", "a b", "a/b")):
            with self.subTest(names=names):
                self.assertEqual(self.box.run("make-signing-keys.sh", *names).returncode, 2)
        self.assertEqual(self.tree(), [])


class Install(ScriptTest):
    def test_a_key_of_docker_with_another_fingerprint_is_refused(self) -> None:
        if not pathlib.Path("/etc/debian_version").exists() or shutil.which("dpkg-query") is None:
            self.skipTest("install.sh works on Debian and Ubuntu only")
        self.box.command("docker", "#!/bin/sh\nexit 1\n")
        # No Docker on this machine as far as the script can see.
        for name in ("curl", "gpg", "ssh-keygen", "tar", "dpkg-query"):
            self.box.command(name, "#!/bin/sh\nexit 1\n")
        self.box.command("curl", '#!/bin/sh\nwhile [ "$1" != --output ]; do shift; done\necho "another key" >"$2"\n')
        self.box.command("gpg", "#!/bin/sh\nprintf 'pub:-:4096:1:0000000000000000:0:::::::\\nfpr:::::::::0000000000000000000000000000000000000000:\\n'\n")
        text = (self.box.project / "scripts/install.sh").read_text()
        # The stand-in cannot make "command -v docker" fail, so take that branch by hand.
        text = text.replace("elif command -v docker >/dev/null 2>&1 && ! find_docker; then", "elif false; then")
        (self.box.project / "scripts/install.sh").write_text(text)
        result = self.box.run("install.sh", "--yes")
        self.assertRefused(result, "is not the expected one")
        self.assertFalse([c for c in self.box.calls() if "keyrings" in c or "docker-ce" in c or "sources.list" in c], self.box.calls())

    def test_a_question_without_a_terminal_is_a_no(self) -> None:
        self.assertRefused(self.box.run("install.sh"), "nobody can type one here")
        self.assertFalse([c for c in self.box.calls() if c.startswith("docker build ")])


class ReadyImages(ScriptTest):
    """The images that GitHub has built are taken only when they come from this source code."""

    def setUp(self) -> None:
        super().setUp()
        for name in (".dockerignore", "go.mod", "go.sum", "cmd/main.go", "internal/a.go", "schema/a.json", "pipeline/a.py", "docs/page.md"):
            path = self.box.project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("one\n")
        (self.box.project / "scripts/try.sh").write_text('#!/bin/sh\nset -eu\nSCRIPTS_DIR=$(dirname "$0")\n. "$SCRIPTS_DIR/lib/common.sh"\nTEMP_DIR=$HOME\n"$@"\n')
        (self.box.project / "scripts/try.sh").chmod(0o755)
        self.git("init", "-q")
        self.commit()
        self.key = self.box.run("try.sh", "ready_key").stdout.strip()

    def git(self, *args: str) -> None:
        subprocess.run(["git", "-C", str(self.box.project), "-c", "user.name=t", "-c", "user.email=t@example.com", *args], check=True, capture_output=True)

    def commit(self) -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "one")

    def got(self, *before: str) -> str:
        """What get_images did: fetched, built, or both after one another."""
        seen = len(self.box.calls())
        script = self.box.project / "scripts/try.sh"
        text = script.read_text()
        script.write_text(text.replace('"$@"\n', "\n".join([*before, '"$@"\n'])))
        result = self.box.run("try.sh", "get_images", "provaset:dev", "provaset-tools:dev")
        script.write_text(text)
        self.assertEqual(result.returncode, 0, result.stdout)
        calls = self.box.calls()[seen:]
        built = [c for c in calls if c.startswith("docker build ")]
        named = [c for c in calls if c.startswith("docker tag ghcr.io/truvis/provaset:")]
        self.assertIn(len(built), (0, 2), calls)
        self.assertEqual(len(named), 0 if built else 2, calls)
        return ("asked, " if any(c.startswith("docker pull ") for c in calls) else "") + ("built" if built else "fetched")

    def test_the_name_follows_the_source_code(self) -> None:
        self.assertRegex(self.key, r"^[0-9a-f]{40}$")
        (self.box.project / "docs/page.md").write_text("two\n")
        self.commit()
        self.assertEqual(self.box.run("try.sh", "ready_key").stdout.strip(), self.key)
        for name in ("go.sum", "internal/a.go", "pipeline/a.py", "scripts/tools/Dockerfile", ".dockerignore"):
            with self.subTest(changed=name):
                path = self.box.project / name
                path.write_text(path.read_text() + "# changed\n")
                self.assertNotEqual(self.box.run("try.sh", "ready_key").returncode, 0)
                self.commit()
                key = self.box.run("try.sh", "ready_key").stdout.strip()
                self.assertRegex(key, r"^[0-9a-f]{40}$")
                self.assertNotEqual(key, self.key)
                self.key = key
        (self.box.project / "internal/new.go").write_text("one\n")
        self.assertNotEqual(self.box.run("try.sh", "ready_key").returncode, 0)

    def test_fetched_when_it_fits_and_built_when_not(self) -> None:
        self.box.command("uname", "#!/bin/sh\necho x86_64\n")
        source = self.box.fake / "source"
        self.assertEqual(self.got(), "asked, built")  # nothing there, or no answer
        source.write_text(self.key + "\n")
        self.assertEqual(self.got(), "asked, fetched")
        self.assertEqual(self.got("BUILD_HERE=yes"), "built")
        source.write_text("0" * 40 + "\n")
        self.assertEqual(self.got(), "asked, built")  # the name fits and the image does not
        source.write_text(self.key + "\n")
        self.box.command("uname", "#!/bin/sh\necho aarch64\n")
        self.assertEqual(self.got(), "built")
        self.box.command("uname", "#!/bin/sh\necho x86_64\n")
        (self.box.project / "internal/a.go").write_text("changed here\n")
        self.assertEqual(self.got(), "built")

    def test_a_build_that_fails_says_what_to_do(self) -> None:
        (self.box.fake / "no-build").write_text("")
        self.assertRefused(self.box.run("try.sh", "get_images", "provaset:dev", "provaset-tools:dev"), "start this script again")
        self.box.installed()
        (self.box.fake / "network").write_text("true\n")  # it has no way out
        self.assertRefused(self.box.run("start-test-targets.sh", "--yes", "ssh-vuln"), "start this script again")


class Scans(ScriptTest):
    def setUp(self) -> None:
        super().setUp()
        self.box.installed()

    def scan_call(self) -> str:
        calls = [c for c in self.box.calls() if " scan --target " in c]
        self.assertEqual(len(calls), 1, calls)
        for option in ("--read-only", "--cap-drop ALL", "no-new-privileges:true", "--memory ", "target=/state,readonly"):
            self.assertIn(option, calls[0])
        self.assertNotIn("insecure", calls[0])
        self.assertNotIn("--privileged", calls[0])
        return calls[0]

    def test_offline_scan_has_no_network_and_cannot_write(self) -> None:
        result = self.box.run("scan-this-machine.sh", "--offline")
        self.assertEqual(result.returncode, 0, result.stdout)
        call = self.scan_call()
        self.assertIn("--network none", call)
        self.assertIn("source=/,target=/host,readonly", call)
        reports = list((self.box.data / "reports").iterdir())
        self.assertEqual(len(reports), 1)
        self.assertEqual(stat.S_IMODE(reports[0].stat().st_mode), 0o600)

    def test_the_exit_code_of_the_scanner_is_passed_on(self) -> None:
        for code in ("1", "2", "3"):
            (self.box.fake / "code").write_text(code)
            self.assertEqual(self.box.run("scan-web.sh", "http://192.0.2.1").returncode, int(code))
        (self.box.fake / "report").write_text("")
        (self.box.fake / "messages").write_text("provaset scan: something \x1b[31mbroke \u009b31m caf\u00e9\n")
        result = self.box.run("scan-web.sh", "http://192.0.2.1")
        self.assertIn("did not make a report", result.stdout)
        self.assertNotIn("\x1b", result.stdout)
        self.assertNotIn("\u009b", result.stdout)
        self.assertIn("caf\u00e9", result.stdout)

    def test_addresses_that_are_none(self) -> None:
        for args in (["-oProxyCommand=x"], ["a b"], ["a;b"], ["$(id)"], ["--port", "0", "h"], ["--port", "x", "h"], ["--user", "a b", "h"], ["--user", "-x", "h"], ["a", "b"], []):
            with self.subTest(args=args):
                self.assertEqual(self.box.run("scan-ssh.sh", *args).returncode, 2)
        for url in ("ftp://a", "http://", "http://a/path", "http://a b", "http://a;b", "a"):
            with self.subTest(url=url):
                self.assertEqual(self.box.run("scan-web.sh", url).returncode, 2)
        for args in (["a b"], ["-x"], ["--directory", "rel"], ["--directory", "/no/such"], ["--directory", "/", "debian:12"]):
            with self.subTest(image=args):
                self.assertEqual(self.box.run("scan-image.sh", *args).returncode, 2)
        self.assertFalse([c for c in self.box.calls() if " scan --target " in c])

    @unittest.skipUnless(KEYGEN, "ssh-keygen is not installed")
    def test_a_host_key_needs_a_person_or_a_fingerprint(self) -> None:
        known = self.box.data / "ssh/known_hosts"
        self.box.command("ssh-keyscan", f'#!/bin/sh\necho "192.0.2.1 {PUBLIC_KEY}"\n')
        fingerprint = subprocess.run([KEYGEN, "-l", "-f", str(self.box.data / "ssh/id_ed25519.pub")], capture_output=True, text=True, check=True).stdout.split()[1]
        self.assertRefused(self.box.run("scan-ssh.sh", "192.0.2.1"), "nobody can type one here")
        self.assertRefused(self.box.run("scan-ssh.sh", "--fingerprint", "SHA256:other", "192.0.2.1"), "not the fingerprint that you gave")
        code, text = self.box.answer("n", "scan-ssh.sh", "192.0.2.1")
        self.assertEqual(code, 2, text)
        self.assertIn(fingerprint, text)
        self.assertEqual(known.read_text(), "")
        self.assertFalse([c for c in self.box.calls() if " scan --target " in c])
        code, text = self.box.answer("y", "scan-ssh.sh", "192.0.2.1")
        self.assertEqual(code, 0, text)
        self.assertEqual(known.read_text(), f"192.0.2.1 {PUBLIC_KEY}\n")
        self.assertIn("--known-hosts /ssh/known_hosts", self.scan_call())
        # A stored key that is not the expected one stops before the scan.
        self.assertRefused(self.box.run("scan-ssh.sh", "--fingerprint", "SHA256:other", "192.0.2.1"), "another fingerprint")
        self.assertEqual(self.box.run("scan-ssh.sh", "--fingerprint", fingerprint, "192.0.2.1").returncode, 0)

    @unittest.skipUnless(KEYGEN, "ssh-keygen is not installed")
    def test_a_windows_machine(self) -> None:
        shown = self.box.run("scan-ssh.sh", "--windows", "--show-key")
        self.assertEqual(shown.returncode, 0, shown.stderr)
        script = REPO / "scripts/windows/Prepare-ProvasetTarget.ps1"
        self.assertIn(hashlib.sha256(script.read_bytes()).hexdigest().upper(), shown.stdout)
        key = " ".join(PUBLIC_KEY.split()[:2])
        self.assertIn(f"powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\\Program Files\\ProvasetSetup\\Prepare-ProvasetTarget.ps1' -Key '{key}' -From ADDRESS-OF-THE-SCANNER", shown.stdout)
        self.assertNotIn("sudo", shown.stdout)
        # Every account of a Windows 11 can change a folder below C:\\, and an administrator starts the file again later.
        self.assertIn("Copy-Item \"$HOME\\Downloads\\Prepare-ProvasetTarget.ps1\" 'C:\\Program Files\\ProvasetSetup'", shown.stdout)
        self.assertNotIn("C:\\Provaset", shown.stdout)
        self.assertRefused(self.box.run("scan-ssh.sh", "--windows", "--user", "erika", "192.0.2.1"), "always provaset")
        self.box.command("ssh-keyscan", f'#!/bin/sh\necho "192.0.2.1 {PUBLIC_KEY}"\n')
        code, text = self.box.answer("y", "scan-ssh.sh", "--windows", "192.0.2.1")
        self.assertEqual(code, 0, text)
        self.assertIn("Prepare-ProvasetTarget.ps1 printed it there", text)
        self.assertNotIn("/etc/ssh", text)
        self.assertIn("--target ssh+windows://provaset@192.0.2.1:22 ", self.scan_call())
        # Without the option the scanner sees a Windows machine and says nothing to it.
        (self.box.fake / "code").write_text("2")
        (self.box.fake / "messages").write_text('warning: target x was not scanned: the server says "SSH-2.0-OpenSSH_for_Windows_9.5", which is the greeting of a Windows machine.\n')
        self.assertIn("scripts/scan-ssh.sh --windows --port 22 192.0.2.1", self.box.run("scan-ssh.sh", "192.0.2.1").stdout)
        (self.box.fake / "messages").write_text("warning: target x was not scanned: ssh: unable to authenticate\n")
        self.assertIn("works only from the address", self.box.run("scan-ssh.sh", "--windows", "192.0.2.1").stdout)

    @unittest.skipUnless(KEYGEN, "ssh-keygen is not installed")
    def test_a_changed_host_key_is_explained(self) -> None:
        (self.box.data / "ssh/known_hosts").write_text(f"192.0.2.1 {PUBLIC_KEY}\n")
        (self.box.fake / "code").write_text("2")
        (self.box.fake / "messages").write_text("warning: target x was not scanned: ssh host key does not match the known_hosts file\n")
        self.assertRefused(self.box.run("scan-ssh.sh", "192.0.2.1"), "THE HOST KEY CHANGED")


class Content(ScriptTest):
    def test_the_signing_key_is_mounted_read_only_and_without_a_network(self) -> None:
        self.box.installed()
        # The stand-in signs nothing, so the script has to stop before it publishes.
        result = self.box.run("update-content.sh")
        self.assertNotEqual(result.returncode, 0)
        signing = [c for c in self.box.calls() if "provaforge.cli release" in c]
        self.assertEqual(len(signing), 1, result.stdout)
        for option in ("--network none", "target=/signing-key.json,readonly", "--require-provaset", "--cap-drop ALL"):
            self.assertIn(option, signing[0])
        self.assertEqual(list((self.box.data / "content").glob("index.json*")), [])

    def version_data(self, *args: str) -> tuple[subprocess.CompletedProcess, list[str]]:
        """A run of get-version-data.sh, and the calls of the two programs in their order."""
        before = len(self.box.calls())
        result = self.box.run("get-version-data.sh", *args)
        return result, [c.split("provaforge.cli ")[1] for c in self.box.calls()[before:] if "provaforge.cli gather" in c or "provaforge.cli bundle" in c]

    def test_the_first_run_gives_the_linux_machines_first(self) -> None:
        """Nobody waits two hours for the packages of Linux because Cisco is asked with a pause."""
        self.box.installed()
        (self.box.fake / "signs").touch()
        result, calls = self.version_data()
        self.assertEqual(result.returncode, 0, result.stdout)
        linux, makers, rest = calls
        self.assertTrue(linux.startswith("bundle ") and "--gathered" not in linux and "--only" not in linux, linux)
        self.assertTrue(makers.startswith("gather ") and all(f"--only {kind}" in makers for kind in ("programs", "windows", "network")), makers)
        # The second part takes what the makers said and reads no list of a distribution again.
        self.assertTrue(rest.startswith("bundle ") and "--gathered /work" in rest and "--only kev" in rest and "--only debian" not in rest, rest)
        self.assertIn("PART ONE IS DONE", result.stdout)
        self.assertRegex(result.stdout, r"This took [0-9]+ minutes\. The lists take [0-9]+ MB of the disk")

        # From then on one run does all of it.
        self.box.makers_asked()
        result, calls = self.version_data()
        self.assertEqual([c.split()[0] for c in calls], ["gather", "bundle"], result.stdout)
        self.assertNotIn("--only", calls[1])
        self.assertNotIn("PART ONE", result.stdout)

    def test_a_second_part_that_was_stopped_goes_on_alone(self) -> None:
        """Whoever stops it after an hour does not wait half an hour for the Linux lists again."""
        # A shell cannot trap a signal that was ignored when it began, and a test run that was started with "&" ignores this one.
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        self.box.installed()
        (self.box.fake / "signs").touch()
        docker = self.box.bin / "docker"
        whole = docker.read_text()
        docker.write_text(whole.replace("*\" provaforge.cli gather \"*) ", "*\" provaforge.cli gather \"*) kill -INT $(ps -o ppid= -p $PPID) $PPID; exit 130; "))  # Ctrl-C reaches both shells
        self.assertNotIn("What changed", self.box.run("get-version-data.sh").stdout.partition("PART ONE IS DONE")[2])
        docker.write_text(whole)
        result, calls = self.version_data()
        self.assertIn("The second part of the long run goes on", result.stdout)
        self.assertEqual([c.split()[0] for c in calls], ["gather", "bundle"])
        self.assertIn("--only kev", calls[1])
        self.box.makers_asked()
        result, calls = self.version_data()  # and the run after it has everything again
        self.assertNotIn("--only", calls[1])

    def test_linux_comes_first_in_every_long_run(self) -> None:
        """After an update from 0.4.0 there are rows of Linux, and nobody has asked the makers: they came first, for two hours."""
        self.box.installed()
        (self.box.fake / "signs").touch()
        rows = self.box.data / "signing/content/rows"
        rows.mkdir(parents=True)
        (rows / "debian-13.jsonl.gz").write_bytes(b"")
        work = self.box.data / "version-data/work"
        kinds = lambda calls: [c.split()[0] for c in calls]  # noqa: E731
        result, calls = self.version_data()
        self.assertEqual((result.returncode, kinds(calls)), (0, ["bundle", "gather", "bundle"]), result.stdout)
        # One that was stopped has made the rows of some makers only, and says what it did not get to.
        (work / "rows/programs").mkdir(parents=True)
        self.assertEqual(kinds(self.version_data()[1]), ["bundle", "gather", "bundle"])
        self.box.makers_asked()
        (work / "gathered.json").write_text('{"sources": [{"message": "the run was stopped before this was done, and the next run goes on there"}]}')
        result, calls = self.version_data()
        self.assertEqual(kinds(calls), ["bundle", "gather", "bundle"])
        self.assertIn("The makers were not asked to the end yet", result.stdout)
        for left, long in ((1200, True), (24, False)):
            (work / "gathered.json").write_text(f'{{"sources": [{{"message": "the NVD was silent. {left} notices are still to come, and the next run goes on there"}}]}}')
            self.assertEqual(kinds(self.version_data()[1]), ["bundle"] * long + ["gather", "bundle"])

    def test_ctrl_c_that_only_the_tool_hears(self) -> None:
        """sudo on Debian 13 gives a tool a terminal of its own. The tool ends with 130, and the script went on with the next lists."""
        self.box.installed()
        (self.box.fake / "signs").touch()
        self.box.makers_asked()
        for stopped, args, tools in (("bundle-code", ("--for", "linux"), 1), ("bundle-code", (), 2), ("gather-code", (), 1), ("gather-code", ("--for", "windows"), 1)):
            with self.subTest(tool=stopped, args=args):
                (self.box.fake / stopped).write_text("130")
                result, calls = self.version_data(*args)
                self.assertRefused(result, "Stopped. What was in use stays in use", 130)
                self.assertEqual(len(calls), tools)
                self.assertNotIn("== What changed", result.stdout)
                (self.box.fake / stopped).write_text("0")
        # In the first part of a long run it ends the whole run.
        shutil.rmtree(self.box.data / "version-data/work/rows")
        (self.box.fake / "bundle-code").write_text("130")
        result, calls = self.version_data()
        self.assertEqual((result.returncode, len(calls)), (130, 1), result.stdout)
        self.assertEqual(list((self.box.data / "content").glob("index.json*")), [])

    def test_the_first_run_stops_when_its_first_part_does(self) -> None:
        self.box.installed()
        (self.box.fake / "signs").touch()
        (self.box.fake / "bundle-code").write_text("2")
        result, calls = self.version_data()
        self.assertEqual((result.returncode, len(calls)), (2, 1), result.stdout)
        self.assertIn("What was in use stays in use", result.stdout)

    def test_a_program_that_breaks_off_is_no_result(self) -> None:
        """Python ends with 1 when it breaks off, and 1 is also "done, and a list was not read"."""
        self.box.installed()
        (self.box.fake / "signs").touch()
        self.box.makers_asked()
        docker = self.box.bin / "docker"
        whole = docker.read_text()
        docker.write_text(whole.replace("echo '{}'; exit \"$(cat \"$FAKE/gather-code", "exit \"$(cat \"$FAKE/gather-code").replace('mkdir -p "$new"; echo report', 'echo "PermissionError: /downloads" >&2; exit 1; echo report'))
        result, _ = self.version_data()
        self.assertRefused(result, "There is no new version data, for the reason above")
        self.assertIn("PermissionError: /downloads", result.stdout)
        self.assertIn("The makers could not be asked", result.stdout)  # the stand-in says nothing either

    def test_a_yes_is_for_both_parts_of_the_first_run(self) -> None:
        self.box.installed()
        (self.box.fake / "signs").touch()
        (self.box.fake / "batch").write_text("HELD-BACK rows/debian-12.jsonl.gz\n")
        result, _ = self.version_data()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(set((self.box.data / "version-data/held-back").read_text().split()), {"rows/debian-12.jsonl.gz"})
        self.box.makers_asked()
        result, calls = self.version_data("--accept")
        self.assertIn("--accept-move rows/debian-12.jsonl.gz", calls[-1])
        self.assertNotIn("--only", calls[-1])  # the packages of Linux are in it again

    def test_the_catalogue_belongs_to_the_list(self) -> None:
        self.box.installed()
        content = self.box.data / "content"
        (self.box.fake / "signs").touch()
        (self.box.fake / "catalogue").write_text("good")
        (self.box.fake / "devices").touch()
        result = self.box.run("update-content.sh")
        self.assertEqual(result.returncode, 0, result.stdout)
        # Made from the list that was signed just now, with the words of the project, and next to it.
        self.assertEqual((content / "catalogue.json").read_text(), (content / "index.json").read_text() + (REPO / "content/taxonomy.yaml").read_text())
        self.assertEqual((content / "catalogue.json.sig").read_text(), "signature\n")
        self.assertNotIn("NOTE", result.stdout)
        steps = [i for i, c in enumerate(self.box.calls()) if "provaforge.cli release" in c or "provaforge.cli catalogue" in c]
        call = self.box.calls()[steps[1]]
        for option in ("--network none", "target=/content,readonly", "target=/signing-key.json,readonly", "--index /content", "--cap-drop ALL"):
            self.assertIn(option, call)
        self.assertNotIn("--unsigned", call)

        # Without one the content is used all the same, and the one of the list before is gone.
        for state in ("broken", "unsigned"):
            (content / "catalogue.json").write_text("of the list before")
            (content / "catalogue.json.sig").write_text("of the list before")
            (self.box.fake / "catalogue").write_text(state)
            result = self.box.run("update-content.sh")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("The catalogue could not be made", result.stdout)
            self.assertEqual("a reason of the catalogue" in result.stdout, state == "broken")
            self.assertEqual(list(content.glob("catalogue.json*")), [])
            self.assertTrue((content / "index.json").is_file())

    def test_the_rules_for_devices_belong_to_the_list(self) -> None:
        self.box.installed()
        content = self.box.data / "content"
        (self.box.fake / "signs").touch()
        (self.box.fake / "catalogue").write_text("good")
        (self.box.fake / "devices").touch()
        result = self.box.run("update-content.sh")
        self.assertEqual(result.returncode, 0, result.stdout)
        rules = "".join(f"{p.name}\n" for p in sorted((REPO / "content/fingerprints").glob("*.json")))
        self.assertIn("openssh.json", rules)
        self.assertEqual((content / "fingerprints.json").read_text(), (content / "index.json").read_text() + rules)
        self.assertEqual((content / "fingerprints.json.sig").read_text(), "signature\n")
        self.assertNotIn("NOTE", result.stdout)
        call = next(c for c in self.box.calls() if "provaforge.cli devices" in c)
        for option in ("--network none", "target=/content,readonly", "target=/signing-key.json,readonly", "--index /content", "--cap-drop ALL"):
            self.assertIn(option, call)

        # Without them the content is used all the same, and those of the list before are gone.
        (self.box.fake / "devices").unlink()
        result = self.box.run("update-content.sh")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("a reason of the rules", result.stdout)
        self.assertIn("The rules that name devices could not be made", result.stdout)
        self.assertEqual(list(content.glob("fingerprints.json*")), [])
        self.assertTrue((content / "index.json").is_file())

    def test_a_check_that_the_daily_run_made_again_comes_with_the_daily_checks(self) -> None:
        """The older text in this folder kept the newer one out of every console that signs here."""
        self.box.installed()
        (self.box.fake / "signs").touch()
        folder = self.box.project / "content"
        names = ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]  # made again, not made again, made again and read by a person
        for name, readers in zip(names, ("[]", "[]", '[\n      "Jane Example"\n    ]')):
            (folder / f"detections/{name}.json").write_text('{"provenance": {\n    "reviewed_by": ' + readers + "}}\n")
        (folder / "added/detections").mkdir(parents=True, exist_ok=True)
        for name in (names[0], names[2]):
            (folder / f"added/detections/{name}.json").write_text("{}\n")
        (self.box.fake / "pulled").write_text("content version 4\n  detections  3 loaded, 0 skipped\n  automatic   none: there is no added part at the source: content source /content/added: no such file or directory\n")
        signed = lambda: [n for n in names if (self.box.data / f"content/detections/{n}.json").exists()]  # noqa: E731
        result = self.box.run("update-content.sh")
        self.assertEqual((result.returncode, signed()), (0, names), "without the daily checks nothing else would bring it")
        self.assertIn("3 loaded", result.stdout)
        self.assertNotIn("automatic", result.stdout, "the console has them from another place, and this looked like a fault")
        (self.box.data / "trust/only-add").mkdir()
        (self.box.data / "trust/only-add/add-1.json").write_text("{}")
        self.assertEqual((self.box.run("update-content.sh").returncode, signed()), (0, names[1:]))

    def test_every_kind_of_version_data_stays(self) -> None:
        # What get-version-data.sh has brought is carried over by the next plain run, also the
        # directories that came last, and --without-version-data takes all of it out.
        self.box.installed()
        (self.box.fake / "signs").touch()
        files = ["rows/debian-13.jsonl.gz", "meta/2026.jsonl.gz", "attacks/cisa-kev.jsonl.gz", "applies/debian-13.jsonl.gz", "signals.json.gz", "kernel.jsonl.gz"]
        for name in files:
            file = self.box.data / "signing/content" / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(name)
        result = self.box.run("update-content.sh")
        self.assertEqual(result.returncode, 0, result.stdout)
        for name in files:
            self.assertEqual((self.box.data / "content" / name).read_text(), name)
        self.box.run("update-content.sh", "--without-version-data")
        call = [c for c in self.box.calls() if "provaforge.cli release" in c][-1]
        for name in files:
            self.assertIn(f"--drop-bundle {name}", call)


class Recorded(ScriptTest):
    def test_one_file_alone_reaches_the_scanner(self) -> None:
        self.box.installed()
        (self.box.data / "state/content.json").write_text("{}")
        file = self.box.home / "provaset-facts-W5-before-administrator.json"
        file.write_text("{}")
        (self.box.home / "private-letter.txt").write_text("x")
        result = self.box.run("scan-recorded.sh", str(file), "--max-age", "30")
        self.assertIn("(the report in plain words)", result.stdout)
        call = [c for c in self.box.calls() if " scan --target " in c][-1]
        self.assertIn("scan --target facts:provaset-facts-W5-before-administrator --facts-dir /facts --facts-max-age 720h", call)
        self.assertIn("--network none", call)
        self.assertRegex(call, r"source=\S*/tmp/scan-recorded.sh\.\w+/facts,target=/facts,readonly")

    def test_what_is_no_recording(self) -> None:
        self.box.installed()
        (self.box.data / "state/content.json").write_text("{}")
        self.assertRefused(self.box.run("scan-recorded.sh", "/no/such/file.json"), "There is no file")
        for name in ("a b.json", "a;id.json", "-x.json"):
            (self.box.home / name).write_text("{}")
            self.assertEqual(self.box.run("scan-recorded.sh", str(self.box.home / name)).returncode, 2, name)
        for age in ("-1", "x", "1;id", ""):
            self.assertEqual(self.box.run("scan-recorded.sh", "x.json", "--max-age", age).returncode, 2, age)
        self.assertFalse([c for c in self.box.calls() if " scan --target " in c])


class Collect(ScriptTest):
    def test_secrets_stay_out(self) -> None:
        self.box.installed()
        (self.box.data / "reports/20260101T000000Z-a.json").write_text(json.dumps(REPORT))
        (self.box.data / "logs/history.log").write_text(f"a line about {self.box.home}/x\n")
        (self.box.data / "logs/bad.log").write_text("-----BEGIN OPENSSH " + "PRIVATE KEY-----\n")
        (self.box.fake / "console").write_text(f"This console has no user yet. Open /setup and enter this one-time setup token:\n  {SETUP_TOKEN}\nlast line\n")
        (self.box.data / "content/detections").mkdir(parents=True, exist_ok=True)
        (self.box.data / "content/detections/CVE-2099-0001.json").write_text("{}")
        (self.box.data / "bin").mkdir(exist_ok=True)
        program = self.box.data / "bin/provaset"
        program.write_text('#!/bin/sh\necho "called with $1 $2 $3 $4 $5"\n')
        program.chmod(0o755)
        result = self.box.run("collect-results.sh", "--yes", "--note", "it does not work")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("logs/bad.log is left out", result.stdout)
        files = list((self.box.data / "outgoing").glob("*.tar.gz"))
        self.assertEqual(len(files), 1)
        self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
        with tarfile.open(files[0]) as tar:
            content = {m.name.split("/", 1)[1]: tar.extractfile(m).read().decode() for m in tar.getmembers() if m.isfile()}
        self.assertIn("reports/20260101T000000Z-a.json", content)
        self.assertIn("it does not work", content["about.txt"])
        self.assertIn("last line", content["logs/console.log"])
        # The settings of this machine go without their values: any of them can be a secret.
        self.assertIn("facts --target local: --without-values --for", content["this-machine.facts.json"])
        self.assertNotIn("logs/bad.log", content)
        self.assertFalse([n for n in content if re.search(r"id_ed25519|known_hosts|private\.json|master", n)], sorted(content))
        everything = "\n".join(content.values())
        for secret in ("PRIVATE KEY", '"private_key"', SETUP_TOKEN, str(self.box.home)):
            self.assertNotIn(secret, everything)

    def test_no_answer_no_file(self) -> None:
        self.box.installed()
        self.assertRefused(self.box.run("collect-results.sh"), "nobody can type one here")
        self.assertFalse((self.box.data / "outgoing").exists())


class PrepareTarget(ScriptTest):
    def test_keys_and_names_that_are_refused(self) -> None:
        bad = {
            "a private key": "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
            "one line": PUBLIC_KEY + "\n" + PUBLIC_KEY,
            "not a public key": 'command="id" ' + PUBLIC_KEY,
            "damaged": "ssh-ed25519 AAAA'$(id)" + "A" * 60,
            "cut off": "ssh-ed25519 AAAAC3Nz",
        }
        for text, key in bad.items():
            with self.subTest(key=text):
                self.assertRefused(self.box.run(ON_TARGET, "--dry-run", "--key", key), text)
        for user in ("root", "a b", "-x", "../x", "A", "x" * 33):
            with self.subTest(user=user):
                self.assertEqual(self.box.run(ON_TARGET, "--dry-run", "--user", user, "--key", PUBLIC_KEY).returncode, 2)
        self.assertRefused(self.box.run(ON_TARGET, "--dry-run", "--from", '1.2.3.4",command="id', "--key", PUBLIC_KEY), "--from takes one address")

    def test_a_dry_run_shows_the_restriction(self) -> None:
        result = self.box.run(ON_TARGET, "--dry-run", "--user", "provaset-test", "--from", "192.0.2.10", "--key", PUBLIC_KEY)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('with the options restrict,from="192.0.2.10"', result.stdout)
        self.assertFalse(pathlib.Path("/home/provaset-test").exists())

    def test_the_way_back_names_the_account(self) -> None:
        # Without its name the line would remove the account "provaset" and say that nobody can log in any more.
        way = "sudo sh prepare-target.sh --undo"
        for options, line in ((), way), (("--user", "provaset-test"), way + " --user provaset-test"):
            with self.subTest(options=options):
                self.assertIn(f"taken back: {line}\n", self.box.run(ON_TARGET, "--dry-run", *options, "--key", PUBLIC_KEY).stdout)
        self.assertEqual((REPO / "scripts" / ON_TARGET).read_text().count('--undo"'), 1, "every line takes it from one place")

    def test_an_account_of_somebody_else_is_never_removed(self) -> None:
        result = self.box.run(ON_TARGET, "--dry-run", "--undo", "--user", "daemon")
        self.assertRefused(result, "was not made by this script")


class ShowReport(unittest.TestCase):
    def report(self, **target: object) -> dict:
        report = json.loads(json.dumps(REPORT))
        report["targets"][0].update(target)
        return report

    def finding(self, **more: object) -> dict:
        return {"id": "CVE-2099-0001", "title": "A title", "verdict": "exposed", "priority": "high", "kev": False, "reviewed": True, **more}

    def test_a_failed_target_is_not_a_good_result(self) -> None:
        text = show_report.render(self.report(error="dial tcp: refused"))
        self.assertIn("NOT SCANNED: dial tcp: refused", text)
        self.assertNotIn("No finding", text)

    def test_every_verdict_has_its_group(self) -> None:
        verdicts = json.loads((REPO / "schema/detection.schema.json").read_text())["$defs"]["verdict"]["enum"]
        listed = {v for _, names, _ in show_report.GROUPS for v in names}
        self.assertEqual(listed, set(verdicts) - {"not_affected", "not_applicable"})
        text = show_report.render(self.report(findings=[self.finding(verdict="something_new")]))
        self.assertIn("something_new", text)

    def test_text_from_a_machine_cannot_control_the_terminal(self) -> None:
        text = show_report.render(self.report(target="ssh://a\x1b[2J", findings=[self.finding(title="x\r\n\x1b]0;y\x07\u202eabc", package="p\nNo finding.")]))
        self.assertTrue(all(c == "\n" or c.isprintable() for c in text))
        self.assertNotIn("\n  No finding", text)

    def test_warnings_come_first(self) -> None:
        report = self.report(findings=[self.finding(reviewed=False)])
        report["content"].update(stale=True, verified=False, detections_skipped=[{"id": "CVE-2099-0002", "reason": "x"}])
        text = show_report.render(report)
        self.assertLess(text.index("not signed"), text.index("Result for"))
        self.assertLess(text.index("past its end date"), text.index("Result for"))
        self.assertIn("CVE-2099-0002", text)
        self.assertIn("No person has reviewed", text)

    def test_known_exploited_comes_first(self) -> None:
        text = show_report.render(self.report(findings=[self.finding(id="CVE-2099-1", priority="critical"), self.finding(id="CVE-2099-2", priority="low", kev=True)]))
        self.assertLess(text.index("CVE-2099-2"), text.index("CVE-2099-1"))

    def test_version_data_is_shown_by_update(self) -> None:
        def row(number: int, source: str, fixed: str, **more: object) -> dict:
            return self.finding(id=f"CVE-2099-{number:04}", kind="rows", reviewed=False, affected=[{"source": source, "installed_version": "1.0", "fixed_version": fixed}], **more)
        rows = [row(n, "glibc", "1.1") for n in range(200)] + [row(300, "zlib", "", priority="low"), row(301, "zlib", "1.2", kev=True), row(302, "tar\x1b[2J", "1.2", verdict="version_unknown")]
        text = show_report.render(self.report(findings=[self.finding(), *rows], row_data={"files": ["rows/debian-12.jsonl.gz"], "packages": 88}, incomplete=["1 installed package(s) could not be compared with the version data"]))
        self.assertLess(text.index("1 needs work"), text.index("202 from version data, in 2 packages"))
        self.assertIn("* glibc 1.0: 200 known flaws, highest priority high, update", text)
        self.assertLess(text.index("KNOWN TO BE EXPLOITED: CVE-2099-0301"), text.index("glibc 1.0"))
        self.assertIn("zlib 1.0: 1 known flaw, highest priority low, no fix yet", text)
        self.assertIn("for packages that are installed: 1.", text)
        self.assertIn("88 packages compared", " ".join(text.split()))
        self.assertIn("Not covered: 1 installed package(s)", text)
        self.assertNotIn("\x1b", text)
        self.assertLess(len(text.splitlines()), 40)

    def test_only_version_data_is_no_clean_machine(self) -> None:
        text = show_report.render(self.report(findings=[self.finding(kind="rows", affected=[])]))
        self.assertNotIn("No finding.", text)
        text = show_report.render(self.report(row_data={"files": [], "packages": 0}))
        self.assertIn("Version data: none for this system", " ".join(text.split()))


class ShowBatch(unittest.TestCase):
    HEAD = "| File | Before | Now | Added | Removed | Lowered | Raised | Got a fix | Reopened | Decided |"

    def report(self, *rows: str) -> str:
        return "\n".join(["## Rows per release", "", self.HEAD, "| --- |", *rows, "", "## Every removed row"])

    def test_the_table_is_the_one_that_the_pipeline_writes(self) -> None:
        self.assertIn(self.HEAD, (REPO / "pipeline/provaforge/bundles/report.py").read_text())

    def test_numbers_in_words(self) -> None:
        text = show_batch.render({"feeds": {"debian": "new", "kev": "missing: kev: not asked for in this run"}, "stops": []}, self.report(
            "| `rows/debian-12.jsonl.gz` | 100 | 104 | 5 | 1 | 2 | 0 | 3 | 1 | 0 |", "| `rows/rhel-9.jsonl.gz` | 50 | 50 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
            "| `rows/rhel-9.4.jsonl.gz` | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |"))
        text = " ".join(text.split())
        self.assertIn("Debian 12: 104 statements about a flaw in a package: 5 new, 3 got a fix, 1 are worse than before, 3 were taken back or are milder", text)
        self.assertIn("Red Hat Enterprise Linux 9: 57 statements about a flaw in a package: nothing changed", text)
        self.assertNotIn("NOT READ", text)
        self.assertNotIn("NOT-READ", text)

    def test_a_new_build_of_the_kernel_has_its_line(self) -> None:
        row = "| `rows/debian-13.jsonl.gz` | 100 | 104 | 4 | 0 | 0 | 0 | 0 | 0 | 0 |"
        page = "- The kernel of Debian 13, 6.12.125-1: 261 of 337 answers hold (261 carried by code), 76 wait for a reader.\n- **The kernel of Debian 12, 6.1.190-1 is out, and no answer was carried to it yet.**\n\n---\n\n"
        text = " ".join(show_batch.render({}, page + self.report(row) + "- The kernel of Debian 13, 6.12.125-1: a line of the full list: CVE-2099-0001\n").split())
        self.assertIn("The kernel of Debian 13, 6.12.125-1: 261 of 337 answers hold (261 carried by code), 76 wait for a reader", text)
        self.assertIn("The kernel of Debian 12, 6.1.190-1 is out, and no answer was carried to it yet", text)
        self.assertNotIn("full list", text)

    def test_every_system_of_the_pipeline_has_a_line(self) -> None:
        """A system that the pattern does not match would be missing in what a person reads before saying yes."""
        sys.path.insert(0, str(REPO / "pipeline"))
        from provaforge import config
        names = {"redhat": "rhel", "elts": "debian"}
        files = [f"{names.get(d, d)}-{r}" for d, releases in config.BUNDLE_RELEASES.items() for r in releases] + ["debian-sid", "alpine-edge"]
        text = " ".join(show_batch.render({}, self.report(*(f"| `rows/{f}.jsonl.gz` | 0 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 |" for f in files))).split())
        self.assertEqual(text.count("7 statements about a flaw"), len(files))
        for want in ("openSUSE Leap 16.0:", "openSUSE Tumbleweed:", "SUSE Linux Enterprise Server for SAP 15.7:", "Rocky Linux 9:", "Azure Linux 2:"):
            self.assertIn(want, text)
        self.assertLessEqual({names.get(d, d) for d in config.BUNDLE_RELEASES}, set(show_batch.NAMES))
        held = show_batch.render({"stops": ["rows/sles_sap-15.7.jsonl.gz: is new"]}, self.report("| `rows/debian-12.jsonl.gz` | 1 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 |"))
        self.assertIn("HELD-BACK rows/sles_sap-15.7.jsonl.gz", held.splitlines())

    def test_a_list_that_failed_and_a_closed_gate(self) -> None:
        summary = {"feeds": {"alpine 3.25": "kept: alpine: the server answered 503\x1b[2J"}, "stops": ["rows/debian-12.jsonl.gz: 30% of the rows went away", "x;rm -rf /: bad"]}
        lines = show_batch.render(summary, self.report("| `rows/debian-12.jsonl.gz` | 100 | 70 | 0 | 30 | 0 | 0 | 0 | 0 | 0 |")).splitlines()
        self.assertIn("NOT-READ", lines)
        self.assertEqual([line for line in lines if line.startswith("HELD-BACK")], ["HELD-BACK rows/debian-12.jsonl.gz"])
        self.assertIn("Alpine 3.25: the older data stays in use", "\n".join(lines))
        self.assertTrue(all(c.isprintable() for line in lines for c in line))

    def test_the_kinds_beside_linux(self) -> None:
        kinds = {
            "linux": {"files": ["rows/debian-12.jsonl.gz"], "oldest": "2026-12-26T00:00:00Z", "newest": "2026-12-26T00:00:00Z"},
            "windows": {"files": ["rows/windows-client-11-24h2.jsonl.gz", "rows/exchange-15.2-all.jsonl.gz"], "oldest": "2026-12-08T00:00:00Z", "newest": "2026-12-25T00:00:00Z"},
            "programs": {"files": ["rows/maker-tomcat-all.jsonl.gz"], "oldest": "2026-12-15T00:00:00Z", "newest": "2026-12-15T00:00:00Z"}, "network": {"files": [], "oldest": None, "newest": None},
        }
        feeds = {"debian": "new", "cisco": "kept: Cisco: https://www.cisco.com/x: the site refuses with HTTP 403", "maker-tomcat": "missing: Apache Tomcat: HTTP 503",
                 "cve-list": "kept: rows/sdwan-controller-all.jsonl.gz: it would shrink from 8 to 7 rows. When that is right, name it with --accept-move rows/sdwan-controller-all.jsonl.gz"}
        held = ["rows/debian-12.jsonl.gz: 30% went", "rows/debian-12.jsonl.gz: 25 of 100 entries", "rows/exchange-15.2-all.jsonl.gz: gone"]
        lines = show_batch.render({"feeds": feeds, "stops": [], "held_back": held, "kinds": kinds}, self.report(*(
            f"| `rows/{f}.jsonl.gz` | 10 | 12 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |" for f in ("debian-12", "windows-client-11-24h2", "exchange-15.2-all", "maker-tomcat-all")))).splitlines()
        text = " ".join(" ".join(lines).split())
        self.assertIn("Windows and the products of Microsoft: 24 statements about a flaw: 4 new", text)
        self.assertIn("Windows and the products of Microsoft: 2 files, from 2026-12-08 to 2026-12-25", text)
        self.assertIn("Network devices and virtualisation: NOTHING. Such flaws are not looked for, and every report says so", text)
        self.assertIn("Cisco: the older data stays in use. Reason: https://www.cisco.com/x: the site refuses with HTTP 403", text)
        self.assertIn("Apache Tomcat: there is no older data, so nothing is known here. Reason: HTTP 503", text)
        self.assertEqual([line for line in lines if line.startswith("HELD-BACK")], 
                         ["HELD-BACK rows/sdwan-controller-all.jsonl.gz", "HELD-BACK rows/debian-12.jsonl.gz", "HELD-BACK rows/exchange-15.2-all.jsonl.gz"])
        self.assertIn("the CVE List: the older data stays in use. Reason: rows/sdwan-controller-all.jsonl.gz: it would shrink from 8 to 7 rows. That can be right", text)
        from provaforge.gather import kinds as of_pipeline
        self.assertEqual({k: v[0].upper() + v[1:] for k, v in of_pipeline.KINDS.items()}, show_batch.KINDS)

    def test_a_report_without_numbers_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            show_batch.render({}, "# something else")


if __name__ == "__main__":
    unittest.main(verbosity=1)
