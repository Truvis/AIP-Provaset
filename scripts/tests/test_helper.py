#!/usr/bin/env python3
"""Tests of what the helper containers of compose.yaml do, without Docker and without a network.

    python3 scripts/tests/test_helper.py        (or: make check-scripts)

The volumes are directories here. Stand-ins for provaset and for the pipeline write down
how they were called. lab/stack/run.sh does the same for real.
"""
from __future__ import annotations

import datetime
import fcntl
import json
import os
import pathlib
import pty
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "tools"))
import helper_status  # noqa: E402

FAKE_PROVASET = r"""#!/bin/sh
echo "provaset $*" >>"$FAKE/calls"
case "$1 $2" in
    "version ") echo "provaset 0.7.0" ;;
    "content pull") echo "content 7 verified" ;;
    "console backup")
        [ ! -e "$FAKE/no-copy" ] || { echo "the disk is full" >&2; exit 2; }
        while [ "$1" != --output ]; do shift; done
        echo "a copy of the database" >"$2" ;;
    "console reset-password") echo one-time-word ;;
esac
"""
# The pipeline. Everything else that is Python is the real one.
FAKE_PYTHON = r"""#!/bin/sh
case " $* " in
    *" provaforge.cli "*) ;;
    *) exec "$REAL_PYTHON" "$@" ;;
esac
echo "python3 $* now=${PROVAFORGE_NOW:-} ca=${SSL_CERT_FILE:-} proxy=${HTTPS_PROXY:-}" >>"$FAKE/calls"
shift 2
tool=$1
after() { want=$1; shift; while [ "$#" -gt 0 ]; do [ "$1" != "$want" ] || { printf '%s' "$2"; return; }; shift; done; }
case $tool in
    keygen)
        out=$(after --out "$@") id=$(after --key-id "$@")
        echo "the secret half" >"$out/$id.private.json"; echo "the public half" >"$out/$id.public.json" ;;
    release)
        [ ! -e "$FAKE/no-release" ] || { echo "a detection is wrong" >&2; exit 1; }
        content=$(after --content "$@") bundles=$(after --bundles "$@")
        if [ -n "$bundles" ]; then mkdir -p "$content/rows"; cp "$bundles"/*.gz "$content/rows/"; fi
        ls "$content/detections" >"$content/index.json"; date +%N >>"$content/index.json"; echo signature >"$content/index.json.sig" ;;
    catalogue) out=$(after --out "$@"); echo x >"$out/catalogue.json"; echo x >"$out/catalogue.json.sig" ;;
    devices) out=$(after --out "$@"); echo x >"$out/fingerprints.json"; echo x >"$out/fingerprints.json.sig" ;;
    gather) echo '{}' ;;
    bundle)
        [ ! -e "$FAKE/offline" ] || { echo "no way to the internet" >&2; exit 2; }
        out=$(after --out "$@")
        mkdir -p "$out"; echo '{}' >"$out/manifest.json"; echo rows >"$out/debian-12.jsonl.gz"; echo report >"$out/report.md"; echo '{}' ;;
esac
"""
# What show_batch.py says is up to the test.
FAKE_BATCH = """import os, sys
sys.stdin.read()
print(open(os.environ["FAKE"] + "/batch").read(), end="")
"""


class Box:
    """The image and the volumes as directories."""

    def __init__(self) -> None:
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="provaset-helper-"))
        self.fake = self.root / "fake"
        self.app = self.root / "opt"
        bin_dir = self.root / "bin"
        for path in (self.fake, bin_dir, self.app / "scripts" / "lib", self.app / "scripts" / "tools"):
            path.mkdir(parents=True)
        for rel in ("get-version-data.sh", "update-content.sh", "lib/common.sh", "lib/inside.sh", "lib/backup.sh", "tools/helper.sh", "tools/helper_status.py"):
            shutil.copy2(REPO / "scripts" / rel, self.app / "scripts" / rel)
        (self.app / "scripts/tools/helper.sh").chmod(0o755)
        (self.app / "show_batch.py").write_text(FAKE_BATCH)
        # The scripts name the place in the image.
        data = self.app / "scripts/get-version-data.sh"
        data.write_text(data.read_text().replace("/opt/provaset/show_batch.py", str(self.app / "show_batch.py")))
        (self.app / "content" / "detections").mkdir(parents=True)
        (self.app / "content/detections/CVE-2024-6387.json").write_text('{"reviewed_by": []}')
        (self.app / "content/platforms.json").write_text("{}")
        for name, body in (("provaset", FAKE_PROVASET), ("python3", FAKE_PYTHON)):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        for name in ("helper", "fetch-now", "accept", "backup", "restore", "reset-password", "new-master-key"):
            (bin_dir / name).symlink_to(self.app / "scripts/tools/helper.sh")
        self.volumes = {name: self.root / name for name in ("console", "published", "sign", "fetch", "backups")}
        for path in self.volumes.values():
            path.mkdir()
        (self.root / "asked").mkdir()
        for rel in ("console/data", "console/state", "published/content", "published/trust", "published/status"):
            (self.root / rel).mkdir()
        (self.fake / "calls").write_text("")
        (self.fake / "batch").write_text("  Debian 12: 5 statements about a flaw in a package\n")
        self.env = {
            "PATH": f"{bin_dir}:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.root), "FAKE": str(self.fake), "REAL_PYTHON": sys.executable, "TZ": "UTC",
            "PROVASET_SCRIPTS": str(self.app / "scripts"), "PROVASET_PUBLISHED": str(self.volumes["published"]), "PROVASET_CONSOLE": str(self.volumes["console"]),
            "PROVASET_SIGN": str(self.volumes["sign"]), "PROVASET_FETCH": str(self.volumes["fetch"]), "PROVASET_BACKUP_DIR": str(self.volumes["backups"]),
            "PROVASET_READY": str(self.root / "ready"), "PROVASET_ASKED": str(self.root / "asked"),
        }
        self.running: list[subprocess.Popen] = []

    def close(self) -> None:
        for process in self.running:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        shutil.rmtree(self.root, ignore_errors=True)

    def start(self, job: str, **env: str) -> subprocess.Popen:
        with open(self.root / f"{job}.log", "ab") as log:
            process = subprocess.Popen([str(self.root / "bin/helper"), job], env=self.env | env, stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
        self.running.append(process)
        return process

    def run(self, *command: str, answer: str = "", **env: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.root / "bin" / command[0]), *command[1:]], env=self.env | env, capture_output=True, text=True, timeout=60, input=answer)

    def log(self, job: str) -> str:
        return (self.root / f"{job}.log").read_text()

    def calls(self) -> str:
        return (self.fake / "calls").read_text()


class HelperTest(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box()
        self.addCleanup(self.box.close)

    def until(self, what: str, true, seconds: int = 40) -> None:
        end = time.time() + seconds
        while not true():
            if time.time() > end:
                logs = "\n".join(f"{p.name}:\n{p.read_text()[-2000:]}" for p in self.box.root.glob("*.log"))
                self.fail(f"{what}\n{logs}")
            time.sleep(0.1)

    def signed(self) -> pathlib.Path:
        return self.box.root / "published/content/index.json.sig"

    # ---- sign ----

    def test_sign_makes_one_key_and_keeps_it(self) -> None:
        self.assertNotEqual(self.box.run("helper", "healthy", "sign").returncode, 0)
        self.box.start("sign")
        self.until("there is no signed content", self.signed().exists)
        self.until("no status", (self.box.root / "published/status/status.json").exists)
        self.assertEqual(self.box.run("helper", "healthy", "sign").returncode, 0)
        keys = list((self.box.root / "sign/signing").glob("dev-*.private.json"))
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0].parent.stat().st_mode & 0o777, 0o700)
        # Nothing that others can read has the secret half.
        for path in (self.box.root / "published").rglob("*"):
            if path.is_file():
                self.assertNotIn("the secret half", path.read_text(), path)
        self.assertEqual([p.name for p in (self.box.root / "published/trust").iterdir()], [keys[0].name.replace(".private", "")])
        self.assertIn("CVE-2024-6387.json", (self.box.root / "published/content/index.json").read_text())

        # Another start keeps the key and signs nothing again. Other checks are signed at once.
        os.killpg(self.box.running[0].pid, signal.SIGKILL)
        before = self.box.calls().count(" release ")
        self.box.start("sign")
        self.until("no second start", lambda: self.box.log("sign").count("is there") == 1)
        time.sleep(3)
        self.assertEqual(self.box.calls().count(" release "), before)
        os.killpg(self.box.running[1].pid, signal.SIGKILL)
        (self.box.app / "content/detections/CVE-2026-1.json").write_text("{}")
        self.box.start("sign")
        self.until("the other checks are not signed", lambda: "CVE-2026-1.json" in (self.box.root / "published/content/index.json").read_text())
        self.assertEqual(self.box.calls().count(" keygen "), 1)

    def test_sign_says_that_it_failed(self) -> None:
        (self.box.fake / "no-release").write_text("")
        self.box.start("sign")
        status = self.box.root / "published/status/status.json"
        self.until("no status", lambda: status.exists() and json.loads(status.read_text())["state"] == "failed")
        self.assertIn("could not be signed", json.loads(status.read_text())["problem"])
        self.assertIn("a detection is wrong", self.box.log("sign"))
        time.sleep(3)
        self.assertEqual(self.box.calls().count(" release "), 1, "it tries again and again without a pause")

    def test_sign_takes_no_link(self) -> None:
        """The container fetch reads what strangers wrote. A link of it must not lead to the key."""
        self.box.start("sign")
        self.until("there is no signed content", self.signed().exists)
        bundles = self.box.root / "fetch/version-data/new/bundles"
        bundles.mkdir(parents=True)
        (bundles / "manifest.json").write_text("{}")
        key = next((self.box.root / "sign/signing").glob("dev-*.private.json"))
        (bundles / "debian-12.jsonl.gz").symlink_to(key)
        (self.box.root / "fetch/request").write_text("1-1\n")
        answer = self.box.root / "published/status/answer"
        self.until("no answer", answer.exists)
        self.assertNotEqual(answer.read_text().split()[1], "0")
        self.assertIn("something in it that is no file", self.box.log("sign"))
        self.assertFalse((self.box.root / "published/content/rows").exists())

    # ---- fetch and sign together ----

    def both(self, **env: str) -> dict:
        self.box.start("sign")
        self.box.start("fetch", **env)
        return {}

    def status(self) -> dict:
        try:
            return helper_status.status(self.box.root / "fetch", "", "0.7.0", datetime.datetime.now(datetime.timezone.utc))
        except OSError:
            return {}

    def test_first_run_brings_linux_first(self) -> None:
        self.both(PROVASET_HTTPS_PROXY="http://192.0.2.9:3128")
        self.until("the data is not in use", lambda: self.status().get("state") == "current", 90)
        calls = [line for line in self.box.calls().splitlines() if " bundle " in line or " gather " in line or "--bundles" in line]
        kinds = ["gather" if " gather " in line else "sign" if "--bundles" in line else "bundle" for line in calls]
        self.assertEqual(kinds, ["bundle", "sign", "gather", "bundle", "sign"], calls)
        fetch = str(self.box.root / "fetch/version-data")
        self.assertIn(f"--out {fetch}/new/bundles", calls[0])
        self.assertIn(f"now={fetch}/work/now", calls[0])
        self.assertIn("proxy=http://192.0.2.9:3128", calls[0])
        self.assertIn("--only programs --only windows --only network", calls[2])
        # The tool that reads the lists gets no path of the volume with the key.
        for line, kind in zip(calls, kinds):
            if kind != "sign":
                self.assertNotIn(str(self.box.root / "sign"), line)
        self.assertTrue((self.box.root / "published/content/rows/debian-12.jsonl.gz").exists())
        self.assertIn("next_at", self.status())
        self.assertEqual(self.box.run("helper", "healthy", "fetch").returncode, 0)
        self.assertIn("PART ONE IS DONE", self.box.log("fetch"))

    def test_held_back_and_accepted(self) -> None:
        (self.box.fake / "batch").write_text("  too much changed\nHELD-BACK debian\n")
        self.both(PROVASET_VERSION_DATA="debian")
        self.until("nothing is held back", lambda: self.status().get("state") == "held", 90)
        self.assertEqual(self.status()["problem"], "debian")
        self.assertIn("accept          in a terminal of the container fetch", self.box.log("fetch"))
        self.assertNotIn("scripts/get-version-data.sh", self.box.log("fetch"))
        (self.box.fake / "batch").write_text("  fine\n")
        said = self.box.run("accept")
        self.assertEqual((said.returncode, said.stdout.splitlines()[0]), (0, "Taken: debian."))
        self.until("the data was not taken", lambda: self.status().get("state") == "current", 90)
        self.assertIn("--offline --accept-move debian", self.box.calls())
        self.assertEqual(self.box.run("accept").returncode, 2)

    def test_no_internet(self) -> None:
        (self.box.fake / "offline").write_text("")
        self.both(PROVASET_VERSION_DATA="debian")
        self.until("nobody says that it failed", lambda: self.status().get("state") == "failed", 60)
        self.assertIn("There is no new version data", self.status()["problem"])
        self.assertIn("no way to the internet", self.box.log("fetch"))
        self.assertNotEqual(self.box.run("helper", "healthy", "fetch").returncode, 0, "no data at all, and it looks healthy")
        due = datetime.datetime.fromisoformat(self.status()["next_at"])
        self.assertLess(abs((due - datetime.datetime.now(datetime.timezone.utc)).total_seconds() - 600), 90)
        time.sleep(3)
        self.assertEqual(self.box.calls().count(" bundle "), 1)
        (self.box.fake / "offline").unlink()
        self.assertEqual(self.box.run("fetch-now").returncode, 0)
        self.until("it does not try again", lambda: self.status().get("state") == "current", 60)

    def test_switched_off_and_mistyped(self) -> None:
        self.box.start("fetch", PROVASET_VERSION_DATA="off")
        self.until("no status", lambda: self.status().get("state") == "off")
        self.assertEqual(self.box.run("helper", "healthy", "fetch").returncode, 0)
        os.killpg(self.box.running[0].pid, signal.SIGKILL)
        self.box.start("fetch", PROVASET_VERSION_DATA="linux, debain")
        self.until("no status", lambda: self.status().get("state") == "failed")
        self.assertIn("does not know debain", self.status()["problem"])
        self.assertNotIn(" bundle ", self.box.calls())

    # ---- backups ----

    def console(self) -> None:
        data = self.box.root / "console/data"
        (data / "console.db").write_text("the database of now")
        (data / "tls").mkdir(exist_ok=True)
        (data / "tls/self-signed.crt").write_text("certificate")
        (data / "master-key.sha256").write_text("a" * 64 + "\n")
        for rel in ("sign/signing", "sign/state"):
            (self.box.root / rel).mkdir(exist_ok=True)
        (self.box.root / "sign/signing/dev-1.private.json").write_text("key one")
        (self.box.root / "published/trust/dev-1.json").write_text("public one")
        (self.box.root / "published/content/index.json").write_text("content one")

    def backups(self) -> list[str]:
        return sorted(p.name for p in (self.box.root / "backups").glob("*.tar.gz"))

    def test_backup_before_a_new_program(self) -> None:
        self.box.start("backups")
        self.until("a new stack waits for a backup", (self.box.root / "ready").exists)
        self.assertEqual(self.backups(), [])
        os.killpg(self.box.running[0].pid, signal.SIGKILL)
        self.console()
        (self.box.root / "backups/.work/last").write_text(str(int(time.time()) + 10**6))
        (self.box.root / "ready").unlink()
        provaset = self.box.root / "bin/provaset"
        provaset.write_text(provaset.read_text() + "# a new version\n")
        (self.box.fake / "no-copy").write_text("")
        self.box.start("backups")
        self.until("nobody says why", lambda: "the disk is full" in self.box.log("backups"))
        self.assertFalse((self.box.root / "ready").exists(), "the new version would start without a backup")
        self.assertNotEqual(self.box.run("helper", "healthy", "backup").returncode, 0)
        os.killpg(self.box.running[1].pid, signal.SIGKILL)
        (self.box.fake / "no-copy").unlink()
        self.box.start("backups")
        self.until("no backup", (self.box.root / "ready").exists)
        self.assertEqual(len(self.backups()), 1)
        self.assertTrue(self.backups()[0].startswith("provaset-before-update-"))

    def test_daily_backups_are_counted(self) -> None:
        self.console()
        old = [f"provaset-daily-2026010{n}T000000Z.tar.gz" for n in range(1, 6)] + ["provaset-20260101T000000Z.tar.gz"]
        for name in old:
            (self.box.root / "backups" / name).write_text("")
        self.box.start("backups", PROVASET_BACKUPS="3")
        self.until("no daily backup", lambda: len([n for n in self.backups() if "daily" in n]) == 3)
        self.assertIn("provaset-20260101T000000Z.tar.gz", self.backups(), "one that a person has made is gone")
        self.assertIn(old[4], self.backups())
        self.assertNotIn(old[2], self.backups())

    def test_backup_and_restore(self) -> None:
        self.console()
        self.assertIn("There is no backup", self.box.run("restore").stdout)
        made = self.box.run("backup")
        self.assertEqual(made.returncode, 0, made.stderr)
        name = self.backups()[0]
        with tarfile.open(self.box.root / "backups" / name) as pack:
            names = {n.removeprefix("provaset-console/") for n in pack.getnames()}
            about = pack.extractfile("provaset-console/about.txt").read().decode()
        self.assertLessEqual({"console/console.db", "console/data/tls/self-signed.crt", "signing/dev-1.private.json", "content/index.json", "trust/dev-1.json", "SHA256SUMS"}, names)
        self.assertIn("format 1\n", about)
        self.assertIn("program 0.7.0\n", about)
        self.assertIn("master-key-sha256 " + "a" * 64, about)
        self.assertEqual((self.box.root / "backups" / name).stat().st_mode & 0o077, 0)

        # Another console with another key that signs, as on a new machine.
        data = self.box.root / "console/data"
        (data / "console.db").write_text("another database")
        (data / "master-key.sha256").write_text("b" * 64 + "\n")
        (self.box.root / "sign/signing/dev-1.private.json").rename(self.box.root / "sign/signing/dev-2.private.json")
        (self.box.root / "published/trust/dev-1.json").rename(self.box.root / "published/trust/dev-2.json")
        with open(data / "console.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            refused = self.box.run("restore", name)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("The console runs", refused.stderr)
        self.assertEqual(self.box.run("restore", "../" + name + "x").returncode, 2)
        self.assertEqual(self.box.run("restore", name).returncode, 2, "without a terminal nobody has said yes")
        self.assertEqual((data / "console.db").read_text(), "another database")
        done = self.in_terminal("restore", name)
        self.assertIn("THIS BACKUP NEEDS ANOTHER MASTER KEY", done)
        self.assertEqual((self.box.root / "console/data/console.db").read_text(), "a copy of the database\n")
        self.assertEqual((self.box.root / "console/data").stat().st_mode & 0o777, 0o700)
        self.assertEqual([p.name for p in (self.box.root / "sign/signing").glob("dev-*")], ["dev-1.private.json"])
        self.assertEqual([p.name for p in (self.box.root / "published/trust").iterdir()], ["dev-1.json"])
        aside = next((self.box.root / "console").glob("before-restore-*"))
        self.assertEqual((aside / "data/console.db").read_text(), "another database")

    def test_a_terminal_of_root(self) -> None:
        """Dockhand opens every terminal as root, who can neither read nor write here. The container does it."""
        self.console()
        as_root = {"PROVASET_BACKUP_DIR": "/nowhere", "PROVASET_FETCH": "/nowhere"}
        self.box.start("backups", PROVASET_BACKUPS="0")
        self.until("it does not listen", lambda: (self.box.root / "asked/service").exists() and (self.box.root / "ready").exists())
        self.assertIn("There is no backup", self.box.run("restore", **as_root).stdout)
        made = self.box.run("backup", **as_root)
        self.assertEqual((made.returncode, len(self.backups())), (0, 1), made.stdout + made.stderr)
        self.assertIn("Made provaset-", made.stdout)
        name = self.backups()[0]
        said = self.box.run("reset-password", "anna", "--reset-one-time-codes", **as_root)
        self.assertEqual(said.stdout, "one-time-word\n")
        self.assertIn("--user anna --reset-one-time-codes", self.box.calls())
        self.assertNotIn("one-time-word", self.box.log("backups"), "a password is in the log")
        (self.box.root / "console/data/console.db").write_text("another database")
        self.assertEqual(self.box.run("restore", "nothing", **as_root).returncode, 2)
        no = self.box.run("restore", name, answer="n\n", **as_root)
        self.assertEqual((no.returncode, (self.box.root / "console/data/console.db").read_text()), (2, "another database"))
        self.assertIn("The master key of this console belongs to it.", no.stdout)
        yes = self.box.run("restore", name, answer="y\n", **as_root)
        self.assertEqual((yes.returncode, (self.box.root / "console/data/console.db").read_text()), (0, "a copy of the database\n"), yes.stdout)
        self.assertEqual(self.box.run("accept", **as_root).returncode, 2, "the wrong container")
        self.until("an answer stays there", lambda: not [p for p in (self.box.root / "asked").iterdir() if p.name != "service"])

    def in_terminal(self, *command: str) -> str:
        """A terminal as a program such as Dockhand opens one, with somebody who types y."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe(command[0], list(command), self.box.env)
        os.write(fd, b"y\n")
        out = b""
        while True:
            try:
                part = os.read(fd, 4096)
            except OSError:
                break
            if not part:
                break
            out += part
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0, out.decode())
        return out.decode()

    def test_commands(self) -> None:
        self.assertEqual(self.box.run("reset-password", "anna").stdout, "one-time-word\n")
        self.assertIn("console reset-password --data-dir " + str(self.box.root / "console/data") + " --user anna", self.box.calls())
        self.assertEqual(self.box.run("reset-password").returncode, 2)
        keys = {self.box.run("new-master-key").stdout for _ in range(2)}
        self.assertEqual({len(k.strip()) for k in keys}, {44})
        self.assertEqual(len(keys), 2)
        wrong = self.box.run("accept", PROVASET_FETCH="/nowhere")
        self.assertEqual((wrong.returncode, wrong.stderr), (2, "Type this in a terminal of the container fetch.\n"))
        self.assertIn("reset-password NAME", self.box.run("helper", "help").stdout)
        self.assertEqual(self.box.run("helper", "nonsense").returncode, 2)


class StatusTest(unittest.TestCase):
    def test_words(self) -> None:
        self.assertEqual(helper_status.part("linux programs windows network"), "Packages of Linux distributions, programs, Windows and network devices")
        self.assertEqual(helper_status.part("debian ubuntu"), "Packages of Linux distributions")
        self.assertEqual(helper_status.part(""), "")
        self.assertIsNone(helper_status.moment("0"))
        self.assertIsNone(helper_status.moment("-5"))

    def test_text_of_others_is_cut_and_cleaned(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            fetch = pathlib.Path(name)
            (fetch / "version-data/work").mkdir(parents=True)
            (fetch / "status").write_text("state=fetching\nsince=1798934400\n")
            (fetch / "version-data/names").write_text("windows\n")
            (fetch / "version-data/work/now").write_text("a list\x1b[31m " + "x" * 5000)
            now = datetime.datetime(2027, 1, 2, tzinfo=datetime.timezone.utc)
            got = helper_status.status(fetch, "", "0.7.0", now)
            self.assertEqual((got["state"], got["part"]), ("fetching", "Windows"))
            self.assertNotIn("\x1b", got["now"])
            self.assertLess(len(got["now"]), 210)
            (fetch / "version-data/work/now").unlink()
            (fetch / "version-data/work/now").symlink_to("/etc/passwd")
            self.assertNotIn("now", helper_status.status(fetch, "", "0.7.0", now))
            self.assertEqual(helper_status.status(fetch, "no room", "0.7.0", now)["state"], "failed")


if __name__ == "__main__":
    unittest.main()
