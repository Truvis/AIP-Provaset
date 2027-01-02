"""Runs machines in containers: build the state, prove it with the program's own test, then ask the scanner.

One container for each case, without a network, removed at once. The scanner
runs inside of it as root and as an account without root. For the offline view
it reads the file system of the container from outside, where no process, no
/proc and no volume is seen, like an unpacked image, and nothing is copied.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ...util import PipelineError, sha256_hex, write_json
from . import space
from .attacks import Case
from .kits import Kit
from .kits import images as own_images
from .scanner import REPO, Scanner, ScannerError

MARKER = "lab-marker"
CUT = "==forge=="
VERSION_OF = {"ssh": "%B -V 2>&1", "smbd": "%B -V", "samba": "%B -V", "nginx": "%B -v 2>&1", "sshd": "%B -V 2>&1 || ssh -V 2>&1", "miniserv": "cat /usr/libexec/webmin/version",
              "httpd": "%B -v", "postfix": "postconf -h mail_version", "mongod": "%B --version"}  # %B: the program of the kit
NOBODY_KNOWS = "the program's own test does not say what holds"
BUSY = "the lab was too slow or too full:"  # not a word about the check
SILENT = "the program does not run, and it did not say why"  # a slow start looks the same, so this is a machine that the lab lost
NOT_THE_TEXT = re.compile(r"time(?:d )?-?out|killed|signal|no space left|cannot allocate|resource temporarily", re.IGNORECASE)  # why a program can fail that has nothing to do with its settings
IMAGES = "images.json"  # beside the records of the machines
SHARED = 12  # cases that share a container when they only change the text of the main file
CODE = sha256_hex(Path(__file__).read_bytes())  # a machine that an older lab judged is judged again
BUILD = 240  # seconds to build one state and to ask the program. A program that stays in the foreground would hold the lab for ever
SCAN = 600  # seconds for one scan. On a quiet machine it takes less than one
ROOTFS = Path("/var/lib/docker/rootfs/overlayfs")


# Small images have neither. Both read /proc, and "-f" looks at the whole command line.
PRELUDE = r"""
command -v pgrep >/dev/null 2>&1 || pgrep() {
  x=; case $1 in -f|-x) x=$1; shift;; esac; r=1
  for p in /proc/[0-9]*; do
    if [ "$x" = -f ]; then t=$(tr '\0' ' ' < $p/cmdline 2>/dev/null); else t=$(cat $p/comm 2>/dev/null); fi
    if [ "$x" = -x ]; then [ "$t" = "$1" ] || continue; else case $t in *"$1"*) ;; *) continue;; esac; fi
    [ "${p#/proc/}" = 1 ] && continue
    echo "${p#/proc/}"; r=0
  done
  return $r
}
command -v pkill >/dev/null 2>&1 || pkill() {
  s=-TERM; case $1 in -HUP) s=-HUP; shift;; esac
  for q in $(pgrep "$@"); do kill $s $q; done
}
"""


def one_script(steps: list[str]) -> str:
    """One script for all steps: a busy machine needs most of the time to start commands. Each step runs in a shell of its
    own, because a test command may end with "exit". Behind its output stands a mark with its status."""
    out = [PRELUDE]
    for number, step in enumerate(steps):
        to = "> /tmp/forge-made 2>&1" if number == 0 else "2>/dev/null"
        # The status is kept before anything else runs. An "echo" in between would make every step a success.
        out.append(f"(\n{step}\n) {to}\ns=$?\necho\necho \"{CUT} $s\"" + ("\nsleep 0.5" if number == 0 else ""))
    return "\n".join(out) + "\n"


def answers(output: str) -> list[tuple[str, int]]:
    """(output, status) of each step."""
    parts = re.split(rf"{CUT} ([0-9]+)\n?", output)
    return [(parts[n], int(parts[n + 1])) for n in range(0, len(parts) - 1, 2)]


def until(up: str, tries: int = 20) -> str:
    """Waits until the machine is in its state, and then looks once more: a program that ends right after its start does not run.
    How long a start takes depends on how busy this computer is, and never on the check."""
    return f"n=0; while [ $n -lt {tries} ]; do if (\n{up}\n) >/dev/null 2>&1; then sleep 0.5; (\n{up}\n) >/dev/null 2>&1 && exit 0; fi; n=$((n + 1)); sleep 0.5; done; exit 1"


class LabError(PipelineError):
    """The lab cannot run here."""


@dataclass
class Outcome:
    case: Case
    reached: bool  # the state was built and proven by the program's own test
    truth: str | None
    proof: list[dict[str, Any]]
    answers: dict[str, str] = field(default_factory=dict)
    missing: dict[str, list[str]] = field(default_factory=dict)
    marker: bool = False
    why_not: str | None = None
    refused: bool = False  # the program does not take the text of this case
    harmless: bool = False  # the program takes it and is not open with it
    seconds: float = 0.0
    lost: bool = False  # the lab did not get so far. Nothing is known about this machine, and it counts as not tried
    machine: str | None = None  # the record of what was seen on it (Lab.kept), so that all of this can be worked out again


# What is read on one machine, as the program said it. Everything else follows from it by code (Lab._read).
#   made, shown, up, version, default, says, status: the output of the steps. facts: what the scanner collected, for each check and view
Raw = dict[str, Any]


def _run(argv: list[str], stdin: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", "timeout")


@lru_cache(maxsize=1)
def fixtures() -> dict[str, dict[str, Any]]:
    """The machines of the lab of the scanner, by name. Read once: the file is long, and the last gate makes three labs for one check."""
    return {f["name"]: f for f in yaml.safe_load((REPO / "lab/fixtures/fixtures.yaml").read_text(encoding="utf-8"))["fixtures"]}


class Lab:
    """image_prefix is the one with which lab/e2e.py built the images of the fixtures."""

    def __init__(self, scanner: Scanner, *, image_prefix: str = "provaset-forge-lab", name_prefix: str = "provaset-forge", jobs: int = 2, max_load: float = 12.0,
                 patience: float = 3600.0, images: dict[str, str] | None = None) -> None:
        if not self.records_only and (not shutil.which("docker") or _run(["docker", "info", "--format", "{{.ID}}"]).returncode):
            raise LabError("no Docker daemon answers")
        self.scanner, self.image_prefix, self.name_prefix, self.jobs, self.max_load = scanner, image_prefix, name_prefix, jobs, max_load
        self.images = images or {}
        self.fixtures = fixtures() | own_images()
        self.count, self.lock = 0, threading.Lock()
        self.kept: Path | None = None  # a directory for finished machines, so that an interruption costs one of them
        self.inside: dict[str, tuple[str, str]] = {}  # image to its packages and the version of its program
        self.ids: dict[str, str] = {}  # image to its number, which changes with its content
        self.waited, self.patience, self.busy = 0.0, patience, False

    records_only = False  # Records: nothing is started, and only what was written down is read again

    def tag(self, name: str) -> str:
        """The image of a fixture, or the one that was made for this flaw (on_demand.py)."""
        return self.images.get(name) or f"{self.image_prefix}/{name}:lab"

    def image(self, kit: Kit) -> str:
        return self.tag(kit.image)

    def has(self, kit: Kit) -> bool:
        return bool(self.number(self.image(kit)))

    def there(self, name: str) -> bool:
        return bool(self.number(self.tag(name)))

    def number(self, image: str) -> str:
        """The number of an image, or "" when it is not here. It belongs to the record of each machine made from it."""
        if not self.ids.get(image):
            self.ids[image] = _run(["docker", "image", "inspect", "-f", "{{.Id}}", image]).stdout.strip()
            self._note_images()
        return self.ids[image]

    def _note_images(self) -> None:
        """Keeps which images were there and what was in them, for whoever reads the records later without them."""
        if self.kept is not None:
            self.kept.mkdir(parents=True, exist_ok=True)
            write_json(self.kept / IMAGES, {"prefix": self.image_prefix, "ids": {k: v for k, v in sorted(self.ids.items()) if v}, "inside": {k: list(v) for k, v in sorted(self.inside.items())}})

    def suits(self, kit: Kit, rows: list[dict[str, Any]], carriers: list[str]) -> bool:
        """Whether the image has a build that the rows call affected. It is looked into once."""
        from . import packages

        image = self.image(kit)
        if image not in self.inside:
            self.inside[image] = self._look_into(kit, image)
            self._note_images()
        return packages.affected(kit, rows, packages.names_of(kit, rows, carriers), *self.inside[image])

    def _look_into(self, kit: Kit, image: str) -> tuple[str, str]:
        from . import packages

        script = f"{packages.LIST[kit.manager]}\necho '{CUT}'\n{_version(kit)}\n"
        done = _run(["docker", "run", "--rm", "-i", "--network", "none", "--name", f"{self.name_prefix}-{os.getpid()}-look-{len(self.inside)}", "--entrypoint", "sh", image], stdin=script)
        shown, _, version = done.stdout.partition(CUT)
        return shown, number_in(version)

    def build(self, names: list[str]) -> None:
        """Builds images: those of fixtures with lab/e2e.py, which also proves that each fixture is in its state, and the
        ones that only the recipes know with the same settings."""
        own = [n for n in names if n in own_images()]
        for name in own:
            proxy, bundle = os.environ.get("HTTPS_PROXY", ""), os.environ.get("LAB_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or ""
            more = (["--build-arg", f"HTTPS_PROXY={proxy}", "--network", "host"] if proxy else []) + (["--secret", f"id=lab_ca,src={bundle}"] if proxy and bundle else [])
            more += [part for key, value in own_images()[name].get("build_args", {}).items() for part in ("--build-arg", f"{key}={value}")]
            folder = REPO / "lab" / "fixtures"
            done = _run(["docker", "build", *more, "-f", str(folder / own_images()[name]["dockerfile"]), "-t", f"{self.image_prefix}/{name}:lab", str(folder)], timeout=1800)
            if done.returncode:
                raise LabError(f"{name}: {done.stderr.strip()[-300:]}")
        names = [n for n in names if n not in own]
        if not names:
            return
        with space.folder(self.name_prefix, "lab") as out:
            done = subprocess.run(["python3", str(REPO / "lab/e2e.py"), "--dry-run", "--modes", "docker", "--jobs", "1", "--image-prefix", self.image_prefix, "--name-prefix",
                                   f"{self.name_prefix}-{os.getpid()}-lab", "--out", out, "--fixtures", ",".join(names)], capture_output=True, text=True, check=False)
        if done.returncode:
            raise LabError(f"lab/e2e.py: {(done.stdout + done.stderr).strip()[-300:]}")

    def wait(self) -> None:
        """Other people use this machine. A group of cases waits for the load that was agreed, and does not wait for ever:
        after "patience" seconds it goes on with one container at a time, each with a quarter of the normal share."""
        started = time.monotonic()
        while os.getloadavg()[0] > self.max_load and time.monotonic() - started < self.patience:
            time.sleep(10)
        self.waited += time.monotonic() - started
        self.busy = os.getloadavg()[0] > self.max_load

    def run(self, kit: Kit, base: str, cases: list[Case], detections: list[Path]) -> dict[str, list[Outcome]]:
        """detection id to outcomes. base is the shell that makes the safe machine from which every case starts."""
        with space.folder(self.name_prefix, "scan") as tmp:
            shared = Path(tmp)
            shared.chmod(0o755)
            shutil.copy2(self.scanner.binary, shared / "provaset")
            (shared / "provaset").chmod(0o755)
            for path in detections:
                shutil.copy2(path, shared / path.name)
                (shared / path.name).chmod(0o644)
            for image in {c.program_of for c in cases if c.program_of}:
                self._take_program(self.tag(image), kit.binary, shared / "other-program")
            groups = [[c] for c in cases if not c.light]
            light = [c for c in cases if c.light]
            groups += [light[i:i + SHARED] for i in range(0, len(light), SHARED)]
            with ThreadPoolExecutor(1 if self.busy else self.jobs) as pool:
                rows = [row for group in pool.map(lambda g: self._machine(kit, base, g, detections, shared), groups) for row in group]
            # A machine that the lab lost is made once more, alone. Finished ones are not repeated, whatever they said.
            for number, row in enumerate(rows):
                one = next(iter(row.values()))
                if one.lost and not self.records_only:
                    rows[number] = self._machine(kit, base, [one.case], detections, shared)[0]
        order = {id(case): n for n, case in enumerate(cases)}
        rows.sort(key=lambda row: order[id(next(iter(row.values())).case)])
        return {path.stem: [row[path.stem] for row in rows] for path in detections}

    def _take_program(self, image: str, binary: str, to: Path) -> None:
        """Copies the program file of a fixture, without starting it."""
        with self.lock:
            self.count += 1
            name = f"{self.name_prefix}-{os.getpid()}-{self.count}"
        _run(["docker", "create", "--name", name, "--network", "none", image])
        _run(["docker", "cp", "-L", f"{name}:{binary}", str(to)])
        _run(["docker", "rm", "-f", "-v", name])
        if to.is_file():
            to.chmod(0o755)

    def _machine(self, kit: Kit, base: str, cases: list[Case], detections: list[Path], shared: Path) -> list[dict[str, Outcome]]:
        """One container for one case, or for several that only change the text of the main file. Each starts from the safe machine again."""
        known = {id(c): self._kept(kit, base, c, detections) for c in cases}
        if all(known.values()):
            return [known[id(c)] for c in cases]  # type: ignore[misc]
        started = time.monotonic()
        with self.lock:
            self.count += 1
            name = f"{self.name_prefix}-{os.getpid()}-{self.count}"
        first = cases[0]
        fixture = self.fixtures.get(kit.image, {})
        options = ["--network", "none", "--cpu-shares", "256", "-v", f"{shared}:/lab-scan:ro", *first.docker, *kit.docker]
        if fixture.get("privileged"):
            options.append("--privileged")
        for mount in fixture.get("tmpfs") or []:
            options += ["--tmpfs", mount]
        command = ["3000"] if "sleep" in kit.docker else []
        up = _run(["docker", "run", "-d", "--name", name, *options, self.image(kit), *command])
        try:
            if up.returncode:
                why = f"{BUSY} the container did not start: " + up.stderr.strip()[-200:]
                return [{p.stem: Outcome(c, False, None, [], why_not=why, lost=True) for p in detections} for c in cases]
            if kit.init == "systemd":
                self._shell(name, "for n in $(seq 1 40); do case $(systemctl is-system-running 2>/dev/null) in running|degraded) break;; esac; sleep 0.5; done")
            elif kit.init == "openrc":
                self._shell(name, "for n in $(seq 1 40); do test -e /run/openrc/started/sshd && break; sleep 0.5; done")
            out = []
            for case in cases:
                done = known[id(case)] or self._case(name, kit, base, case, detections, started)
                out.append(done)
                started = time.monotonic()
            return out
        finally:
            _run(["docker", "rm", "-f", "-v", name])

    # records: what one machine said

    def _key(self, kit: Kit, base: str, case: Case, detections: list[Path]) -> str:
        """The name of the record of a machine: the same shell on the same image, the same checks and the same scanner see the same."""
        parts = [CODE, self.image(kit), self.number(self.image(kit)), kit.init, base, case.id, case.make, case.look, kit.default, case.up, " ".join([*case.docker, *kit.docker]), case.account, " ".join(case.views),
                 case.program_of and self.number(self.tag(case.program_of)), self.scanner.version(), *[f"{p.stem} {_decides(p)}" for p in detections]]
        return sha256_hex(chr(0).join(parts).encode())[:32]

    def _record(self, key: str) -> Raw | None:
        path = self.kept / f"{key}.json" if self.kept else None
        return json.loads(path.read_text(encoding="utf-8")) if path and path.is_file() else None

    def _kept(self, kit: Kit, base: str, case: Case, detections: list[Path]) -> dict[str, Outcome] | None:
        """The outcome of a machine that was seen before, worked out again from what it said."""
        if self.kept is None:
            return None
        key = self._key(kit, base, case, detections)
        raw = self._record(key)
        if raw is None:
            return None
        out = {p.stem: self._read(kit, case, raw) for p in detections}
        for path in detections:
            one, seen = out[path.stem], raw["facts"].get(path.stem)
            one.machine, one.seconds = key, raw["seconds"]
            if not self._is_asked(one):
                continue
            if seen is None or set(seen) != set(case.views):
                return None  # it was not asked then, and now it has to be
            self._answer(one, path, seen, raw["marker"].get(path.stem, False))
        return out

    def _keep(self, key: str, raw: Raw) -> None:
        """Keeps what the machine said. One that was lost by the lab itself is made again next time."""
        if self.kept is not None:
            self.kept.mkdir(parents=True, exist_ok=True)
            (self.kept / f"{key}.json").write_text(json.dumps(raw, separators=(",", ":")), encoding="utf-8")

    def _case(self, name: str, kit: Kit, base: str, case: Case, detections: list[Path], started: float) -> dict[str, Outcome]:
        raw = self._observe(name, kit, f"umask 022\n{base}\n{case.make}", case)
        out = {p.stem: self._read(kit, case, raw) for p in detections}
        key = self._key(kit, base, case, detections)
        for path in detections:
            one = out[path.stem]
            if self._is_asked(one):
                try:
                    seen = {view: self._facts(name, path, view, case.account) for view in case.views}
                    raw["facts"][path.stem] = seen
                    raw["marker"][path.stem] = self._answer(one, path, seen, None)
                except LabError as exc:  # one scan that did not end costs one case and not the run
                    out[path.stem] = one = Outcome(case, False, None, one.proof, why_not=f"{BUSY} {exc}"[:300], lost=True)
            one.seconds, one.machine = time.monotonic() - started, key
        raw["seconds"] = round(time.monotonic() - started, 1)
        if not any(o.lost for o in out.values()):
            self._keep(key, raw)
        return out

    def _observe(self, name: str, kit: Kit, make: str, case: Case) -> Raw:
        """Makes the state and writes down what the machine says about itself. No word here is a judgement."""
        raw: Raw = {"case": case.id, "kit": kit.name, "image": self.image(kit), "image_id": self.number(self.image(kit)), "failed": "", "shown": "", "up": 1, "version": "", "default": "", "says": "", "status": None, "missing": 0,
                    "facts": {}, "marker": {}, "seconds": 0.0}
        # The state is waited for before anything is asked. A command of a fixed length would take a busy computer for a program that does not start.
        steps = [make, until(case.up), case.look, _version(kit), kit.default or "true", case.needs or "true"]
        done = _run(["docker", "exec", "-i", name, "sh"], stdin=one_script(steps), timeout=BUILD)
        if done.returncode == 124 and done.stderr == "timeout":
            return raw | {"failed": f"{BUSY} the state was not built in {BUILD} seconds"}
        parts = answers(done.stdout)
        if len(parts) < len(steps):
            return raw | {"failed": f"{BUSY} the state could not be made: {done.stderr.strip()[-200:] or 'the shell ended early'}"}
        raw |= {"up": parts[1][1], "shown": parts[2][0].strip("\n") + "\n", "version": parts[3][0].strip(), "default": parts[4][0].strip("\n") + "\n", "missing": parts[5][1]}
        if raw["up"] and not raw["missing"] and case.holds is None and kit.runs and case.look == kit.look_file(kit.main) and "#refused" not in raw["shown"]:
            # It may have needed longer, or the program may not take this text. It is started once more, and says so itself.
            again = _run(["docker", "exec", "-i", name, "sh"], stdin=one_script([kit.once_more(), "cat /tmp/forge-says 2>/dev/null | tail -c 1200", until(case.up, 60), case.look]), timeout=BUILD)
            second = answers(again.stdout)
            if len(second) == 4:
                raw |= {"status": second[0][1], "says": second[1][0].strip()[-1200:], "up": second[2][1], "shown": second[3][0].strip("\n") + "\n"}
        return raw

    def _read(self, kit: Kit, case: Case, raw: Raw) -> Outcome:
        """What the words of a machine mean: whether the state was reached, and whether the machine is open. Code alone, and nothing of the check or of its form."""
        proof: list[dict[str, Any]] = []

        def failed(why: str, **more: bool) -> Outcome:
            return Outcome(case, False, None, proof, why_not=why[:300], **more)

        if raw["failed"]:
            return failed(raw["failed"], lost=True)
        shown, alive, version = raw["shown"], raw["up"], number_in(raw["version"])
        if raw["missing"]:
            return failed(f"this image has not what the step needs: {case.needs}", harmless=True)
        if case.holds is not None:
            why = case.holds(shown, version)
            proof += [_shown(case.look, _clean(shown), why is None), _shown(case.up, f"status {alive}", alive == 0)]
            if why or alive:
                return failed(why or "the process or the program file is not in this state")
            return Outcome(case, True, case.truth or "exposed", proof)
        if "#refused" in shown or not shown.strip() and not self._empty_is_an_answer(kit):
            proof.append(_shown(case.look, "", False))
            return failed("the program refuses the text or has no such setting", refused=True)
        means, why = kit.meaning(shown, raw["default"], version)
        # A kind of line that no page calls open: the form calls it unknown, and a page can call it safe.
        fits = means == case.wants or not case.wants or case.wants == "unknown" and means == "safe"
        proof += [_shown(case.look, _clean(shown), fits and means != "unknown"), _shown(case.up, f"status {alive}", alive == 0)]
        if raw["default"].strip():
            proof.append(_shown(kit.default, _clean(raw["default"]), True))
        if alive and raw["status"] is not None:
            proof.append(_shown(kit.once_more(), f"status {raw['status']}: {_clean(raw['says'])[-400:]}", False))
        if not fits:
            return failed(f"the program and the pages call this machine {means} ({why}), so the case proves nothing", harmless=case.wants == "open" and means == "safe")
        if alive:
            # Only the program itself can say that it does not take a text. From 124 on it was the computer that ended it.
            if raw["status"] is not None and 0 < raw["status"] < 124 and not NOT_THE_TEXT.search(raw["says"]):
                return failed(f"the program does not start with this text. It ends with status {raw['status']}", refused=True)
            return failed(SILENT, lost=True)
        if means == "unknown" and not (case.truth or kit.said is None and case.wants):
            return failed(f"{NOBODY_KNOWS}: {why}")
        return Outcome(case, True, case.truth or ("exposed" if means == "open" else "not_exposed"), proof)

    @staticmethod
    def _is_asked(one: Outcome) -> bool:
        """What the check says about a machine about which nobody knows is kept all the same."""
        return one.reached or str(one.why_not).startswith(NOBODY_KNOWS)

    def _answer(self, one: Outcome, path: Path, seen: dict[str, dict[str, Any]], marker: bool | None) -> bool:
        """Puts the answers of the check about these facts into the outcome. Returns whether the planted secret is in one of them."""
        # The whole answer is needed only where a secret was planted. To ask for the verdicts together starts one program and not three.
        whole = marker is None and MARKER in one.case.make
        said = self._verdicts(path, list(seen.values())) if whole or self.records_only else [(verdict, "") for verdict in self._asked(path, list(seen.values()))]
        for view, (verdict, text) in zip(seen, said):
            one.answers[view] = verdict
            one.missing[view] = sorted({u["path"] for u in seen[view].get("unknown") or []})[:64]
            one.marker |= marker if marker is not None else MARKER in text or MARKER in json.dumps(seen[view].get("instances") or {})
        return one.marker

    def _asked(self, path: Path, documents: list[dict[str, Any]]) -> list[str]:
        try:
            return self.scanner.ask(path, documents)
        except ScannerError as exc:
            raise LabError(str(exc)) from None

    @staticmethod
    def _empty_is_an_answer(kit: Kit) -> bool:
        # A test that prints nothing has refused the text, except for a program that prints only what is there.
        return kit.program in ("nginx", "miniserv", "squid", "httpd", "mongod")

    def _shell(self, name: str, script: str) -> subprocess.CompletedProcess[str]:
        return _run(["docker", "exec", "-i", name, "sh"], stdin=PRELUDE + script)

    def _facts(self, name: str, detection: Path, view: str, account: str, shared: Path | None = None) -> dict[str, Any]:
        if view == "offline":
            full = _run(["docker", "inspect", "-f", "{{.Id}}", name]).stdout.strip()
            root = ROOTFS / full
            if not root.is_dir():
                raise LabError(f"{root} is not there: this storage driver keeps the file systems elsewhere")
            done = _run([str(self.scanner.binary), "facts", "--target", f"rootfs:{root}", "--for", str(detection)], timeout=SCAN)
        else:
            user = ["--user", account] if view == "live_user" else []
            done = _run(["docker", "exec", *user, name, "/lab-scan/provaset", "facts", "--target", "local:", "--for", f"/lab-scan/{detection.name}"], timeout=SCAN)
        try:
            return json.loads(done.stdout)
        except ValueError:
            raise LabError(f"facts: {done.stderr.strip()[:300]}") from None

    def _verdicts(self, detection: Path, documents: list[dict[str, Any]]) -> list[tuple[str, str]]:
        """(verdict, the whole answer) for each view. The evidence is searched for the marker, so "provaset eval" is asked and not evalmany."""
        out = []
        for facts in documents:
            with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as f:
                json.dump(facts, f)
                f.flush()
                done = _run([str(self.scanner.binary), "eval", "--detection", str(detection), "--facts", f.name])
            try:
                out.append((json.loads(done.stdout)["verdict"], done.stdout))
            except (ValueError, KeyError):
                raise LabError(f"eval: {done.stderr.strip()[:300]}") from None
        return out


def _decides(detection: Path) -> str:
    """The parts of a check that decide an answer. Its dates and its texts are new in every run."""
    document = json.loads(detection.read_text(encoding="utf-8"))
    return sha256_hex(json.dumps([document.get(part) for part in ("requires", "applicability", "exposure", "mitigations")], sort_keys=True).encode())


def number_in(text: str) -> str:
    found = re.search(r"[0-9]+(?:\.[0-9]+)+", text)
    return found.group(0) if found else "0"


def _shown(command: str, output: str, as_wanted: bool) -> dict[str, Any]:
    return {"command": command[:480] or "true", "output": output[:1500], "as_wanted": as_wanted}


def _version(kit: Kit) -> str:
    return VERSION_OF.get(kit.program, "true").replace("%B", kit.binary)


def _clean(text: str) -> str:
    return re.sub(r"[^\x20-\x7e\n\t]", "?", text).strip()


class Records(Lab):
    """A lab without a machine: it reads again what others wrote down, and asks the check again about the same facts.

    Nothing that stands in proof.json, attacks.json or score.json is believed here. What is
    believed are the records: the output of the program, and what the scanner collected.
    Each one has the name that its own shell, image, check, scanner and code give it, so a
    record of another check or of older code is not found, and a machine without one is lost.
    """

    records_only = True

    def __init__(self, scanner: Scanner, kept: Path) -> None:
        path = kept / IMAGES
        known = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"prefix": "", "ids": {}, "inside": {}}
        super().__init__(scanner, image_prefix=known["prefix"])
        self.kept, self.ids, self.inside = kept, known["ids"], {k: (v[0], v[1]) for k, v in known["inside"].items()}
        self.missed: list[str] = []
        self.used: set[str] = set()
        self._verdict_of: dict[str, str] = {}

    def number(self, image: str) -> str:
        return self.ids.get(image, "")

    def _look_into(self, kit: Kit, image: str) -> tuple[str, str]:
        raise LabError(f"no record says what is in {image}")

    def build(self, names: list[str]) -> None:
        raise LabError("nothing is built from records")

    def wait(self) -> None:
        return

    def run(self, kit: Kit, base: str, cases: list[Case], detections: list[Path]) -> dict[str, list[Outcome]]:
        rows = []
        self._ask_together(kit, base, cases, detections)
        for case in cases:
            done = self._kept(kit, base, case, detections)
            if done is None:
                self.missed.append(case.id)
                done = {p.stem: Outcome(case, False, None, [], why_not=f"{BUSY} no record of this machine was written", lost=True) for p in detections}
            else:
                self.used.add(str(next(iter(done.values())).machine))
            rows.append(done)
        return {path.stem: [row[path.stem] for row in rows] for path in detections}

    def _ask_together(self, kit: Kit, base: str, cases: list[Case], detections: list[Path]) -> None:
        """All questions of a group at once: to start the scanner for each one takes most of the time."""
        for path in detections:
            asked = {}
            for case in cases:
                raw = self._record(self._key(kit, base, case, detections))
                for seen in ((raw or {}).get("facts", {}).get(path.stem) or {}).values():
                    asked[_about(path, seen)] = seen
            new = {key: seen for key, seen in asked.items() if key not in self._verdict_of}
            try:
                self._verdict_of |= dict(zip(new, self.scanner.ask(path, list(new.values()))))
            except ScannerError as exc:
                raise LabError(str(exc)) from None

    def _verdicts(self, detection: Path, documents: list[dict[str, Any]]) -> list[tuple[str, str]]:
        new = [facts for facts in documents if _about(detection, facts) not in self._verdict_of]
        self._verdict_of |= {_about(detection, facts): verdict for facts, verdict in zip(new, self.scanner.ask(detection, new))}
        return [(self._verdict_of[_about(detection, facts)], "") for facts in documents]


def _about(detection: Path, facts: dict[str, Any]) -> str:
    return sha256_hex((_decides(detection) + json.dumps(facts, sort_keys=True)).encode())
