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
from pathlib import Path
from typing import Any

import yaml

from ...util import PipelineError, sha256_hex
from . import space
from .attacks import Case
from .kits import Kit
from .kits import images as own_images
from .scanner import REPO, Scanner

MARKER = "lab-marker"
CUT = "==forge=="
VERSION_OF = {"ssh": "%B -V 2>&1", "smbd": "%B -V", "samba": "%B -V", "nginx": "%B -v 2>&1", "sshd": "%B -V 2>&1 || ssh -V 2>&1", "miniserv": "cat /usr/libexec/webmin/version",
              "httpd": "%B -v", "postfix": "postconf -h mail_version", "mongod": "%B --version"}  # %B: the program of the kit
NOBODY_KNOWS = "the program's own test does not say what holds"
BUSY = "the lab was too slow or too full:"  # not a word about the check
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


def _run(argv: list[str], stdin: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", "timeout")


class Lab:
    """image_prefix is the one with which lab/e2e.py built the images of the fixtures."""

    def __init__(self, scanner: Scanner, *, image_prefix: str = "provaset-forge-lab", name_prefix: str = "provaset-forge", jobs: int = 2, max_load: float = 12.0,
                 patience: float = 3600.0, images: dict[str, str] | None = None) -> None:
        if not shutil.which("docker") or _run(["docker", "info", "--format", "{{.ID}}"]).returncode:
            raise LabError("no Docker daemon answers")
        self.scanner, self.image_prefix, self.name_prefix, self.jobs, self.max_load = scanner, image_prefix, name_prefix, jobs, max_load
        self.images = images or {}
        self.fixtures = {f["name"]: f for f in yaml.safe_load((REPO / "lab/fixtures/fixtures.yaml").read_text(encoding="utf-8"))["fixtures"]} | own_images()
        self.count, self.lock = 0, threading.Lock()
        self.kept: Path | None = None  # a directory for finished machines, so that an interruption costs one of them
        self.inside: dict[str, tuple[str, str]] = {}  # image to its packages and the version of its program
        self.waited, self.patience, self.busy = 0.0, patience, False

    def tag(self, name: str) -> str:
        """The image of a fixture, or the one that was made for this flaw (on_demand.py)."""
        return self.images.get(name) or f"{self.image_prefix}/{name}:lab"

    def image(self, kit: Kit) -> str:
        return self.tag(kit.image)

    def has(self, kit: Kit) -> bool:
        return _run(["docker", "image", "inspect", self.image(kit)]).returncode == 0

    def there(self, name: str) -> bool:
        return _run(["docker", "image", "inspect", self.tag(name)]).returncode == 0

    def suits(self, kit: Kit, rows: list[dict[str, Any]], carriers: list[str]) -> bool:
        """Whether the image has a build that the rows call affected. It is looked into once."""
        from . import packages

        image = self.image(kit)
        if image not in self.inside:
            script = f"{packages.LIST[kit.manager]}\necho '{CUT}'\n{_version(kit)}\n"
            done = _run(["docker", "run", "--rm", "-i", "--network", "none", "--name", f"{self.name_prefix}-{os.getpid()}-look-{len(self.inside)}", "--entrypoint", "sh", image], stdin=script)
            shown, _, version = done.stdout.partition(CUT)
            found = re.search(r"[0-9]+(?:\.[0-9]+)+", version)
            self.inside[image] = (shown, found.group(0) if found else "0")
        return packages.affected(kit, rows, packages.names_of(kit, rows, carriers), *self.inside[image])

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
        started = time.monotonic()
        known = {id(c): self._kept(kit, base, c, detections) for c in cases}
        if all(known.values()):
            return [known[id(c)] for c in cases]  # type: ignore[misc]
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
                why = "the container did not start: " + up.stderr.strip()[-200:]
                return [{p.stem: Outcome(c, False, None, [], why_not=why, seconds=0.0) for p in detections} for c in cases]
            if kit.init == "systemd":
                self._shell(name, "for n in $(seq 1 40); do case $(systemctl is-system-running 2>/dev/null) in running|degraded) break;; esac; sleep 0.5; done")
            elif kit.init == "openrc":
                self._shell(name, "for n in $(seq 1 40); do test -e /run/openrc/started/sshd && break; sleep 0.5; done")
            out = []
            for case in cases:
                done = known[id(case)] or self._case(name, kit, base, case, detections, shared, started)
                self._keep(kit, base, case, detections, done)
                out.append(done)
                started = time.monotonic()
            return out
        finally:
            _run(["docker", "rm", "-f", "-v", name])

    def _key(self, kit: Kit, base: str, case: Case, detections: list[Path]) -> Path | None:
        """The file for a machine: the same shell on the same image, the same checks and the same scanner give the same result."""
        if self.kept is None:
            return None
        parts = [CODE, self.image(kit), kit.init, base, case.id, case.make, case.look, case.up, " ".join([*case.docker, *kit.docker]), case.account, " ".join(case.views), case.wants, case.truth or "",
                 case.program_of, self.scanner.version(), *[f"{p.stem} {_decides(p)}" for p in detections]]
        return self.kept / f"{sha256_hex(chr(0).join(parts).encode())[:32]}.json"

    def _kept(self, kit: Kit, base: str, case: Case, detections: list[Path]) -> dict[str, Outcome] | None:
        path = self._key(kit, base, case, detections)
        if path is None or not path.is_file():
            return None
        return {cve: Outcome(case, **entry) for cve, entry in json.loads(path.read_text(encoding="utf-8")).items()}

    def _keep(self, kit: Kit, base: str, case: Case, detections: list[Path], done: dict[str, Outcome]) -> None:
        """Keeps what the machine said. A machine that was not reached because of the lab itself is tried again next time."""
        path = self._key(kit, base, case, detections)
        if path is None or any(o.why_not and o.why_not.startswith(BUSY) for o in done.values()):
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        fields = ("reached", "truth", "proof", "answers", "missing", "marker", "why_not", "refused", "harmless", "seconds")
        path.write_text(json.dumps({cve: {f: getattr(o, f) for f in fields} for cve, o in done.items()}), encoding="utf-8")

    def _case(self, name: str, kit: Kit, base: str, case: Case, detections: list[Path], shared: Path, started: float) -> dict[str, Outcome]:
        proof: list[dict[str, Any]] = []

        def failed(why: str, *, refused: bool = False, harmless: bool = False) -> dict[str, Outcome]:
            seconds = time.monotonic() - started
            return {p.stem: Outcome(case, False, None, proof, why_not=why[:300], refused=refused, harmless=harmless, seconds=seconds) for p in detections}

        steps = [f"umask 022\n{base}\n{case.make}", case.look, _version(kit), case.up]
        script = one_script(steps)
        done = _run(["docker", "exec", "-i", name, "sh"], stdin=script, timeout=BUILD)
        if done.returncode == 124 and done.stderr == "timeout":
            return failed(f"{BUSY} the state was not built in {BUILD} seconds")
        parts = answers(done.stdout)
        if len(parts) < len(steps):
            return failed(f"the state could not be made: {done.stderr.strip()[-200:] or 'the shell ended early'}")
        shown, alive = parts[1][0].strip("\n") + "\n", parts[3][1]
        found = re.search(r"[0-9]+(?:\.[0-9]+)+", parts[2][0])
        if case.holds is not None:
            why = case.holds(shown, found.group(0) if found else "0")
            proof.append({"command": case.look[:480], "output": _clean(shown)[:1500], "as_wanted": why is None})
            proof.append({"command": case.up[:480], "output": f"status {alive}", "as_wanted": alive == 0})
            if why or alive:
                return failed(why or "the process or the program file is not in this state")
            return self._ask(name, case, detections, shared, proof, case.truth or "exposed", started)
        if "#refused" in shown or not shown.strip() and not self._empty_is_an_answer(kit):
            proof.append({"command": case.look[:480], "output": "", "as_wanted": False})
            return failed("the program refuses the text or has no such setting", refused=True)
        means = kit.material.means(kit.settings(shown), found.group(0) if found else "0", kit.scheme) if shown.strip() or self._empty_is_an_answer(kit) else "unknown"
        proof.append({"command": case.look[:480], "output": _clean(shown)[:1500], "as_wanted": means == case.wants or not case.wants and means != "unknown"})
        proof.append({"command": case.up[:480], "output": f"status {alive}", "as_wanted": alive == 0})
        if case.wants and means != case.wants:
            return failed(f"the program's own test calls this machine {means}, so the case proves nothing", harmless=case.wants == "open" and means == "safe")
        if alive:
            return failed("the program does not run and does not start on its own in this state")
        if not case.wants and means == "unknown":
            # Nobody has said whether this value opens the flaw. What the check says about such a machine is kept all the same.
            out = self._ask(name, case, detections, shared, proof, "", started)
            for one in out.values():
                one.reached, one.truth, one.why_not = False, None, one.why_not or NOBODY_KNOWS
            return out
        return self._ask(name, case, detections, shared, proof, case.truth or ("exposed" if means == "open" else "not_exposed"), started)

    def _ask(self, name: str, case: Case, detections: list[Path], shared: Path, proof: list[dict[str, Any]], truth: str, started: float) -> dict[str, Outcome]:
        out = {}
        for path in detections:
            one = Outcome(case, True, truth, proof)
            try:
                facts = {view: self._facts(name, path, view, case.account, shared) for view in case.views}
            except LabError as exc:  # one scan that did not end costs one case and not the run
                out[path.stem] = Outcome(case, False, None, proof, why_not=f"{BUSY} {exc}"[:300], seconds=time.monotonic() - started)
                continue
            for view, (verdict, text) in zip(facts, self._verdicts(path, list(facts.values()))):
                one.answers[view] = verdict
                one.missing[view] = sorted({u["path"] for u in facts[view].get("unknown") or []})[:64]
                one.marker |= MARKER in text or MARKER in json.dumps(facts[view].get("instances") or {})
            one.seconds = time.monotonic() - started
            out[path.stem] = one
        return out

    @staticmethod
    def _empty_is_an_answer(kit: Kit) -> bool:
        # A test that prints nothing has refused the text, except for a program that prints only what is there.
        return kit.program in ("nginx", "miniserv", "squid", "httpd", "mongod")

    def _shell(self, name: str, script: str) -> subprocess.CompletedProcess[str]:
        return _run(["docker", "exec", "-i", name, "sh"], stdin=PRELUDE + script)

    def _facts(self, name: str, detection: Path, view: str, account: str, shared: Path) -> dict[str, Any]:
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


def _version(kit: Kit) -> str:
    return VERSION_OF.get(kit.program, "true").replace("%B", kit.binary)


def _clean(text: str) -> str:
    return re.sub(r"[^\x20-\x7e\n\t]", "?", text).strip()
