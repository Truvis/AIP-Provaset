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

from ...util import PipelineError
from .attacks import Case
from .kits import Kit
from .scanner import REPO, Scanner

MARKER = "lab-marker"
SHARED = 12  # cases that share a container when they only change the text of the main file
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
    seconds: float = 0.0


def _run(argv: list[str], stdin: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", "timeout")


class Lab:
    """image_prefix is the one with which lab/e2e.py built the images of the fixtures."""

    def __init__(self, scanner: Scanner, *, image_prefix: str = "provaset-forge-lab", name_prefix: str = "provaset-forge", jobs: int = 2, max_load: float = 12.0,
                 patience: float = 60.0, images: dict[str, str] | None = None) -> None:
        if not shutil.which("docker") or _run(["docker", "info", "--format", "{{.ID}}"]).returncode:
            raise LabError("no Docker daemon answers")
        self.scanner, self.image_prefix, self.name_prefix, self.jobs, self.max_load = scanner, image_prefix, name_prefix, jobs, max_load
        self.images = images or {}
        self.fixtures = {f["name"]: f for f in yaml.safe_load((REPO / "lab/fixtures/fixtures.yaml").read_text(encoding="utf-8"))["fixtures"]}
        self.count, self.lock = 0, threading.Lock()
        self.waited, self.patience, self.busy = 0.0, patience, False

    def image(self, kit: Kit) -> str:
        return self.images.get(kit.image) or f"{self.image_prefix}/{kit.image}:lab"

    def has(self, kit: Kit) -> bool:
        return _run(["docker", "image", "inspect", self.image(kit)]).returncode == 0

    def build(self, names: list[str]) -> None:
        """Builds the images of fixtures with lab/e2e.py, which also proves that each fixture is in its state."""
        with tempfile.TemporaryDirectory(prefix="provaset-forge-lab-") as out:
            done = subprocess.run(["python3", str(REPO / "lab/e2e.py"), "--dry-run", "--modes", "docker", "--jobs", "1", "--image-prefix", self.image_prefix, "--name-prefix",
                                   f"{self.name_prefix}-lab", "--out", out, "--fixtures", ",".join(names)], capture_output=True, text=True, check=False)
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
        with tempfile.TemporaryDirectory(prefix="provaset-forge-scan-") as tmp:
            shared = Path(tmp)
            shared.chmod(0o755)
            shutil.copy2(self.scanner.binary, shared / "provaset")
            (shared / "provaset").chmod(0o755)
            for path in detections:
                shutil.copy2(path, shared / path.name)
                (shared / path.name).chmod(0o644)
            groups = [[c] for c in cases if not c.light]
            light = [c for c in cases if c.light]
            groups += [light[i:i + SHARED] for i in range(0, len(light), SHARED)]
            with ThreadPoolExecutor(1 if self.busy else self.jobs) as pool:
                rows = [row for group in pool.map(lambda g: self._machine(kit, base, g, detections, shared), groups) for row in group]
        order = {id(case): n for n, case in enumerate(cases)}
        rows.sort(key=lambda row: order[id(next(iter(row.values())).case)])
        return {path.stem: [row[path.stem] for row in rows] for path in detections}

    def _machine(self, kit: Kit, base: str, cases: list[Case], detections: list[Path], shared: Path) -> list[dict[str, Outcome]]:
        """One container for one case, or for several that only change the text of the main file. Each starts from the safe machine again."""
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
        command = ["3000"] if "--entrypoint" in kit.docker else []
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
                out.append(self._case(name, kit, base, case, detections, shared, started))
                started = time.monotonic()
            return out
        finally:
            _run(["docker", "rm", "-f", "-v", name])

    def _case(self, name: str, kit: Kit, base: str, case: Case, detections: list[Path], shared: Path, started: float) -> dict[str, Outcome]:
        proof: list[dict[str, Any]] = []

        def failed(why: str) -> dict[str, Outcome]:
            seconds = time.monotonic() - started
            return {p.stem: Outcome(case, False, None, proof, why_not=why[:300], seconds=seconds) for p in detections}

        made = self._shell(name, f"umask 022\n{base}\n{case.make}")
        if made.returncode in (124, 126, 127):
            return failed(f"the state could not be made: {(made.stdout + made.stderr).strip()[-200:]}")
        self._shell(name, "sleep 0.5")
        shown = self._shell(name, case.look)
        version = self._version(name, kit)
        means = kit.material.means(kit.settings(shown.stdout), version, _scheme(kit)) if shown.stdout.strip() or self._empty_is_an_answer(kit) else "unknown"
        alive = self._shell(name, case.up)
        proof.append({"command": case.look[:480], "output": _clean(shown.stdout)[:1500], "as_wanted": means == case.wants or not case.wants and means != "unknown"})
        proof.append({"command": case.up[:480], "output": f"status {alive.returncode}", "as_wanted": alive.returncode == 0})
        if case.wants and means != case.wants:
            return failed(f"the program's own test calls this machine {means}, so the case proves nothing")
        if not case.wants and means == "unknown":
            return failed("the program's own test does not say what holds")
        if alive.returncode:
            return failed("the program does not run and does not start on its own in this state")
        truth = case.truth or ("exposed" if means == "open" else "not_exposed")
        out = {}
        for path in detections:
            one = Outcome(case, True, truth, proof)
            for view in case.views:
                one.answers[view], one.missing[view], marker = self._ask(name, path, view, case.account, shared)
                one.marker |= marker
            one.seconds = time.monotonic() - started
            out[path.stem] = one
        return out

    @staticmethod
    def _empty_is_an_answer(kit: Kit) -> bool:
        # A test that prints nothing has refused the text, except for a program that prints only what is there.
        return kit.program in ("nginx", "miniserv")

    def _shell(self, name: str, script: str) -> subprocess.CompletedProcess[str]:
        return _run(["docker", "exec", "-i", name, "sh"], stdin=PRELUDE + script)

    def _version(self, name: str, kit: Kit) -> str:
        commands = {"smbd": "smbd -V", "samba": "samba -V", "nginx": "nginx -v 2>&1", "sshd": "sshd -V 2>&1 || ssh -V 2>&1", "miniserv": "cat /usr/libexec/webmin/version"}
        found = re.search(r"[0-9]+(?:\.[0-9]+)+", self._shell(name, commands.get(kit.program, "true")).stdout)
        return found.group(0) if found else "0"

    def _ask(self, name: str, detection: Path, view: str, account: str, shared: Path) -> tuple[str, list[str], bool]:
        if view == "offline":
            full = _run(["docker", "inspect", "-f", "{{.Id}}", name]).stdout.strip()
            root = ROOTFS / full
            if not root.is_dir():
                raise LabError(f"{root} is not there: this storage driver keeps the file systems elsewhere")
            done = _run([str(self.scanner.binary), "facts", "--target", f"rootfs:{root}", "--for", str(detection)])
        else:
            user = ["--user", account] if view == "live_user" else []
            done = _run(["docker", "exec", *user, name, "/lab-scan/provaset", "facts", "--target", "local:", "--for", f"/lab-scan/{detection.name}"])
        try:
            facts = json.loads(done.stdout)
        except ValueError:
            raise LabError(f"facts: {done.stderr.strip()[:300]}") from None
        verdict, text = self._eval(detection, facts)
        unknown = sorted({u["path"] for u in facts.get("unknown") or []})[:64]
        return verdict, unknown, MARKER in text

    def _eval(self, detection: Path, facts: dict[str, Any]) -> tuple[str, str]:
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as f:
            json.dump(facts, f)
            f.flush()
            done = _run([str(self.scanner.binary), "eval", "--detection", str(detection), "--facts", f.name])
        try:
            return json.loads(done.stdout)["verdict"], done.stdout
        except (ValueError, KeyError):
            raise LabError(f"eval: {done.stderr.strip()[:300]}") from None


def _scheme(kit: Kit) -> str:
    return "apk" if kit.init == "openrc" else "rpm" if "rhel" in kit.image or kit.image.startswith(("el", "webmin")) else "deb"


def _clean(text: str) -> str:
    return re.sub(r"[^\x20-\x7e\n\t]", "?", text).strip()
