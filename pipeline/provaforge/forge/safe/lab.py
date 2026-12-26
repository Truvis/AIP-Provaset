"""Real services for a harmless test: flawed ones, repaired ones and others that look alike.

Every machine is a container on a network without a way out. Before the question the
program's own commands say what is true on it. Then the real scanner asks from
outside, and the machine is compared with itself: its processes, its files, its open
connections. What was started here is removed here, by its own name and nothing else.

Programs come from the archive of their project, with the hash that stands in
recipes.yaml. No exploit and no code of a repository about flaws is ever in a machine.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ...util import PipelineError, info, write_bytes_atomic, write_json
from ..back.scanner import REPO
from ..front.compare import _line

HERE = Path(__file__).resolve().parent
PREFIX = "provaset-fr-st"  # other work on this machine has names of its own
NETWORK = f"{PREFIX}-net"
SUBNET = "10.99.77.0/24"
LABEL = "provaset.safe-test=1"
READY_S = 240
SETTLE_S = 3
QUIET_TRIES = 40
REST_TRIES = 50  # 150 seconds. Postfix keeps a worker for 100 after any client
ESTABLISHED, LISTENS = "01", "0A"  # as /proc/net/tcp writes them
MAX_PROGRAM_BYTES = 400 * 1024 * 1024


class LabError(PipelineError):
    """A machine could not be built or asked."""


@lru_cache(maxsize=1)
def recipes() -> dict[str, Any]:
    return yaml.safe_load((HERE / "recipes.yaml").read_text(encoding="utf-8"))


def _docker(*args: str, check: bool = True, timeout: int = 300) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, errors="replace", timeout=timeout)
    if check and done.returncode:
        raise LabError(f"docker {args[0]}: {(done.stderr or done.stdout).strip()[:400]}")
    return done.stdout


# --- programs ---------------------------------------------------------------------


def _fetch(name: str, entry: dict[str, str], folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / entry["url"].rsplit("/", 1)[-1]
    if not path.is_file():
        info(f"{name}: {entry['url']}")
        with urllib.request.urlopen(entry["url"], timeout=120) as got:  # noqa: S310  the addresses stand in recipes.yaml
            data = got.read(MAX_PROGRAM_BYTES + 1)
        if len(data) > MAX_PROGRAM_BYTES:
            raise LabError(f"{name}: larger than a program of this lab is")
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:  # it is not even stored, and the next run asks again
            raise LabError(f"{entry['url']} does not give the file that recipes.yaml names")
        write_bytes_atomic(path, data)
    if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
        raise LabError(f"{path} is not the file that recipes.yaml names")
    return path


def program(name: str, folder: Path) -> Path:
    """The archive of a program, fetched once from its project and held against its hash. Returns the unpacked directory."""
    entry = recipes()["programs"][name]
    if "files" in entry:  # several packages that are installed together
        for part in entry["files"]:
            _fetch(name, part, folder / name)
        return folder / name
    path = _fetch(name, entry, folder)
    if path.suffix == ".deb":
        return path
    if entry.get("file"):
        path.chmod(0o755)
        return path
    out = folder / name
    if not out.is_dir():
        with tarfile.open(path) as archive, tempfile.TemporaryDirectory(dir=folder, prefix=f"{name}-") as part:
            wanted = [m for m in archive.getmembers() if not entry.get("only") or re.search(entry["only"], m.name)]
            archive.extractall(Path(part) / "whole", members=wanted, filter="data")
            (Path(part) / "whole").rename(out)  # one that was interrupted is no program
    return out


def image(name: str) -> None:
    """Builds an image of the list when it is missing. Every other one has to be there or comes from its publisher."""
    if _docker("images", "-q", name).strip():
        return
    entry = recipes()["images"].get(name)
    if not entry:
        _docker("pull", "-q", name, timeout=1800)
        return
    info(f"building {name}")
    args = ["build", "-q", "-t", name, "-f", str(REPO / entry["dockerfile"])]
    proxy, ca = os.environ.get("HTTPS_PROXY", ""), os.environ.get("LAB_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE", "")
    if proxy:
        args += ["--network", "host", "--build-arg", f"HTTPS_PROXY={proxy}"]
        if ca:
            args += ["--secret", f"id=lab_ca,src={ca}"]
    for key, value in entry.get("args", {}).items():
        args += ["--build-arg", f"{key}={value}"]
    _docker(*args, str(REPO / "lab/fixtures"), timeout=1800)


# --- one machine ------------------------------------------------------------------


class Machine:
    def __init__(self, cve: str, spec: dict[str, Any], programs: Path) -> None:
        self.spec, self.name = spec, f"{PREFIX}-{cve[4:].lower()}-{spec['name']}"
        self.programs = programs.resolve()  # Docker takes "work/programs" for the name of a volume
        self.restless: set[str] = set()

    def __enter__(self) -> "Machine":
        _docker("rm", "-f", self.name, check=False)
        args = ["create", "--name", self.name, "--label", LABEL, "--network", NETWORK, "--hostname", "machine", "--memory", "1500m", "--cpus", "2", "--pids-limit", "600"]
        for name in self.spec.get("programs", []):
            path = program(name, self.programs)
            args += ["--volume", f"{path}:/programs/{path.name if path.is_file() else name}:ro"]
        run = self.spec.get("run")
        if run:
            args += ["--entrypoint", "sh"]
        _docker(*args, self.spec["image"], *(["-c", run] if run else []))
        try:
            with tempfile.TemporaryDirectory() as folder:
                for number, (path, text) in enumerate(self.spec.get("files", {}).items()):
                    local = Path(folder) / str(number)
                    local.write_text(text, encoding="utf-8")
                    local.chmod(0o644)
                    _docker("cp", str(local), f"{self.name}:{path}")
            _docker("start", self.name)
            self._wait()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_: Any) -> None:
        _docker("rm", "-f", "-v", self.name, check=False)

    def shell(self, command: str) -> str:
        return _docker("exec", self.name, "sh", "-c", command, check=False)

    def sockets(self, state: str, port: int) -> list[str]:
        """The other ends of the connections of a port, from the table of the kernel. Old and small systems have no other tool."""
        out = []
        for line in self.shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null").splitlines():
            row = line.split()
            if len(row) > 3 and row[3] == state and row[1].endswith(f":{port:04X}"):
                out.append(row[2])
        return sorted(out)

    def _wait(self) -> None:
        port = self.spec["port"]
        for _ in range(READY_S):
            state = _docker("inspect", "-f", "{{.State.Running}}", self.name).strip()
            if state != "true":
                raise LabError(f"{self.name} has ended: {_docker('logs', '--tail', '5', self.name, check=False)[-300:]}")
            if self.sockets(LISTENS, port):
                time.sleep(self.spec.get("settle_s", SETTLE_S))
                return
            time.sleep(1)
        raise LabError(f"{self.name}: nothing listens on {port} after {READY_S} s")

    def address(self) -> str:
        return json.loads(_docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", self.name))[NETWORK]["IPAddress"]

    def true_as_built(self) -> tuple[bool, list[dict[str, str]]]:
        """What the program's own commands say, against what the state wants."""
        out, good = [], True
        for test in self.spec["truth"]:
            said = _line(self.shell(test["command"]))
            good &= bool(re.search(test["says"], said))
            out.append({"command": test["command"][:300], "said": said[:300]})
        return good, out

    def look(self) -> dict[str, Any]:
        """What must be the same after the question."""
        rows = _docker("top", self.name, "-eo", "pid,lstart,args").splitlines()[1:]
        return {
            "started": _docker("inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", self.name).strip(),
            "processes": sorted(" ".join(row.split())[:200] for row in rows),
            "files": sorted(_docker("diff", self.name).splitlines()),
            "connections": self.sockets(ESTABLISHED, self.spec["port"]),
        }

    def quiet(self) -> dict[str, Any]:
        """The first look after which nothing moves any more. A program that is still starting writes files of its own.

        Some programs end and start workers by themselves. idle_s of the recipe is how long the machine is watched
        without a question. A worker that comes or goes in that time does so afterwards too, and is no trace. Every
        other process is, above all the one that serves: what was there from the first look to the last is never
        excused, and neither is another one with the same command.
        """
        first = before = self.look()
        until = time.monotonic() + self.spec.get("idle_s", 0)
        while time.monotonic() < until:
            time.sleep(SETTLE_S)
            now = self.look()
            self.restless |= {_command(p) for p in set(now["processes"]) ^ set(before["processes"])}
            before = now
        self.restless -= {_command(p) for p in set(first["processes"]) & set(before["processes"])}
        for _ in range(QUIET_TRIES):
            time.sleep(SETTLE_S)
            now = self.look()
            if not changes(before, now, [], self.restless) and before["connections"] == now["connections"]:
                return now
            before = now
        raise LabError(f"{self.name} does not come to rest, so nobody can say what a question changes")

    def rests(self, before: dict[str, Any], own_log: list[str]) -> list[str]:
        """What stays another way after the question. A program may start a worker for any client. It has to end by itself, or it is a trace."""
        left: list[str] = []
        for _ in range(REST_TRIES):
            time.sleep(SETTLE_S)
            left = changes(before, self.look(), own_log, self.restless)
            if not left:
                break
        return left

    def log(self) -> list[str]:
        done = subprocess.run(["docker", "logs", self.name], capture_output=True, text=True, errors="replace", timeout=60)
        return (done.stdout + done.stderr).splitlines()


def _command(process: str) -> str:
    """A process without its number and the time of its start: "1234 Sat Dec 26 04:17:30 2026 pickup -l" is "pickup -l"."""
    return " ".join(process.split()[6:])


def changes(before: dict[str, Any], after: dict[str, Any], own_log: list[str], restless: set[str] = frozenset()) -> list[str]:  # type: ignore[assignment]
    """What is another way afterwards. A line in the log of the service is what every client leaves, and restless holds the workers that the program replaces by itself."""
    out = []
    if before["started"] != after["started"]:
        out.append("the machine was started again")
    out += [f"a process ended: {p}" for p in before["processes"] if p not in after["processes"] and _command(p) not in restless]
    out += [f"a process is new: {p}" for p in after["processes"] if p not in before["processes"] and _command(p) not in restless]
    out += [f"a file changed: {f}" for f in after["files"] if f not in before["files"] and not any(re.search(p, f.split(" ", 1)[-1]) for p in own_log)]
    out += [f"a connection is still open: {c}" for c in after["connections"]]
    return [_line(c) for c in out][:12]


# --- the question -----------------------------------------------------------------


def _network() -> None:
    """A network without a route. No machine can reach another network or a name server. The host has an address in it, so
    a machine could reach a service of the host that listens on every address (tried on 2026-12-26, docs/SAFE_TESTS.md 8)."""
    found = _docker("network", "ls", "--filter", f"name=^{NETWORK}$", "--format", "{{.Name}}").split()
    if not found:
        _docker("network", "create", "--internal", "--subnet", SUBNET, "--label", LABEL, NETWORK)
    if _docker("network", "inspect", "-f", "{{.Internal}}", NETWORK).strip() != "true":
        raise LabError(f"the network {NETWORK} has a route to the outside and is not used")


RULES = f"""format: provaset-control/1
networks: [{{name: lab, ranges: [{SUBNET}]}}]
policies: [{{name: Lab, applies_to: [{{network: lab}}], settings: {{care.level: normal, ask.safe_tests: on}}}}]
"""


def ask(scanner: str, content: Path, target: str) -> dict[str, Any]:
    """One scan by the real scanner. Returns the target of the report."""
    rules = content / "rules.yaml"
    rules.write_text(RULES, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    done = subprocess.run([scanner, "scan", "--content", str(content), "--allow-unsigned", "--rules", str(rules), "--target", target], capture_output=True, text=True, timeout=180, env=env)
    if done.returncode not in (0, 1, 2) or not done.stdout.strip():
        raise LabError(f"the scanner failed: {done.stderr.strip()[-400:]}")
    return json.loads(done.stdout)["targets"][0]


def run(cve: str, detection: dict[str, Any], scanner: str, *, programs: Path, only: str | None = None) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Every machine of the recipe: what is true, what the test says, what has changed. And the states that nobody can build, with the reason."""
    recipe = recipes()["flaws"].get(cve)
    if recipe is None:
        raise LabError(f"safe/recipes.yaml has no machines for {cve}")
    _network()
    out = []

    def ended(*_: Any) -> None:  # an ordinary "kill" or a closed terminal takes its machine and its network away too
        raise SystemExit(f"{cve}: the lab was ended from outside")

    handlers = {number: signal.signal(number, ended) for number in (signal.SIGTERM, signal.SIGHUP)} if threading.current_thread() is threading.main_thread() else {}
    try:
        with tempfile.TemporaryDirectory(prefix="provaset-safe-") as folder:
            content = Path(folder)
            (content / "detections").mkdir()
            write_json(content / "detections" / f"{cve}.json", detection)
            for spec in recipe["machines"]:
                if only and only != spec["name"]:
                    continue
                spec = {"port": recipe["port"], "service": recipe["service"], **spec}
                image(spec["image"])
                info(f"{cve}: {spec['name']}")
                with Machine(cve, spec, programs) as machine:
                    good, truth = machine.true_as_built()
                    before = machine.quiet()
                    lines = len(machine.log())
                    began = time.monotonic()
                    target = ask(scanner, content, f"outside:{machine.address()}:{spec['port']}/{spec['service']}")
                    took = time.monotonic() - began
                    left = machine.rests(before, recipe.get("own_log", []))
                    said = machine.log()[lines:]
                tests = target.get("safe_tests") or [{"outcome": "no_answer", "reason": target.get("error") or "the scanner says nothing", "answers": []}]
                finding = next((f for f in target["findings"] if f["id"] == cve), None)
                out.append({
                    "state": spec["state"], "machine": spec["name"], "what": spec["what"], "truth": truth, "true_as_built": good,
                    "outcome": tests[0]["outcome"], "reason": _line(tests[0]["reason"] or "none"), "verdict": finding["verdict"] if finding else None,
                    "answers": [{"path": a["path"][:200], "value": _line(json.dumps(a["value"]))} for a in tests[0]["answers"]][:12],
                    "changes": left, "log_lines": len(said), "log": [_line(line) for line in said if line.strip()][-3:], "seconds": round(took, 1)})
    finally:
        _docker("network", "rm", NETWORK, check=False)
        for number, old in handlers.items():
            signal.signal(number, old)
    return out, dict(recipe.get("cannot_build", {}))
