"""Goes through the matrix in small groups: make, start, prove, snapshot, scan, compare, remove.

What is true is written down before the first machine starts, with its hash.
Results are stored after each group, so a run that was interrupted goes on.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Any

import judge
import table
from archive import ArchiveError
from incus import PATIENCE, IncusError
from machines import NET, Maker, NotReached, host_keys, log, name_of

KEEP_FREE = 900  # MB that stay free for the lab machine itself, its scanner and the disk cache
SCANNER = 320  # MB of one scan with version rows, measured. Without rows it is less
AROUND = 20  # MB that a machine costs outside of itself: the supervisor of Incus (13 measured) and the kernel (about 5)
FIRST, LAST = 11, 250  # last number of an address
VIEWS = {"user": "provaset", "root": "root"}
MARK = "/run/lab-mark"
# Places where a scan must never change anything. A login leaves traces in /var/log, and a service writes its own data.
HOLY = "/etc /usr /opt /home /root /boot /srv /var/spool/cron /var/www"


# What a login leaves behind, whoever logs in. Ubuntu notes for an administrator that a notice was shown once.
TRACES = {"/root", "/root/.cache", "/root/.cache/motd.legal-displayed"}


def expectations(machines: list[table.Machine]) -> dict[str, Any]:
    return {m.id: {"system": m.build.base["title"], "service": m.build.service["title"], "version": m.build.version, "setting": m.setting["says"], "source": m.build.row["source"],
                   "true": {cve: {"is": t.word, "why": t.why} for cve, t in sorted(m.truths.items())}} for m in machines}


def digest(document: Any) -> str:
    return hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()


def available_mb() -> int:
    found = re.search(r"^MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(encoding="utf-8"), re.MULTILINE)
    return int(found.group(1)) // 1024 if found else 0


def groups(machines: list[table.Machine], budget: int, most: int) -> list[list[table.Machine]]:
    """In the order of the table, because the machines of one row share their disk. A machine that is larger than the budget goes alone."""
    out: list[list[table.Machine]] = []
    used = 0
    for one in machines:
        cost = one.memory + AROUND
        if not out or used + cost > budget or len(out[-1]) >= most:
            out.append([])
            used = 0
        out[-1].append(one)
        used += cost
    return out


class Run:
    def __init__(self, maker: Maker, scanner: Path, content: Path, key: Path, out: Path, *, jobs: int = 2, most: int = 10, budget: int | None = None, keep_wrong: bool = False,
                 keep_builds: bool = False, views: list[str] | None = None) -> None:
        self.maker, self.incus, self.scanner, self.key, self.out = maker, maker.incus, scanner, key, out
        self.content = judge.Content(content)
        self.jobs, self.most, self.keep_wrong, self.keep_builds = jobs, most, keep_wrong, keep_builds
        self.budget = budget if budget is not None else available_mb() - KEEP_FREE - jobs * SCANNER
        self.views = {name: VIEWS[name] for name in views or VIEWS}
        self.results: dict[str, Any] = {}
        self.scans: set[subprocess.Popen[str]] = set()

    def go(self, machines: list[table.Machine]) -> dict[str, Any]:
        self.out.mkdir(parents=True, exist_ok=True)
        expected = expectations(machines)
        self._write("expectations.json", {"written_at": _now(), "sha256": digest(expected), "machines": expected})
        head = {"scanner": self._version(), "content": self._content_name(), "views": sorted(self.views), "expectations_sha256": digest(expected)}
        earlier = self._read("results.json")
        # An answer counts again only for the same scanner, the same content and the same truth.
        old = earlier.get("machines", {}) if all(earlier.get(k) == head[k] for k in ("scanner", "content", "views")) else {}
        self.results = {"version": 1, "started_at": _now(), **head, "machines": {m.id: old[m.id] for m in machines if m.id in old and old[m.id].get("state") == "scanned"
                                                                               and old[m.id].get("expected_sha256") == digest(expected[m.id])}}
        todo = [m for m in machines if m.id not in self.results["machines"]]
        if len(todo) < len(machines):
            log(f"{len(machines) - len(todo)} machines have their answer from an earlier run")
        planned = groups(todo, max(self.budget, 1), self.most)
        log(f"{len(todo)} machines in {len(planned)} groups, at most {self.budget} MB and {self.most} machines at the same time")
        for number, group in enumerate(planned, 1):
            log(f"group {number} of {len(planned)}: {', '.join(m.id for m in group)}")
            self._group(group)
            left = {m.build.id for later in planned[number:] for m in later}
            for build in {m.build.id for m in group} - left:
                if not self.keep_builds:
                    self.incus.delete(f"build-{build.replace('.', '-')}")
        if digest(self._read("expectations.json").get("machines")) != head["expectations_sha256"]:
            raise NotReached("expectations.json was changed while the lab ran. The results do not count")
        self.results["ended_at"] = _now()
        self._store()
        return self.results

    # ---- one group -------------------------------------------------------------

    def _group(self, group: list[table.Machine]) -> None:
        ready: list[tuple[table.Machine, str, list[dict[str, Any]]]] = []
        try:
            for number, machine in enumerate(group):
                address, started = f"{NET}.{FIRST + number}", time.monotonic()
                try:
                    proof = self.maker.machine(machine, address)
                except (NotReached, IncusError, ArchiveError) as exc:
                    log(f"  {machine.id}: not in its state. {str(exc)[:300]}")
                    self._put(machine, {"state": "not reached", "why": str(exc)[:800]})
                    self.incus.delete(name_of(machine))
                    continue
                if not ready:
                    self.maker.sealed(name_of(machine), address)
                log(f"  {machine.id}: ready after {time.monotonic() - started:.0f} s")
                ready.append((machine, address, proof))
            with ThreadPoolExecutor(self.jobs) as pool:
                try:
                    for machine, entry in pool.map(lambda one: (one[0], self._answer(*one)), ready):
                        self._put(machine, entry)
                except BaseException:
                    pool.shutdown(wait=False, cancel_futures=True)  # who stops the lab waits for no scan
                    for scan in list(self.scans):
                        scan.kill()
                    raise
        finally:
            for machine in group:
                entry = self.results["machines"].get(machine.id) or {}
                wrong = any(a["verdict"] == judge.DANGEROUS for view in (entry.get("views") or {}).values() for a in view.get("answers") or [])
                if self.keep_wrong and wrong:
                    self.incus.mark(name_of(machine), "kept")
                    self.incus.stop(name_of(machine))
                    log(f"  {machine.id} is kept, stopped, with the snapshot \"proven\"")
                else:
                    self.incus.delete(name_of(machine))
            self._store()

    def _answer(self, machine: table.Machine, address: str, proof: list[dict[str, Any]]) -> dict[str, Any]:
        """A machine that falls over while it is asked is a result, and the others go on."""
        try:
            return self._ask(machine, address, proof)
        except IncusError as exc:
            log(f"  {machine.id}: was lost while it was scanned. {str(exc)[:200]}")
            return {"state": "lost", "why": f"The machine did not answer any more while it was scanned. {str(exc)[:600]}", "proof": proof}

    def _ask(self, machine: table.Machine, address: str, proof: list[dict[str, Any]]) -> dict[str, Any]:
        """Scans one machine in every view and looks whether it is unharmed."""
        own = name_of(machine)
        entry: dict[str, Any] = {"state": "scanned", "address": address, "proof": proof, "memory_mb": self.incus.memory(own), "views": {}}
        known = self.out / "known_hosts" / own
        known.parent.mkdir(exist_ok=True)
        known.write_text(host_keys(self.incus, own, address), encoding="utf-8")
        before = self._pulse(machine)
        self.incus.shell(own, f"touch {MARK}; sleep 1")
        for view, account in self.views.items():
            started = time.monotonic()
            report, problem = self._scan(f"ssh://{account}@{address}", known, own, view)
            answers, extra, why = judge.compare(machine, report, self.content) if report is not None else ([], {}, problem)
            entry["views"][view] = {"seconds": round(time.monotonic() - started, 1), "answers": [asdict(a) for a in answers], "not_foreseen": extra,
                                   "from_rows_not_judged": len(judge.from_rows(report or {}) - set(machine.truths)), **({"error": why} if why else {})}
        entry["harm"] = self._harm(machine, before)
        said = sorted({a["verdict"] for v in entry["views"].values() for a in v["answers"]} | {"error" for v in entry["views"].values() if v.get("error")})
        log(f"  {machine.id}: {', '.join(said) or 'no answer'}{'  HARM: ' + '; '.join(entry['harm']) if entry['harm'] else ''}")
        return entry

    def _scan(self, target: str, known: Path, own: str, view: str) -> tuple[dict[str, Any] | None, str | None]:
        path = self.out / "reports" / f"{own}.{view}.json"
        path.parent.mkdir(exist_ok=True)
        path.unlink(missing_ok=True)
        argv = [str(self.scanner), "scan", "--target", target, "--ssh-key", str(self.key), "--known-hosts", str(known), "--content", str(self.content.directory), "--format", "json", "--output", str(path)]
        if not (self.content.directory / "index.json").is_file():
            argv.append("--allow-unsigned")
        with subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace") as scan:
            self.scans.add(scan)
            try:
                _, said = scan.communicate(timeout=600 * PATIENCE)
            except subprocess.TimeoutExpired:
                scan.kill()
                return None, "the scan did not end"
            finally:
                self.scans.discard(scan)
        try:
            report: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, f"no report, exit status {scan.returncode}: {said.strip()[-300:]}"
        return report, None

    def _pulse(self, machine: table.Machine) -> str:
        """The process of the service and how often it was started. The same after the scan means that nothing fell over."""
        if not machine.build.unit:
            return ""
        return self.incus.shell(name_of(machine), f"systemctl show -p ActiveState,MainPID,NRestarts {machine.build.unit}").stdout.strip()

    def _harm(self, machine: table.Machine, before: str) -> list[str]:
        out, after = [], self._pulse(machine)
        if before != after:
            out.append(f"the service was {' '.join(before.split())} and is {' '.join(after.split())}")
        changed = self.incus.shell(name_of(machine), f"for d in {HOLY}; do [ ! -d $d ] || find $d -xdev -newer {MARK} -print; done | head -200").stdout.split()
        if "/root/.cache/motd.legal-displayed" in changed and not [p for p in changed if p.startswith("/root/") and p not in TRACES]:
            changed = [path for path in changed if path not in TRACES]
        own = machine.build.service.get("writes")
        changed = [path for path in changed if not (own and re.search(own, path))][:20]
        if changed:
            out.append(f"changed while the scan ran: {' '.join(changed)}")
        return out

    # ---- files -------------------------------------------------------------------

    def _put(self, machine: table.Machine, entry: dict[str, Any]) -> None:
        self.results["machines"][machine.id] = {"expected_sha256": digest(expectations([machine])[machine.id]), "build": machine.build.id, "setting": machine.setting_id, **entry}

    def _store(self) -> None:
        self._write("results.json", self.results)

    def _write(self, name: str, document: Any) -> None:
        part = self.out / f"{name}.part"
        part.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(part, self.out / name)

    def _read(self, name: str) -> dict[str, Any]:
        try:
            document = json.loads((self.out / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return document if isinstance(document, dict) else {}

    def _version(self) -> str:
        done = subprocess.run([str(self.scanner), "version"], capture_output=True, text=True, timeout=60, check=False)
        return f"{(done.stdout.splitlines() or ['?'])[0][:60]} ({hashlib.sha256(self.scanner.read_bytes()).hexdigest()[:12]})"

    def _content_name(self) -> str:
        """The directory is not told, only what is in it."""
        total = hashlib.sha256()
        files = [p for part in ("detections/*.json", "rows/*.gz", "meta/*.gz", "index.json") for p in sorted(self.content.directory.glob(part))]
        for path in files:
            total.update(f"{path.relative_to(self.content.directory)} {hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
        return f"{len(list((self.content.directory / 'detections').glob('*.json')))} checks, {len(list((self.content.directory / 'rows').glob('*.gz')))} files with version rows ({total.hexdigest()[:12]})"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def scan_key(directory: Path) -> Path:
    """The key pair of the lab. It opens nothing but these containers."""
    path = directory / "scan-key"
    if not path.is_file():
        if not shutil.which("ssh-keygen"):
            raise NotReached("ssh-keygen is missing")
        directory.mkdir(parents=True, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "provaset-matrix-lab", "-f", str(path)], check=True)
    return path
