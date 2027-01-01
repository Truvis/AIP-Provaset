"""--prove of provaforge.attacked: the real scanner says whether it reports a flaw (docs/ATTACKED_FIRST.md 6).

The count reads files. This asks the program: for each flaw it builds a machine that
has the package in the version just below the repaired one, as a directory with the
package list of the distribution, and the scanner judges it. A flaw is proven when the
report of the machine has a line that names it and calls it affected. "Nobody can tell"
is no such line.

The machines are written in the formats of dpkg, apk and rpm by this file, in a
directory that is removed at the end. Nothing is installed, and nothing leaves the computer.

A machine with Windows is a file of the kind that a machine records about itself
(internal/document), with a build from before the repair. One machine stands for all flaws
that the next updates repair, so it is up to SPAN updates behind. That shows that the engine
reads the file and names the flaw. It shows nothing about a real machine with Windows.

A program that no distribution packages lies in the directory where its maker puts it, with
the file that says its version (programs/machine.py).

A device is played by the program of lab/devices. It listens on this computer only and answers over the way that the
real one has, with the version in the words of its maker. The version is the last one before the repair that a file
names. That shows that the scanner asks, understands the documented form and names the flaw. It shows nothing about a
real device.
"""

from __future__ import annotations

import json
import re
import sqlite3
import struct
import subprocess
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from functools import cmp_to_key
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Iterator

from . import proof_programs, versions
from .bundles import files
from .cvelist import devices, schemes, vectors
from .programs import machine as programs_of
from .util import PipelineError, parse_json, read_json, rfc3339, utc_now

if TYPE_CHECKING:
    from .attacked import Statement

# Names of a release that the rows shorten, as /etc/os-release writes them.
_VERSION_ID = {"rhel": "{}.10", "almalinux": "{}.10", "rocky": "{}.10", "alpine": "{}.1", "azurelinux": "{}.0", "mariner": "{}.0"}
_VENDOR = {
    "rhel": "Red Hat, Inc.", "almalinux": "AlmaLinux", "rocky": "Rocky Enterprise Software Foundation", "amzn": "Amazon Linux",
    "azurelinux": "Microsoft Corporation", "mariner": "Microsoft Corporation", "opensuse-tumbleweed": "openSUSE",
}  # fmt: skip
_SUSE = "SUSE LLC <https://www.suse.com/>"
REPORTED = {"exposed", "potential", "affected_exposure_unknown", "affected_not_exposed"}
WINDOWS, PROGRAM, LIBRARY = "windows", "program", "lib"
SPAN = 12  # updates
ROUNDS = 6
MACHINES = 20  # for one call of the scanner, which keeps the report of all of them in memory
DEVICES = 40  # for one call: a device has some hundred findings
RECORDED = 5  # the same for Windows: each one has thousands of findings
SECONDS = 1200


@dataclass
class Package:
    name: str
    source: str
    version: str
    module: str = ""


@dataclass
class Machine:
    distro: str
    release: str
    ecosystem: str
    packages: dict[str, Package] = field(default_factory=dict)
    flaws: set[str] = field(default_factory=set)

    def takes(self, package: Package) -> bool:
        """Whether the package fits: nothing else of this name or of this source is there."""
        have = self.packages.get(package.name)
        return have == package or (have is None and all(p.source != package.source for p in self.packages.values()))


# --- versions ----------------------------------------------------------------------------------


def _bounds(raw: bytes) -> dict[tuple[str, str], set[str]]:
    """(package, module) -> every version that a rows file names for it. Somebody has seen each of them."""
    out: dict[tuple[str, str], set[str]] = defaultdict(set)
    for text in raw.splitlines()[1:]:
        line = parse_json(text)
        key = ("binary:" if line.get("package_kind") == "binary" else "") + str(line["package"]), str(line.get("module") or "")
        out[key].update(line.get("fixed") or {}, line.get("fixed_subscription") or {}, line.get("published") or [])
        out[key].update(str(item["fixed"]) for item in line.get("ranges") or [] if item.get("fixed"))
    return out


def just_below(ecosystem: str, version: str, known: Iterable[str]) -> list[str]:
    """Versions that do not have the repair: the last one that somebody has seen, and one that is made up."""
    lower = [v for v in known if versions.usable(ecosystem, v) and versions.compare(ecosystem, v, version) < 0]
    return [*([versions.highest(ecosystem, lower)] if lower else []), versions.below(ecosystem, version)]


def _any_version(ecosystem: str, distro: str, release: str, known: Iterable[str]) -> list[str]:
    """For a package without a repair every version has the flaw."""
    usable = [v for v in known if versions.usable(ecosystem, v)]
    made = {"deb": "1.0-1", "apk": "1.0-r0"}.get(ecosystem, "1.0-1" + _mark(distro, release))
    return [*([versions.highest(ecosystem, usable)] if usable else []), made]


def _mark(distro: str, release: str) -> str:
    """What the packages of a distribution have at the end of their release."""
    major = release.partition(".")[0]
    if distro in ("rhel", "almalinux", "rocky"):
        return f".el{major}"
    return {"amzn": f".amzn{major}", "azurelinux": f".azl{major}", "mariner": f".cm{major}"}.get(distro, "")


# --- machines ----------------------------------------------------------------------------------


def _candidates(statements: list[Statement], bounds: dict[str, dict[tuple[str, str], set[str]]]) -> Iterator[tuple[str, str, str, Package]]:
    """(distribution, release, ecosystem, package) of machines that have a flaw, one machine for each release first."""
    later: list[tuple[str, str, str, Package]] = []
    seen = set()
    for one in statements:
        distro, _, release = one.where.partition(" ")
        ecosystem = one.ecosystem
        if ecosystem not in ("deb", "rpm", "apk") or one.where in seen:
            continue
        seen.add(one.where)
        name = one.package.removeprefix("binary:")
        known = bounds.get(one.file, {}).get((one.package, one.module), set())
        found = just_below(ecosystem, one.version, known) if one.version else _any_version(ecosystem, distro, release, known)
        kernel = ecosystem == "deb" and name in ("linux", "linux-meta")
        packages = [Package(f"linux-image-{re.split(r'[-+~]', v)[0]}-1-amd64" if kernel else name, name, v, one.module) for v in found]
        yield distro, release, ecosystem, packages[0]
        later += [(distro, release, ecosystem, package) for package in packages[1:]]
    yield from later


def _rpm_header(package: Package, distro: str) -> bytes:
    """One entry of an rpm database: the index of tags, and behind it their values."""
    epoch, colon, rest = package.version.rpartition(":")
    version, _, release = rest.rpartition("-")
    source = f"{package.source}-{version}-{release}.src.rpm"
    texts = {1000: package.name, 1001: version, 1002: release, 1011: _VENDOR.get(distro, _SUSE), 1022: "x86_64", 1044: source}
    if package.module:
        texts[5096] = f"{package.module}:8000020200101000000:00000000"
    index, store = b"", b""
    if colon:
        index += struct.pack(">4I", 1003, 4, 0, 1)
        store += struct.pack(">I", int(epoch))
    for tag, text in texts.items():
        index += struct.pack(">4I", tag, 6, len(store), 1)
        store += text.encode() + b"\0"
    return struct.pack(">2I", len(index) // 16, len(store)) + index + store


def write(machine: Machine, root: Path) -> None:
    """The files of a machine that the scanner reads: the release and the package list."""
    identity = machine.distro
    release = "20261224" if machine.release == "all" else machine.release
    if "." not in release or machine.distro == "alpine":
        release = _VERSION_ID.get(machine.distro, "{}").format(release)
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "os-release").write_text(f'NAME="{identity}"\nID="{identity}"\nVERSION_ID="{release}"\nPRETTY_NAME="{identity} {release}"\n')
    packages = sorted(machine.packages.values(), key=lambda p: p.name)
    if machine.ecosystem == "deb":
        (root / "var/lib/dpkg").mkdir(parents=True)
        mail = f"packages@lists.{machine.distro}.org" if machine.distro == "debian" else "ubuntu-devel-discuss@lists.ubuntu.com"
        (root / "var/lib/dpkg/status").write_text("\n".join(
            f"Package: {p.name}\nStatus: install ok installed\nMaintainer: Developers <{mail}>\nArchitecture: amd64\nSource: {p.source}\nVersion: {p.version}\nDescription: made for a test\n" for p in packages
        ))  # fmt: skip
    elif machine.ecosystem == "apk":
        (root / "lib/apk/db").mkdir(parents=True)
        (root / "lib/apk/db/installed").write_text("\n".join(f"P:{p.name}\nV:{p.version}\nA:x86_64\no:{p.source}\nc:{'0' * 40}\n" for p in packages) + "\n")
    else:
        (root / "var/lib/rpm").mkdir(parents=True)
        database = sqlite3.connect(root / "var/lib/rpm/rpmdb.sqlite")
        with database:
            database.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
            database.executemany("INSERT INTO Packages (blob) VALUES (?)", [(_rpm_header(p, machine.distro),) for p in packages])
        database.close()


@dataclass
class Release:
    """What a rows file about Windows says about its updates."""

    line: str
    updates: list[int]
    days: dict[int, str]


def _updates(raw: bytes) -> Release:
    head = parse_json(raw.partition(b"\n")[0])
    numbers = head.get("updates") or [int(build.rpartition(".")[2]) for build in head["months"]]
    return Release(head["line"], sorted(numbers), {int(build.rpartition(".")[2]): day for build, day in (head.get("days") or {}).items()})


def last_with_the_flaw(release: Release, statement: Statement) -> int:
    """The number of the last update before the repair, or one that is made up when the file knows none."""
    if statement.status == "setting":
        return release.updates[-1]  # every update is there, and the setting is not
    if statement.status == "day":
        return max((n for n in release.updates if release.days.get(n, "9999") < statement.version), default=0)
    fixed = int(statement.version.rpartition(".")[2])
    return max((n for n in release.updates if n < fixed), default=max(fixed - 1, 0))


def recorded(where: str, package: str, build: str, now: datetime, more: dict[str, Any] | None = None) -> dict[str, Any]:
    """The least that a file about a machine with Windows has to say. where: "windows-server 2025", package: "windows-core-x64".

    more: answers about programs.
    """
    distro, _, release = where.partition(" ")
    server = distro == "windows-server"
    name = {"2016": "", "2019": "", "2022": "21H2", "2025": "24H2"}.get(release, release.rpartition("-")[2].upper())
    arch = package.rpartition("-")[2]
    answers = {
        "os.major": int(build.split(".")[0]), "os.minor": int(build.split(".")[1]), "os.build": build.split(".")[2], "os.ubr": int(build.split(".")[3]), "os.arch": arch,
        "os.edition": "ServerStandard" if server else "Professional",
        "os.installation": "Client" if not server else "Server Core" if "-core-" in package else "Server",
    }  # fmt: skip
    # A setting that nobody has made: the registry does not have the value.
    named = {"reg.wintrust_padding_check": {"state": "missing"}, "reg.wintrust_padding_check_32": {"state": "missing"}, "os.display": {"state": "ok", "value": name} if re.fullmatch("[0-9]{2}H[12]", name) else {"state": "missing"}}
    return {
        "kind": "provaset-facts", "schema_version": "1.0", "family": "windows", "recorder": {"name": "provaforge-proof", "version": "1.0"},
        "collected_at": rfc3339(now), "account": "administrator", "through": "console",
        "answers": {**{key: {"state": "ok", "value": value} for key, value in {**answers, **(more or {})}.items()}, **named},
    }  # fmt: skip


def _windows(scanner: Path, content: Path, found: dict[str, list[Statement]], releases: dict[str, Release], proven: dict[str, bool]) -> None:
    """Ask the scanner about the flaws of Windows: each one on one release after the other, until it is named."""
    for number in range(ROUNDS):
        groups: dict[tuple[str, str], list[tuple[int, str, str]]] = defaultdict(list)
        for cve, statements in found.items():
            own = [s for s in statements if s.ecosystem == WINDOWS and (s.version or s.status == "setting")]
            if not proven[cve] and number < len(own):
                one = own[number]
                groups[(one.where, one.package)].append((last_with_the_flaw(releases[one.file], one), cve, one.file))
        machines: list[tuple[str, str, str, set[str]]] = []
        for (where, package), wanted in sorted(groups.items()):
            wanted.sort()
            while wanted:
                build, _, file = wanted[0]
                near = [n for n in releases[file].updates if n >= build][:SPAN]
                here = [w for w in wanted if w[0] <= max(near, default=build)]
                machines.append((where, package, f"{releases[file].line}.{build}", {cve for _, cve, _ in here}))
                wanted = wanted[len(here) :]
        for start in range(0, len(machines), RECORDED):
            some = machines[start : start + RECORDED]
            with tempfile.TemporaryDirectory(prefix="provaforge-proof-") as directory:
                for n, (where, package, build, _) in enumerate(some):
                    (Path(directory) / f"m{n}.json").write_text(json.dumps(recorded(where, package, build, utc_now())), encoding="utf-8")
                names = _scan(scanner, content, [f"facts:m{n}" for n in range(len(some))], Path(directory) / "report" / "report.json", facts=Path(directory))
            for (_, _, _, cves), reported in zip(some, names):
                proven.update((cve, True) for cve in cves if f"CVE-{cve}" in reported)


def _versions(name: str, line: dict[str, Any], scheme: str) -> dict[str, set[str]]:
    """version -> the flaws that the line calls affected there: every version that it names and the one below each, as far
    as the program writes versions like these."""
    tried = {v for bound in vectors.bounds(line) for v in programs_of.before(bound) if programs_of.fits(name, v)}
    out = {}
    for version in tried:
        flaws = {cve for cve, answer in devices.judge(line, scheme, version).items() if answer == devices.AFFECTED}
        if flaws:
            out[version] = flaws
    return out


def _programs(scanner: Path, content: Path, found: dict[str, list[Statement]], raws: dict[str, bytes], proven: dict[str, bool]) -> None:
    """Ask the scanner about programs on Linux: machines with one version of each, until every flaw is named or no version is left."""
    from .attacked import ONLY_ON, on  # here, because attacked.py imports this file for its option

    left: dict[str, set[str]] = defaultdict(set)  # program -> flaws
    lines: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for cve, statements in found.items():
        for one in statements:
            name = programs_of.key(one.ecosystem == LIBRARY and one.where.partition(" ")[0] or "", one.package.partition(" ")[0])
            if (one.ecosystem == LIBRARY or one.ecosystem == PROGRAM and on(one.where, one.package, "linux")) and not proven[cve]:
                left[name].add(cve)
    for raw in raws.values():
        head, *rest = map(parse_json, raw.splitlines())
        if head.get("ecosystem") in (PROGRAM, LIBRARY) and "name" not in head and ONLY_ON.get(head["distro"], "linux") == "linux":
            for line in rest:
                name = programs_of.key(head["distro"] if head["ecosystem"] == LIBRARY else "", line["package"])
                if name in left:
                    lines[name].append((line, line.get("scheme", head["scheme"])))
    plans: dict[str, list[str]] = {}
    for name, flaws in left.items():
        plans[name], open_ = [], set(flaws)
        choices: dict[str, set[str]] = defaultdict(set)
        for line, scheme in lines[name]:
            for version, cves in _versions(name, line, scheme).items():
                choices[version] |= cves
        while open_ and choices:
            version = max(sorted(choices), key=lambda v: len(choices[v] & open_))
            if not choices[version] & open_:
                break
            plans[name].append(version)
            open_ -= choices[version]
    machines = [{name: plan[n] for name, plan in plans.items() if n < len(plan)} for n in range(max(map(len, plans.values()), default=0))]
    for start in range(0, len(machines), MACHINES):
        some = machines[start : start + MACHINES]
        with tempfile.TemporaryDirectory(prefix="provaforge-proof-") as directory:
            roots = [Path(directory) / f"m{n}" for n in range(len(some))]
            for root, versions_ in zip(roots, some):
                programs_of.write(root, versions_)
            for versions_, names in zip(some, _scan(scanner, content, [f"rootfs:{root}" for root in roots], Path(directory) / "report.json")):
                proven.update((cve, True) for name in versions_ for cve in left[name] if f"CVE-{cve}" in names)


# A machine whose release has no rows is enough for a program: the scanner says that Windows itself was not compared.
_NO_ROWS = ("windows-server 2012-r2", "windows-x64", "6.3.9600.17031")


def _windows_programs(scanner: Path, content: Path, found: dict[str, list[Statement]], raw: dict[str, bytes], proven: dict[str, bool]) -> None:
    """Ask the scanner about the flaws of programs on Windows, one program and version on each machine."""
    from .attacked import on

    queues = {}
    for cve, statements in found.items():
        own = [s for s in statements if s.ecosystem == PROGRAM and s.readable and s.file in raw and on(s.where, s.package, "windows")]
        many = {(s.file, s.package.partition(" ")[0]) for s in own}
        queues[cve] = iter([m for file, name in sorted(many) for m in proof_programs.machines(raw[file], cve, name)])
    lines: dict[str, str] = {}  # release -> build line, of the rows about Windows
    for _ in range(ROUNDS * 4):
        groups: dict[proof_programs.Installed, set[str]] = defaultdict(set)
        for cve, queue in queues.items():
            if not proven[cve] and (one := next(queue, None)) is not None:
                groups[one].add(cve)
        if not groups:
            return
        todo = sorted(groups.items(), key=lambda g: (g[0].name, g[0].version, g[0].branch))
        for start in range(0, len(todo), MACHINES):
            some = todo[start : start + MACHINES]
            with tempfile.TemporaryDirectory(prefix="provaforge-proof-") as directory:
                for n, (program, _) in enumerate(some):
                    more, machine = proof_programs.answers(program)
                    where, package, build = _NO_ROWS
                    if machine:
                        where, package = machine["where"], machine["package"]
                        build = f"{lines.setdefault(where, _line_of(content, where))}.1"
                        more["update.kb"] = [{"id": f"KB{machine['kb']}"}]
                    (Path(directory) / f"m{n}.json").write_text(json.dumps(recorded(where, package, build, utc_now(), more)), encoding="utf-8")
                names = _scan(scanner, content, [f"facts:m{n}" for n in range(len(some))], Path(directory) / "report" / "report.json", facts=Path(directory))
            for (_, cves), reported in zip(some, names):
                proven.update((cve, True) for cve in cves if f"CVE-{cve}" in reported)


def _line_of(content: Path, where: str) -> str:
    """The build line of a release of Windows, from its rows."""
    distro, _, release = where.partition(" ")
    for entry in read_json(Path(content) / "index.json").get("bundles") or []:
        if (entry["distro"], entry["release"]) == (distro, release):
            return str(_updates(files.raw_of(Path(content), entry)).line)
    raise PipelineError(f"there are no rows about {where}")


# --- devices ----------------------------------------------------------------------------------

DEVICE = "device"
# Versions of the rows that no device says: a point in front of a release, a repair without a number of its own, and
# the small updates of Synology, which its way in does not tell.
_NO_ANSWER = {"bigip": r"(?:[0-9]+\.){4}[0-9]+", "dsm": r".*-0", "qts": r".*\.[0-9]{1,3}", "routeros": r".*(?:beta|rc)0", "netscaler": r".*-0\.0.*"}


@dataclass
class System:
    """What a rows file about a system says about its versions."""

    scheme: str
    versions: list[str]


def _system(raw: bytes) -> System:
    lines = raw.splitlines()
    scheme, line = parse_json(lines[0])["scheme"], parse_json(lines[1])
    found = {*(line.get("listed") or {})}
    for key in ("ranges", "repaired", "unknown", "unless"):
        for item in line.get(key) or []:
            found.update(item[name] for name in ("introduced", "fixed", "from", "below") if item.get(name))
    known = [v for v in found if not re.fullmatch(_NO_ANSWER.get(scheme, "-"), v)]
    return System(scheme, sorted(known))


def versions_with_the_flaw(system: System, statement: Statement) -> list[str]:
    """Versions that have the flaw, the last one before the repair first."""
    if statement.status == "listed":
        return [statement.version]
    inside = [
        v for v in system.versions
        if schemes.compare(system.scheme, statement.start, v) in (-1, 0) and (not statement.version or schemes.compare(system.scheme, v, statement.version) == -1)
    ]  # fmt: skip
    inside.sort(key=cmp_to_key(lambda a, b: schemes.compare(system.scheme, b, a) or 0))
    return inside or [statement.start]


def _devices(scanner: Path, play: Path, content: Path, found: dict[str, list[Statement]], systems: dict[str, System], proven: dict[str, bool]) -> None:
    """Ask the scanner about the flaws of devices: one version after the other, until each flaw is named."""
    queues = {}
    for cve, statements in found.items():
        own = [(s.where.partition(" ")[0], v) for s in statements if s.ecosystem == DEVICE and s.readable for v in versions_with_the_flaw(systems[s.file], s)[:2]]
        if own:
            queues[cve] = iter(dict.fromkeys(own))
    for _ in range(ROUNDS):
        machines: dict[tuple[str, str], set[str]] = defaultdict(set)
        for cve, queue in queues.items():
            if not proven[cve] and (one := next(queue, None)):
                machines[one].add(cve)
        every = sorted(machines.items())
        for start in range(0, len(every), DEVICES):
            some = every[start : start + DEVICES]
            with tempfile.TemporaryDirectory(prefix="provaforge-proof-") as directory:
                for (_, cves), names in zip(some, _played(scanner, play, content, [machine for machine, _ in some], Path(directory))):
                    proven.update((cve, True) for cve in cves if f"CVE-{cve}" in names)


def _played(scanner: Path, play: Path, content: Path, machines: list[tuple[str, str]], directory: Path) -> list[set[str]]:
    """Start these devices, let the scanner ask them, and end them."""
    with subprocess.Popen([str(play.resolve()), "--dir", str(directory)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as lab:
        try:
            assert lab.stdin and lab.stdout and lab.stderr
            lab.stdin.write(json.dumps([{"system": system, "version": version} for system, version in machines]) + "\n")
            lab.stdin.flush()
            line = lab.stdout.readline()
            if not line:
                raise PipelineError(f"{play} did not start the devices: {lab.stderr.read().strip()[-500:]}")
            return _scan(scanner, content, json.loads(line), directory / "report.json", devices=directory / "devices.yaml")
        finally:
            lab.kill()


def _scan(scanner: Path, content: Path, names: list[str], report: Path, facts: Path | None = None, devices: Path | None = None) -> list[set[str]]:
    """For each machine the CVEs that the scanner calls affected."""
    report.parent.mkdir(exist_ok=True)
    command = [str(Path(scanner).resolve()), "scan", "--content", str(content), "--format", "json", "--output", str(report)]
    command += ["--facts-dir", str(facts)] if facts else []
    command += ["--devices", str(devices)] if devices else []
    for name in names:
        command += ["--target", name]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PipelineError(f"{scanner} did not run: {exc}") from None
    if done.returncode not in (0, 1) or not report.is_file():
        raise PipelineError(f"{scanner} ended with {done.returncode}: {done.stderr.strip()[-500:]}")
    targets = {t["target"]: t for t in json.loads(report.read_text(encoding="utf-8"))["targets"]}
    out = []
    for name in names:
        target = targets.get(name)
        if target is None or target.get("error"):
            raise PipelineError(f"{scanner} could not read a machine that was made for it: {target and target['error']}")
        out.append({name for f in target["findings"] if f["verdict"] in REPORTED for name in (f["id"], *(f.get("aliases") or []))})
    return out


def prove(scanner: Path, content: Path, found: dict[str, list[Statement]], play: Path | None = None) -> dict[str, bool]:
    """Flaw -> whether the scanner reports it on a machine that has it. Ids without "CVE-"."""
    index: dict[str, Any] = read_json(Path(content) / "index.json")
    if not (Path(content) / "index.json.sig").is_file():
        raise PipelineError(f"{content} is not signed, and a scanner loads no rows from it. --prove needs a signed index, a development key is enough")
    wanted = {one.file for statements in found.values() for one in statements}
    bounds: dict[str, dict[tuple[str, str], set[str]]] = {}
    releases: dict[str, Release] = {}
    makers: dict[str, bytes] = {}
    about_programs = {one.file for statements in found.values() for one in statements if one.ecosystem in (PROGRAM, LIBRARY)}
    systems: dict[str, System] = {}
    asked = {one.file for statements in found.values() for one in statements if one.ecosystem == DEVICE and one.readable}
    if asked and play is None:
        raise PipelineError("flaws of devices are found. Name the program of lab/devices with --play, which plays them: go build -o devices ./lab/devices")
    for entry in index.get("bundles") or []:
        if entry["path"] in about_programs:
            makers[entry["path"]] = files.raw_of(Path(content), entry)
        elif entry["path"] in wanted and entry["distro"] in ("windows-server", "windows-client"):
            releases[entry["path"]] = _updates(files.raw_of(Path(content), entry))
        elif entry["path"] in asked:
            systems[entry["path"]] = _system(files.raw_of(Path(content), entry))
        elif entry["path"] in wanted:
            bounds[entry["path"]] = _bounds(files.raw_of(Path(content), entry))
    queues = {cve: _candidates(statements, bounds) for cve, statements in found.items()}
    proven = dict.fromkeys(found, False)
    for _ in range(ROUNDS):
        machines: list[Machine] = []
        for cve, queue in queues.items():
            if proven[cve] or (candidate := next(queue, None)) is None:
                continue
            distro, release, ecosystem, package = candidate
            machine = next((m for m in machines if (m.distro, m.release, m.ecosystem) == (distro, release, ecosystem) and m.takes(package)), None)
            if machine is None:
                machines.append(machine := Machine(distro, release, ecosystem))
            machine.packages[package.name] = package
            machine.flaws.add(cve)
        if not machines:
            break
        for start in range(0, len(machines), MACHINES):
            some = machines[start : start + MACHINES]
            with tempfile.TemporaryDirectory(prefix="provaforge-proof-") as directory:
                roots = [Path(directory) / f"m{n}" for n in range(len(some))]
                for machine, root in zip(some, roots):
                    write(machine, root)
                for machine, names in zip(some, _scan(scanner, content, [f"rootfs:{root}" for root in roots], Path(directory) / "report.json")):
                    proven.update((cve, True) for cve in machine.flaws if f"CVE-{cve}" in names)
    _windows(scanner, content, found, releases, proven)
    _programs(scanner, content, found, makers, proven)
    _windows_programs(scanner, content, found, makers, proven)
    if play is not None:
        _devices(scanner, play, content, found, systems, proven)
    return proven
