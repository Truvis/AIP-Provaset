""""provaforge lists build": fetch the sources, read them, compare with the files before, write.

The output directory gets

    lists/<name>.jsonl.gz   one file per list
    notices/<source>.txt    the licence text of every source that asks to keep its notice
    manifest.json           what each file holds and where it comes from
    report.md               what changed, for a person

A list stands for itself, like a feed of "provaforge bundle". When a source
cannot be fetched, has another structure, is older than the data before or has
shrunk by more than a tenth, the list from the last run stays as it is, the
report says so, and the other lists go on. A page with terms that has changed
is named in the report and stops nothing.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from .. import config, register, schemas
from ..advisories.publishers import INDUSTRIAL, PUBLISHERS
from ..advisories.shelf import Shelf
from ..bundles import files, report as bundle_report
from ..bundles.build import CLOCK_SKEW
from ..bundles.download import Downloads
from ..bundles.model import FeedError, Notes
from ..microsoft import health, months
from ..sourcecheck import says
from ..util import PipelineError, host_of, info, loud_warning, parse_json, parse_rfc3339, pretty_json, read_json, rfc3339, sha256_hex, utc_now
from . import attacked, flaws, industrial, numbers, settings, support, windows
from .model import FORMAT, Made

MANIFEST, REPORT = "manifest.json", "report.md"
MANIFEST_FORMAT = 1
MAX_LICENCE_BYTES = 4 * 1024 * 1024
# A list with more lines than this is checked against the schema in a sample. The readers check every line on their own.
FULL_CHECK = 3000
_OSV = "https://osv-vulnerabilities.storage.googleapis.com/"
ECOSYSTEMS = ("npm", "PyPI", "Maven", "NuGet", "Packagist", "Go", "RubyGems", "crates.io")


class Sources:
    """Hands out the files of the sources of one list and remembers how old they are."""

    def __init__(self, known: register.Register, downloads: Downloads, now: datetime) -> None:
        self._known, self._downloads, self._now = known, downloads, now
        self.times: dict[str, str] = {}

    def get(self, identifier: str, url: str, max_bytes: int) -> Path:
        """The file at url, which has to be an address of this source in the register."""
        source = self._known.get(identifier)
        if source not in self._known.of_url(url):
            raise FeedError(f"{url} is no address of {identifier} in {register.FILE_NAME}")
        stored = self._downloads.get(url, max_bytes)
        self.saw(identifier, stored.time)
        info(f"{identifier}: {url}, {stored.size} bytes, last changed {stored.time}")
        return self._downloads.path(stored)

    def text(self, identifier: str, url: str) -> str:
        return self.get(identifier, url, config.MAX_NUMBERS_BYTES).read_text(encoding="utf-8")

    def microsoft(self) -> list[months.Flaw]:
        """The flaws of Microsoft's monthly documents.

        The first run reads all 132 documents, some 15 minutes. After that only those that Microsoft has changed.
        """
        store = months.Store(self._downloads.directory / "msrc")
        unusable = Notes()
        if not self._downloads.offline:
            done = store.bring_up_to_date(self._downloads, unusable=unusable)
            info(f"{MSRC}: {len(done)} documents were read, {len(unusable)} entries could not be used")
        flaws = list(store.all())
        if not flaws:
            raise FeedError(f"{store.directory} holds no monthly document of Microsoft")
        self.saw(MSRC, store.newest().removesuffix("Z") + "Z")
        return flaws

    def notices(self, identifier: str) -> Iterable[tuple[str, bytes]]:
        """Every document of a publisher. What is new is fetched first, one after the other, and all of them stay beside the downloads.

        The first run takes as many seconds as there are documents. A publisher that refuses, or one whose documents
        did not all come, stops the list: half of the notices would look like a product without flaws.
        """
        d, publisher = self._downloads, PUBLISHERS[identifier]
        shelf = Shelf(d.directory / "notices", policy=d._policy, offline=d._offline, transport=d._transport, sleep=d._sleep, clock=d._clock)
        try:
            if not d._offline:
                if publisher.archive:
                    done = shelf.fill_from_archive(publisher)
                else:
                    listed = shelf.listed(publisher)
                    shelf.keep(publisher, listed)
                    done = shelf.fill(publisher, listed)
                if done.stopped or done.left:
                    raise FeedError(f"{identifier}: {done.new} new documents, {done.left} are missing. {done.stopped}")
                info(f"{identifier}: {done.listed} documents, {done.new} new")
        finally:
            shelf.close()
        self.saw(identifier, shelf.time(identifier) or rfc3339(self._now))
        return shelf.documents(identifier)

    def saw(self, identifier: str, time: str) -> None:
        given = parse_rfc3339(time)
        if given > self._now + CLOCK_SKEW:
            raise FeedError(f"{identifier}: the data says that it is from {time}, and that is in the future")
        self.times[identifier] = max(self.times.get(identifier, ""), rfc3339(min(given, self._now)))

    def notice(self, identifier: str) -> tuple[bytes | None, str]:
        """(the page with the terms, what is new about it). It lies beside the data when the licence asks for that, and stops nothing."""
        licence = self._known.get(identifier).data["licence"]
        if not self._downloads._policy.allows_feed(host_of(licence["address"])):
            return None, ""  # the terms stand on another site of the publisher, which no program asks. The register has the sentence
        try:
            raw = self._downloads.path(self._downloads.get(licence["address"], MAX_LICENCE_BYTES)).read_bytes()
        except FeedError as exc:
            return None, f"the page with the terms could not be read: {exc}"
        missing = says(raw, licence.get("sentence", ""))
        return raw, f"{licence['address']} no longer says {missing[0][:120]!r}. Change {register.FILE_NAME}" if missing else ""


@dataclass(frozen=True)
class Spec:
    """One list: its sources, the fewest lines that are believed, and the reader."""

    about: str
    sources: tuple[str, ...]
    least: int
    make: Callable[[Sources, int], Made]


def _osv(prefix: str, identifier: str) -> Callable[[Sources, int], Made]:
    def make(sources: Sources, jobs: int) -> Made:
        return flaws.read([sources.get(identifier, f"{_OSV}{name}/all.zip", config.MAX_OSV_ZIP_BYTES) for name in ECOSYSTEMS], prefix, jobs=jobs)

    return make


MSRC, HEALTH, HOTPATCHES = "msrc", "winhealth", "hotpatch-notes"


def _windows(sources: Sources) -> Made:
    pages = {page: sources.text(HEALTH, health.BASE + page + health.QUERY) for page in health.PAGES}
    notes = health.read_notes(sources.text(HOTPATCHES, health.NOTES_URL))
    return windows.read_updates(health.read_all(pages, notes), notes.beside, sources.microsoft())


_IANA = "https://www.iana.org/assignments/"
_RAW, _LOAD = "https://raw.githubusercontent.com/", "https://codeload.github.com/"

LISTS: dict[str, Spec] = {
    "end-of-support": Spec(
        "Until when each line of a product gets free security fixes", ("endoflife-date",), 400,
        lambda s, jobs: support.read(s.get("endoflife-date", "https://endoflife.date/api/v1/products/full", config.MAX_ENDOFLIFE_BYTES)),
    ),
    "attacked": Spec(
        "Flaws that attackers use, according to CISA, with every field of the catalogue", ("kev",), 1500,
        lambda s, jobs: attacked.read_kev(s.get("kev", config.KEV_URL, config.MAX_SMALL_FEED_BYTES)),
    ),
    "decisions": Spec(
        "What CISA adds to a CVE: is it used or shown in public, can an attack run by itself, does it give full control", ("vulnrich",), 200_000,
        lambda s, jobs: attacked.read_decisions(s.get("vulnrich", _LOAD + "cisagov/vulnrichment/zip/refs/heads/develop", config.MAX_VULNRICHMENT_BYTES), jobs=jobs),
    ),
    "windows-updates": Spec(
        "Every update of Windows 10, 11 and Server 2016 to 2025: kind, day, build, what it replaces, restart", (HEALTH, HOTPATCHES, MSRC), 850,
        lambda s, jobs: _windows(s),
    ),
    "microsoft-flaws": Spec(
        "What Microsoft says about its flaws: attacked or not, what is needed beside the update, what limits them", (MSRC,), 20_000,
        lambda s, jobs: windows.read_flaws(s.microsoft()),
    ),
    "server-software": Spec(
        "Flawed versions of server programs by the version of the project, for what no distribution packages", ("bitnami",), 200,
        lambda s, jobs: flaws.read([s.get("bitnami", _OSV + "Bitnami/all.zip", config.MAX_OSV_ZIP_BYTES)], flaws.BITNAMI, jobs=jobs),
    ),
    "libraries": Spec("Flawed versions of packages that applications bring along", ("ghsa",), 12_000, _osv(flaws.GITHUB, "ghsa")),
    "malicious-packages": Spec("Packages that are malware themselves", ("mal",), 200_000, _osv(flaws.MALWARE, "mal")),
    "industrial": Spec(
        "Flaws of controllers, building technology, plant software and medical devices, by maker, product and version", INDUSTRIAL, 10_000,
        lambda s, jobs: industrial.read({identifier: s.notices(identifier) for identifier in INDUSTRIAL}),
    ),
    "ports": Spec(
        "What a port and an mDNS name are reserved for", ("iana-ports",), 10_000,
        lambda s, jobs: numbers.read_ports(s.get("iana-ports", _IANA + "service-names-port-numbers/service-names-port-numbers.csv", config.MAX_NUMBERS_BYTES)),
    ),
    "enterprise-numbers": Spec(
        "The organisation behind a number in SNMP", ("iana-pen",), 60_000,
        lambda s, jobs: numbers.read_enterprises(s.get("iana-pen", _IANA + "enterprise-numbers/enterprise-numbers", config.MAX_NUMBERS_BYTES)),
    ),
    "algorithms": Spec(
        "Methods of TLS and SSH and what the IETF says about them", ("iana-tls", "iana-ssh"), 400,
        lambda s, jobs: numbers.read_algorithms(
            s.get("iana-tls", _IANA + "tls-parameters/tls-parameters.xml", config.MAX_NUMBERS_BYTES), s.get("iana-ssh", _IANA + "ssh-parameters/ssh-parameters.xml", config.MAX_NUMBERS_BYTES)
        ),
    ),
    "settings-windows": Spec(
        "Prepared policy checks for Windows Server 2016 to 2025, with STIG numbers", (settings.BASELINE, settings.STIG), 1000,
        lambda s, jobs: settings.read_windows(
            s.get(settings.BASELINE, _LOAD + "microsoft/osconfig/tar.gz/refs/heads/main", config.MAX_REPOSITORY_BYTES), s.get(settings.STIG, _LOAD + "microsoft/PowerSTIG/tar.gz/refs/heads/dev", config.MAX_REPOSITORY_BYTES)
        ),
    ),
    "settings-linux": Spec(
        "Prepared policy checks for Linux, with STIG numbers", (settings.RULES,), 900,
        lambda s, jobs: settings.read_linux(s.get(settings.RULES, _LOAD + "ComplianceAsCode/content/tar.gz/refs/heads/master", config.MAX_REPOSITORY_BYTES)),
    ),
}


def path_of(name: str) -> str:
    return f"lists/{name}.jsonl.gz"


# --- one file -----------------------------------------------------------------------------


def header(name: str, spec: Spec, known: register.Register, times: dict[str, str]) -> dict[str, Any]:
    """The first line of a list: what it is, and for every source where it is from, how old it is and under which terms."""
    sources = []
    for identifier in spec.sources:
        source = known.get(identifier)
        sources.append({
            "id": identifier, "time": times[identifier], "url": source.data["address"], "licence": source.licence, "licence_url": source.data["licence"]["address"],
            "attribution": source.attribution(), "duties": list(source.data["duties"]), "changed": "Fields were selected and put into another form",
        })
    return {"kind": "list", "schema_version": FORMAT, "list": name, "about": spec.about, "sources": sources}


def write(directory: Path, name: str, head: dict[str, Any], lines: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Write one list. Returns its entry in the manifest."""
    ordered = [lines[key] for key in sorted(lines)]
    step = max(1, len(ordered) // FULL_CHECK)
    for document, ref in [(head, "#/$defs/header"), *((line, f"#/$defs/{name}") for line in ordered[::step])]:
        errors = schemas.schema_errors(schemas.LIST_REF + ref, document)
        if errors:
            raise FeedError(f"{name}: a line does not have the agreed form: {json.dumps(document, ensure_ascii=False)[:160]}: {errors[0]}")
    packed_lines = [files.dump(head), *map(files.dump, ordered)]
    if max(map(len, packed_lines)) > config.MAX_BUNDLE_LINE_BYTES:
        raise FeedError(f"{name}: a line is over the cap of {config.MAX_BUNDLE_LINE_BYTES} bytes")
    raw = b"\n".join(packed_lines) + b"\n"
    if len(raw) > config.MAX_BUNDLE_RAW_BYTES:
        raise FeedError(f"{name} has {len(raw)} bytes before packing, over the cap of {config.MAX_BUNDLE_RAW_BYTES}")
    packed = files.pack(raw)
    if len(packed) > config.MAX_BUNDLE_BYTES:
        raise FeedError(f"{name} has {len(packed)} bytes, over the cap of {config.MAX_BUNDLE_BYTES}")
    target = directory / path_of(name)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(packed)
    return {"name": name, "path": path_of(name), "sha256": sha256_hex(packed), "size": len(packed), "raw_size": len(raw), "records": len(ordered), "sources": head["sources"]}


def read(directory: Path, entry: dict[str, Any]) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """(header, id -> line) of one list. Strict: size, digest, order, number of lines and header have to fit the manifest."""
    path = Path(directory) / path_of(entry["name"])
    try:
        packed = path.read_bytes()
    except OSError as exc:
        raise FeedError(f"{path} cannot be read: {exc.strerror}") from None
    if entry["name"] not in LISTS or len(packed) != entry["size"] or sha256_hex(packed) != entry["sha256"] or not 0 < entry["raw_size"] <= config.MAX_BUNDLE_RAW_BYTES:
        raise FeedError(f"{path} is not the file that the manifest describes")
    rows = files.unpack(packed, entry["raw_size"]).split(b"\n")
    if rows.pop() != b"" or len(rows) != entry["records"] + 1:
        raise FeedError(f"{path} does not have {entry['records']} lines after its header")
    try:
        head = parse_json(rows[0])
        lines = [parse_json(raw) for raw in rows[1:]]
        ids = [line["id"] for line in lines]
    except (ValueError, KeyError, TypeError) as exc:
        raise FeedError(f"{path}: {exc}") from None
    if head.get("list") != entry["name"] or head.get("schema_version") != FORMAT or head.get("sources") != entry["sources"] or not files._ascending(ids):
        raise FeedError(f"{path}: the header or the order of the lines is wrong")
    return head, dict(zip(ids, lines))


def load_manifest(directory: Path) -> dict[str, dict[str, Any]]:
    """Name -> entry of the lists in a directory, {} when it has no manifest."""
    path = Path(directory) / MANIFEST
    if not path.is_file():
        return {}
    try:
        document = read_json(path)
        if document["format"] != MANIFEST_FORMAT:
            raise ValueError("another format")
        return {entry["name"]: entry for entry in document["lists"]}
    except (ValueError, KeyError, TypeError) as exc:
        raise PipelineError(f"{path} is no manifest of lists: {exc}") from None


# --- all of them ----------------------------------------------------------------------------


@dataclass
class State:
    """What happened to one list in this run."""

    name: str
    status: str = "new"  # new, same, kept or missing
    message: str = ""
    before: int = 0
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    entry: dict[str, Any] | None = None
    left_out: list[dict[str, Any]] = field(default_factory=list)
    terms: list[str] = field(default_factory=list)  # what is new about the pages with the terms


def _one(name: str, spec: Spec, staging: Path, before: Path, old: dict[str, Any] | None, known: register.Register, downloads: Downloads, accepted: bool, jobs: int, now: datetime) -> State:
    state = State(name)
    for identifier in spec.sources:
        source = known.get(identifier)
        if source.closed:
            raise FeedError(f"{name}: {source.why_not()}")
    sources = Sources(known, downloads, now)
    made = spec.make(sources, jobs)
    made.check(name, spec.least)
    if made.time and len(spec.sources) == 1:
        # What the data says about itself is better than the date of the file.
        sources.times.clear()
        sources.saw(spec.sources[0], made.time)
    head = header(name, spec, known, sources.times)
    if old is not None:
        _, lines = read(before, old)
        for source in old["sources"]:
            time = sources.times.get(source["id"])
            if time is not None and parse_rfc3339(time) < parse_rfc3339(source["time"]):
                raise FeedError(f"{name}: {source['id']} is from {time} and the list before was made from {source['time']}. A source must not go back")
        state.before = len(lines)
        state.added = sorted(made.lines.keys() - lines.keys())
        state.removed = sorted(lines.keys() - made.lines.keys())
        state.changed = sorted(key for key in lines.keys() & made.lines.keys() if lines[key] != made.lines[key])
        if len(made.lines) < len(lines) * (1 - bundle_report.MAX_MOVE) and not accepted:
            raise FeedError(f"{name}: the list would shrink from {len(lines)} to {len(made.lines)} lines. When that is right, name it with --accept-move {name}")
        if not (state.added or state.removed or state.changed):
            state.status = "same"
    state.entry = write(staging, name, head, made.lines)
    state.left_out = made.unusable.as_list() + made.notes.as_list()
    for identifier in spec.sources:
        raw, new = sources.notice(identifier)
        if new:
            state.terms.append(f"{identifier}: {new}")
        if "keep the notice" in known.get(identifier).data["duties"]:
            target, older = (directory / "notices" / f"{identifier}.txt" for directory in (staging, before))
            target.parent.mkdir(exist_ok=True)
            if raw is None and older.is_file():
                raw = older.read_bytes()
            if raw is not None:
                target.write_bytes(raw)
    return state


def _keep(state: State, old: dict[str, Any] | None, staging: Path, before: Path) -> None:
    if old is None:
        state.status = "missing"
        return
    read(before, old)  # a damaged file is not carried on
    state.status, state.entry = "kept", old
    for name in (path_of(state.name), *(f"notices/{s['id']}.txt" for s in old["sources"])):
        if (before / name).is_file():
            (staging / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(before / name, staging / name)


def build(out: Path, *, downloads: Downloads, only: tuple[str, ...] = (), accept_moves: tuple[str, ...] = (), jobs: int = 1, now: datetime | None = None, known: register.Register | None = None) -> dict[str, Any]:
    """Write the lists to out and return a summary. Lists that are not in only are carried over from out."""
    out, moment, known = Path(out), now or utc_now(), known or register.load()
    unknown = [name for name in (*only, *accept_moves) if name not in LISTS]
    if unknown:
        raise PipelineError(f"unknown list: {', '.join(unknown)}. Known are {', '.join(LISTS)}")
    if out.exists() and any(out.iterdir()) and not (out / MANIFEST).is_file():
        raise PipelineError(f"{out} is not empty and holds no {MANIFEST}. It is not overwritten")
    before = load_manifest(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    states: list[State] = []
    with tempfile.TemporaryDirectory(prefix=".provaforge-lists-", dir=out.parent) as name:
        staging = Path(name) / "new"
        staging.mkdir()
        for listed, spec in LISTS.items():
            old = before.get(listed)
            if only and listed not in only:
                state = State(listed, message="not asked for in this run")
                _keep(state, old, staging, out)
            else:
                try:
                    state = _one(listed, spec, staging, out, old, known, downloads, listed in accept_moves, jobs, moment)
                except (FeedError, register.NotAllowed) as exc:
                    state = State(listed, message=str(exc))
                    _keep(state, old, staging, out)
                    loud_warning(f"lists: {exc}. " + ("The list from the last run stays." if old else "There is no older list to keep."))
            states.append(state)
        entries = [state.entry for state in states if state.entry]
        if not entries:
            raise PipelineError("no list could be made and there is nothing to keep. Nothing was written")
        (staging / MANIFEST).write_bytes(pretty_json({"format": MANIFEST_FORMAT, "lists": entries}))
        text = render(states, known)
        (staging / REPORT).write_text(text, encoding="utf-8")
        if out.exists():
            out.rename(Path(name) / "old")
        staging.rename(out)
    return {
        "out": str(out),
        "report": str(out / REPORT),
        "lists": {s.name: s.status + (f": {s.message}" if s.message else f", {s.entry['records']} lines" if s.entry else "") for s in states},
        "bytes": sum(e["size"] for e in entries),
        "failed": [s.name for s in states if s.message and (not only or s.name in only)],
    }


def render(states: list[State], known: register.Register) -> str:
    """report.md"""
    lines = ["# Lists: what changed", "", "| List | State | Lines | New | Gone | Changed | Data from |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for state in states:
        entry = state.entry
        times = ", ".join(f"{s['id']} {s['time'][:10]}" for s in entry["sources"]) if entry else "-"
        lines.append(f"| {state.name} | {state.status} | {entry['records'] if entry else 0} | {len(state.added)} | {len(state.removed)} | {len(state.changed)} | {times} |")
    lines.append("")
    for state in states:
        lines += [f"## {state.name}", ""]
        if state.message:
            lines += [f"{state.message}.", ""]
        if state.entry:
            lines += [*(f"- {s['attribution']}" for s in state.entry["sources"]), ""]
        for word, ids in (("New", state.added if state.before else []), ("Gone", state.removed), ("Changed", state.changed)):
            if ids:
                lines += [f"{word}: {', '.join(f'`{_safe(i)}`' for i in ids[:20])}" + (f" and {len(ids) - 20} more" if len(ids) > 20 else ""), ""]
        if state.terms:
            lines += ["About the terms:", "", *(f"- {_safe(line)}" for line in state.terms), ""]
        if state.left_out:
            lines += ["Read and not used:", "", *(f"- {n['count']} times {n['reason']}, for example `{_safe(n['examples'][0])}`" for n in state.left_out), ""]
    return "\n".join(lines)


def _safe(value: str) -> str:
    """Text of a source inside a code span."""
    return value.replace("`", "'").replace("\n", " ")[:160]
