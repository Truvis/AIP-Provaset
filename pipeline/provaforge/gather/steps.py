"""The steps of a run. Each one reads from its sources, writes one directory of rows files, and says what became of every source.

A step runs in a process of its own (run.py): its memory is given back at the end, and one that dies takes nothing with
it. It writes into a new directory, and only a step that came to its end puts that in the place of the old one. So a
source that does not answer today leaves the rows of yesterday where they are.

What is asked for one by one is worked out from the CVE List, and nobody keeps a list by hand:

    Cisco      the notices that a record about one of our systems, or about an attacked flaw, points to and that Cisco's
               own list of files lacks
    Fortinet   every notice that a record points to. For attacked flaws the page for people as well
    Palo Alto  the records about PAN-OS whose notice has a number of its own
    NVD        the attacked flaws of five makers whose notices no program can read
"""

from __future__ import annotations

import errno
import gzip
import json
import re
import shutil
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable

from .. import config, register
from ..advisories import cisco, cvrf, document, f5, fortinet, network, nvd, paloalto, sonicwall
from ..advisories.publishers import PUBLISHERS
from ..advisories.shelf import Filled, Listed, Shelf, name_of
from ..bundles import readers
from ..bundles.download import Downloads
from ..bundles.model import STRANGE, FeedError, Notes, strange
from ..cvelist import boxes, devices, programs as on_windows, texts, vmware, write
from ..cvelist.record import Read, records
from ..lists import build as lists, rows as lists_rows
from ..microsoft import __main__ as microsoft
from ..programs import write as programs
from ..util import PipelineError, info, parse_json, read_json, utc_now, write_bytes_atomic, write_json
from .cvelist import Store
from .kinds import NETWORK, PROGRAMS, WINDOWS

NEW, KEPT, MISSING = "new", "kept", "missing"
CVE_LIST = "cve-list"
_CISCO_NOTICE = re.compile(rb"cisco-sa-[a-zA-Z0-9-]+")
_FORTINET_NOTICE = re.compile(rb"FG-IR-[0-9]{2}-[0-9]{1,4}(?![0-9])", re.IGNORECASE)
# The makers of nvd._PRODUCTS, as CISA writes them.
_NVD_MAKERS = {"citrix", "ivanti", "pulse secure", "mobileiron", "f5"}
# Their products that we do not read. Any other name is asked about.
_NVD_OTHERS = re.compile(r"content collaboration|session recording|sharefile|storefront|workspace app|^sd-wan|guardrails|cloud services? appliance|endpoint manager \(epm\)|sentry|virtual traffic manager", re.IGNORECASE)
ONCE_A_DAY = timedelta(hours=20)


@dataclass
class Source:
    """What became of one source in this run."""

    id: str
    name: str  # for a person
    feeds: list[str]  # the names under which files carry its data
    status: str = NEW
    message: str = ""  # why it was not read. One sentence without its end
    time: str = ""  # from when its data is


@dataclass
class Context:
    """Where a run works, and how it reaches the network."""

    work: Path
    offline: bool = False
    accept: tuple[str, ...] = ()  # lists of makers that may shrink
    now: datetime = field(default_factory=utc_now)
    net: dict[str, Any] = field(default_factory=dict)  # for tests: transport, sleep, policy
    least: int | None = None  # for tests: the fewest records of a CVE List that is believed

    @property
    def feeds(self) -> Path:
        return self.work / "feeds"

    def store(self) -> Store:
        return Store(self.work / "cvelist", **self.net, **({"least": self.least} if self.least is not None else {}))

    def shelf(self, *, offline: bool = True) -> Shelf:
        return Shelf(self.work / "notices", offline=offline or self.offline, **self.net)

    def downloads(self, pause: float = 0) -> Downloads:
        return Downloads(self.feeds, offline=self.offline, pause_seconds=pause, **self.net)

    def attacked(self) -> dict[str, tuple[str, str]]:
        """Attacked flaw -> (maker, product) in the words of CISA. {} when the list was never read."""
        try:
            return {item["cveID"].removeprefix("CVE-"): (item["vendorProject"].strip().lower(), item["product"].strip()) for item in read_json(self.work / "kev.json")["vulnerabilities"]}
        except (OSError, ValueError, KeyError):
            return {}


WRONG = (PipelineError, FeedError, MemoryError, OSError, *STRANGE)  # what a step turns into a sentence. Anything else is a mistake of this program


def why(exc: BaseException) -> str:
    """What went wrong, for a person."""
    if isinstance(exc, MemoryError):
        return "this machine has not enough memory for it"
    if isinstance(exc, OSError):
        return "the disk is full" if exc.errno == errno.ENOSPC else str(exc)
    return str(exc) if isinstance(exc, (PipelineError, FeedError)) else f"it has another structure than the one that is known: {strange(exc)}"


def put(directory: Path, make: Callable[[Path], Any]) -> Any:
    """Let make() fill a new directory and put that in the place of the old one. When make() fails the old one stays."""
    new, old = directory.with_name(f".new-{directory.name}"), directory.with_name(f".old-{directory.name}")
    if old.exists() and not directory.exists():
        old.rename(directory)  # a run was cut off between the two lines at the end
    for left in (new, old):
        shutil.rmtree(left, ignore_errors=True)
    new.parent.mkdir(parents=True, exist_ok=True)
    try:
        done = make(new)
        if directory.exists():
            directory.rename(old)
        new.rename(directory)
    finally:
        shutil.rmtree(new, ignore_errors=True)
        if old.exists() and not directory.exists():
            old.rename(directory)
        shutil.rmtree(old, ignore_errors=True)
    return done


# --- the CVE List -------------------------------------------------------------------------------


def cve_list(ctx: Context) -> list[Source]:
    out, store = Source(CVE_LIST, "the CVE List", ["cve-list", "cve-record"]), ctx.store()
    try:
        if not ctx.offline:
            done = store.bring_up_to_date()
            info(f"cve-list: {done.changed} records {'in the whole list' if done.whole else 'changed'}, known up to {done.time}")
    except WRONG as exc:
        out.message = why(exc)
        out.status = KEPT if store.state() else MISSING
    finally:
        store.close()
    if state := store.state():
        out.time = state["time"]
    return [out]


def _pointed(ctx: Context, form: re.Pattern[bytes], only: Callable[[str], bool]) -> set[str]:
    """The numbers of notices in the records of the CVE List, of those flaws that only() names."""
    store, found = ctx.store(), set()
    for path in (store.records, store.texts()):
        with gzip.open(path, "rb") as handle:
            for line in handle:
                if numbers := form.findall(line):
                    cve = re.search(rb'"(?:id":"|cveId":"CVE-)([0-9]{4}-[0-9]{4,})"', line)
                    if cve and only(cve.group(1).decode()):
                        found.update(number.decode() for number in numbers)
    return found


# --- the makers of network systems ----------------------------------------------------------------


def _reads(form: Callable[[bytes], Any]) -> Callable[[str, bytes], bool]:
    def readable(url: str, raw: bytes) -> bool:
        try:
            form(raw)
        except STRANGE:
            return False
        except FeedError:
            return False
        return True

    return readable


def _some(items: Iterable[Any]) -> None:
    if not list(items):
        raise ValueError("nothing in it can be read")


def _fortinet_readable(url: str, raw: bytes) -> bool:
    if "/cvrf/" in url:
        return _reads(cvrf.read)(url, raw)
    if url.endswith(".json"):
        return _reads(lambda r: document.read(fortinet.mend(parse_json(r))))(url, raw)
    return _reads(lambda r: _some(fortinet.from_page(r)))(url, raw)


_READABLE: dict[str, Callable[[str, bytes], bool]] = {
    "cisco": lambda url, raw: _reads(cvrf.read if url.endswith(".xml") else lambda r: document.read(parse_json(r)))(url, raw),
    "panw": _reads(lambda r: list(paloalto.read(parse_json(r)))),
    "fortinet": _fortinet_readable,
    "sonicwall": _reads(lambda r: _some(sonicwall.read(parse_json(r), Notes()))),
    "f5": _reads(lambda r: f5.read([r])),
    "virten": lambda url, raw: _reads(lambda r: vmware.releases(url, r))(url, raw),
    "nvd": _reads(lambda r: list(nvd.read(parse_json(r)))),
}
_MAKERS = {
    "cisco": ("Cisco", cisco.FEED), "panw": ("Palo Alto Networks", paloalto.FEED), "fortinet": ("Fortinet", fortinet.FEED), "sonicwall": ("SonicWall", sonicwall.FEED),
    "f5": ("F5, release notes of BIG-IP", f5.FEED), "virten": ("the list of VMware's releases at virten.net", vmware.FEED), "nvd": ("the NVD", nvd.FEED),
}  # fmt: skip
_FILES = {"virten": (vmware.VCENTER_URL, vmware.ESXI_URL), "sonicwall": (sonicwall.URL,), "f5": f5.URLS}


def _bare(url: str) -> str:
    """The name of a notice without its year and its ending."""
    return re.sub(r"(?:_cvrf\.xml|\.json)$", "", name_of(url).partition("--")[2]).lower()


def _fetch(ctx: Context, maker: str, fetch: Callable[[Shelf], list[Filled]]) -> Source:
    """Fetch the notices of one maker, and say in a sentence what is missing."""
    name, feed = _MAKERS[maker]
    out, shelf = Source(maker, name, [feed]), ctx.shelf(offline=False)
    if ctx.offline:
        out.time = shelf.time(maker)
        out.status = NEW if out.time else MISSING
        out.message = "" if out.time else "this run opens no connection, and nothing is on disk"
        return out
    wrong = []
    try:
        if damaged := shelf.heal(maker):
            info(f"{maker}: {damaged} damaged documents are fetched again")
        for done in fetch(shelf):
            info(f"{maker}: {done.listed} named, {done.asked} asked for, {done.new} new")
            if done.stopped:
                wrong.append(f"{done.stopped}. {done.left} notices are still to come, and the next run goes on there")
            if done.refused:
                wrong.append(f"{len(done.refused)} documents came in a form that is not known, for example {done.refused[0]}. The copies from before are used")
    except WRONG as exc:
        wrong.append(why(exc))
    finally:
        shelf.close()
    out.time, out.message = shelf.time(maker), "; ".join(wrong)
    if wrong:
        out.status = KEPT if out.time else MISSING
    return out


def notices_of_cisco(ctx: Context) -> list[Source]:
    def fetch(shelf: Shelf) -> list[Filled]:
        reader, attacked = devices.Reader(), ctx.attacked()
        for record in records(ctx.store().records, Read()):
            if record.cna == "cisco":
                reader.take(record)
        ours = {cve for system in devices.SYSTEMS if "cisco" in system.cnas for cve in reader.said[system.id]}
        first = {name.lower() for name in _pointed(ctx, _CISCO_NOTICE, lambda cve: cve in ours or cve in attacked)}
        wanted = shelf.listed(PUBLISHERS["cisco"])
        there = {_bare(one.url) for one in wanted}
        wanted += [Listed(cisco.CVRF_URL.format(name=name), "once") for name in sorted(first - there)]
        wanted.sort(key=lambda one: _bare(one.url) not in first)  # what matters most comes first, the rest from new to old
        return [shelf.fill(PUBLISHERS["cisco"], wanted, readable=_READABLE["cisco"])]

    return [_fetch(ctx, "cisco", fetch)]


def notices_of_paloalto(ctx: Context) -> list[Source]:
    def fetch(shelf: Shelf) -> list[Filled]:
        about = {f"cve-{r.id}" for r in records(ctx.store().records, Read()) if r.cna == "palo_alto" and any("pan-os" in str(e.get("product")).lower() for e in r.affected)}
        wanted = shelf.listed(PUBLISHERS["panw"])
        wanted += paloalto.wanted(about, {_bare(one.url) for one in wanted})
        wanted.sort(key=lambda one: _bare(one.url) not in about)
        return [shelf.fill(PUBLISHERS["panw"], wanted, readable=_READABLE["panw"])]

    return [_fetch(ctx, "panw", fetch)]


def notices_of_fortinet(ctx: Context) -> list[Source]:
    def fetch(shelf: Shelf) -> list[Filled]:
        maker, attacked, readable = PUBLISHERS["fortinet"], ctx.attacked(), _READABLE["fortinet"]
        told = fortinet.wanted(_pointed(ctx, _FORTINET_NOTICE, lambda cve: True))
        urgent = fortinet.numbers(_pointed(ctx, _FORTINET_NOTICE, lambda cve: cve in attacked))
        told.sort(key=lambda one: one.url.rpartition("/")[2] not in urgent)
        done = [shelf.fill(maker, told, readable=readable, guessed=True)]
        if not done[-1].stopped:
            month = ctx.now.strftime("%Y-%m")
            done.append(shelf.fill(maker, [Listed(fortinet.PAGE_URL.format(number=number), month) for number in urgent], readable=readable))
        if not done[-1].stopped:
            done.append(shelf.fill(maker, fortinet.csaf_wanted(shelf.documents("fortinet")), readable=readable, guessed=True))
        return done

    return [_fetch(ctx, "fortinet", fetch)]


def single_files(ctx: Context) -> list[Source]:
    """The makers that give everything in a few files, asked for once a day."""
    day = ctx.now.date().isoformat()

    def one(maker: str) -> Source:
        return _fetch(ctx, maker, lambda shelf: [shelf.fill(PUBLISHERS[maker], [Listed(url, day) for url in _FILES[maker]], readable=_READABLE[maker])])

    return [one(maker) for maker in _FILES]


def network_rows(ctx: Context) -> list[Source]:
    """The files about network systems and virtualisation, from the CVE List and the notices on disk."""
    store, shelf, attacked = ctx.store(), ctx.shelf(), ctx.attacked()
    time, asked = store.state(), []
    if time is None:
        raise FeedError("there is no copy of the CVE List")

    def make(directory: Path) -> None:
        left_out: tuple[str, ...] = ()
        try:
            builds = network.builds(shelf)
        except FeedError as exc:
            # Without the numbers of the builds a repair of VMware has only a name. No new rows then, and the old ones stay.
            builds, left_out = vmware.Builds(), ("esxi", "vcenter")
            asked.append(Source("virten", _MAKERS["virten"][0], [vmware.FEED], KEPT, f"{exc}. There are no new rows about ESXi and vCenter"))
        reader = devices.Reader(builds)
        for record in records(store.records, Read()):
            reader.take(record)
        boxes.merge(reader, boxes.typed())
        merged = network.merge(shelf, reader, [cisco.FEED, paloalto.FEED, fortinet.FEED, sonicwall.FEED])
        # Every one, and not only those that nobody else gives a version: a record can name Connect Secure and say nothing about
        # Policy Secure. The merge takes from the NVD only what no other source has.
        listed = {f"CVE-{cve}" for cve, (maker, product) in attacked.items() if maker in _NVD_MAKERS and not _NVD_OTHERS.search(product)}
        asked.append(_fetch(ctx, "nvd", lambda online: [online.fill(PUBLISHERS["nvd"], nvd.wanted(listed, ctx.now.strftime("%Y-%m")), readable=_READABLE["nvd"])]))
        merged += network.merge(shelf, reader, [nvd.FEED, f5.FEED])
        said, times = network.told(shelf, merged)
        boxes.merge(reader, boxes.typed(), last=True)
        write.write_devices(directory, reader, time["time"], {"makers": said}, times)
        for system in left_out:
            (directory / "rows" / f"{system}-all.jsonl.gz").unlink(missing_ok=True)

    put(ctx.work / "rows" / "network", make)
    return asked


# --- Microsoft ------------------------------------------------------------------------------------


def _microsoft(ctx: Context, part: str, name: str) -> list[Source]:
    out = Source(f"microsoft-{part}", name, ["msrc-cvrf"])
    downloads = ctx.downloads(pause=2)
    try:
        sources = lists.Sources(register.load(), downloads, ctx.now)
        summary = put(ctx.work / "rows" / f"microsoft-{part}", lambda directory: microsoft.make(sources, ctx.store().records, directory, (part,)))
        out.time = sources.times[lists.MSRC]
        if summary["failed"]:
            out.status, out.message = KEPT, "; ".join(f"{product}: {reason}" for product, reason in summary["failed"].items())
    except WRONG as exc:
        out.status, out.message = KEPT, why(exc)
    finally:
        downloads.close()
    return [_or_missing(ctx, out, f"microsoft-{part}")]


def _or_missing(ctx: Context, source: Source, directory: str) -> Source:
    if source.status == KEPT and not (ctx.work / "rows" / directory).is_dir():
        source.status = MISSING
    return source


def microsoft_windows(ctx: Context) -> list[Source]:
    return _microsoft(ctx, microsoft.WINDOWS, "Microsoft, about Windows")


def microsoft_products(ctx: Context) -> list[Source]:
    return _microsoft(ctx, microsoft.PRODUCTS, "Microsoft, about its products")


# --- programs and libraries -------------------------------------------------------------------------


def programs_rows(ctx: Context) -> list[Source]:
    """The files about programs and libraries that are made from the CVE List and the typed lines."""
    store = ctx.store()
    state = store.state()
    if state is None:
        raise FeedError("there is no copy of the CVE List")

    def windows(directory: Path) -> None:
        reader = on_windows.Reader()
        for record in records(store.records, Read()):
            reader.take(record)
        on_windows.write(write.check_directory(directory), reader, state["time"])

    put(ctx.work / "rows" / "windows-programs", windows)
    put(ctx.work / "rows" / "programs", lambda directory: programs.write(store.records, directory, state["time"], least=0))
    return []


_LISTS = {
    "maker-atlassian": "Atlassian", "maker-tomcat": "Apache Tomcat", "maker-httpd": "Apache HTTP Server", "maker-curl": "curl", "maker-postgresql": "PostgreSQL",
    "maker-mozilla": "Mozilla", "maker-zimbra": "Zimbra", "maker-apple": "Apple's releases of macOS (SOFA)",
}  # fmt: skip


def lists_of_makers(ctx: Context) -> list[Source]:
    """What the makers of programs publish about their versions."""
    downloads, where = ctx.downloads(pause=1), ctx.work / "lists"
    try:
        done = lists.build(where, downloads=downloads, only=tuple(lists_rows.TRAIN), accept_moves=tuple(name for name in ctx.accept if name in lists_rows.TRAIN), now=ctx.now)["lists"]
    except WRONG as exc:
        done = {name: f"{KEPT}: {why(exc)}" for name in lists_rows.TRAIN}
    finally:
        downloads.close()
    entries, out = lists.load_manifest(where), []
    for name in lists_rows.TRAIN:
        status, _, reason = str(done.get(name, "")).partition(": ")
        one = Source(name, _LISTS[name], [name], time=entries[name]["sources"][0]["time"] if name in entries else "")
        if status in (KEPT, MISSING):
            one.status, one.message = status if name in entries else MISSING, reason.removeprefix(f"{name}: ")
        out.append(one)
    if entries:
        store = ctx.store()
        put(ctx.work / "rows" / "makers", lambda directory: lists_rows.write(where, directory, archive=store.records if store.state() else None))
    return out


# --- titles -----------------------------------------------------------------------------------------


def titles(ctx: Context) -> list[Source]:
    """Titles and severities of every flaw that a file of this run names."""
    store = ctx.store()
    if directories := directories_of(ctx.work):
        texts.write(store.records, directories, ready=store.texts())
    return []


def directories_of(work: Path) -> list[Path]:
    """The directories with rows files that some run has finished."""
    return sorted(path for path in (Path(work) / "rows").glob("[a-z]*") if any(path.glob("rows/*.jsonl.gz")))


def attacked_flaws(ctx: Context) -> list[Source]:
    """CISA's list. Only for the order in which the notices are asked for: the content gets it from "provaforge bundle"."""
    downloads = ctx.downloads()
    try:
        raw = downloads.path(downloads.get(config.KEV_URL, config.MAX_SMALL_FEED_BYTES))
        readers.read_kev(raw)
        write_bytes_atomic(ctx.work / "kev.json", raw.read_bytes())
    except WRONG as exc:
        info(f"kev: {why(exc)}. The list from before is used for the order")
    finally:
        downloads.close()
    return []


@dataclass(frozen=True)
class Step:
    """One process of a run."""

    id: str
    run: Callable[[Context], list[Source]]
    kinds: tuple[str, ...]
    name: str  # for a person, when the process dies
    after: tuple[str, ...] = ()
    keeps: tuple[str, ...] = ()  # what in work/ is there when it has ended well before. Without a name: rows/ and notices/ with its id


ALL = (PROGRAMS, WINDOWS, NETWORK)
STEPS = {step.id: step for step in (
    Step("attacked", attacked_flaws, (NETWORK,), "the list of attacked flaws", keeps=("kev.json",)),
    Step("cve-list", cve_list, ALL, "the CVE List", keeps=("cvelist/state.json",)),
    Step("cisco", notices_of_cisco, (NETWORK,), "Cisco", ("cve-list", "attacked")),
    Step("panw", notices_of_paloalto, (NETWORK,), "Palo Alto Networks", ("cve-list",)),
    Step("fortinet", notices_of_fortinet, (NETWORK,), "Fortinet", ("cve-list", "attacked")),
    Step("files", single_files, (NETWORK,), "SonicWall, F5 and VMware", keeps=("notices/sonicwall", "notices/f5", "notices/virten")),
    Step("network", network_rows, (NETWORK,), "the rows about network systems", ("cisco", "panw", "fortinet", "files")),
    Step("microsoft-windows", microsoft_windows, (WINDOWS,), "Microsoft, about Windows", ("cve-list",)),
    Step("microsoft-products", microsoft_products, (WINDOWS,), "Microsoft, about its products", ("microsoft-windows",)),
    Step("programs", programs_rows, (PROGRAMS,), "the rows about programs and libraries", ("cve-list",)),
    Step("makers", lists_of_makers, (PROGRAMS,), "the lists of the makers of programs", ("cve-list",)),
    # Not "titles": that is the name of the list that "provaforge bundle" makes of them.
    Step("texts", titles, ALL, "titles and severities", ("network", "microsoft-products", "programs", "makers"), ("cvelist/state.json",)),
)}  # fmt: skip


def names() -> frozenset[str]:
    """Every id that a source of a run can have. The change report of a batch takes no other name."""
    return frozenset({CVE_LIST, *STEPS, *_MAKERS, *_LISTS})


def called(name: str) -> str:
    """What a person calls a source of a run."""
    return _LISTS.get(name) or (_MAKERS[name][0] if name in _MAKERS else STEPS[name].name if name in STEPS else name)


def write_result(path: Path, sources: list[Source]) -> None:
    write_json(path, [asdict(source) for source in sources])


def read_result(path: Path) -> list[Source]:
    return [Source(**entry) for entry in json.loads(path.read_text(encoding="utf-8"))]
