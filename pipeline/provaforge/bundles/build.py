""""provaforge bundle": read the feeds, write the bundles, compare them with the ones in use, write the report.

The output directory gets

    rows/<distro>-<release>.jsonl.gz, meta/<year>.jsonl.gz, signals.json.gz, attacks/<list>.jsonl.gz
    manifest.json   the index entries of these files, and where the data came from
    report.md       the change report (report.py)

A feed stands for itself. When it cannot be fetched, is cut off, has another
structure, is older than the data in use or has shrunk by more than a tenth,
its bundles in use are copied over unchanged, the report says so, and the other
feeds go on. Nothing in here signs anything or changes the content directory.
"""

from __future__ import annotations

import re
import shutil
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from .. import config, platforms, schemas, signing, versions
from ..applies import carry
from ..applies import debian as kernels
from ..applies import write as applies
from ..cvelist import texts
from ..feeds import alpine, debian, redhat_vex, suse_oval, updateinfo
from ..gather.kinds import KINDS, kind_of
from ..kernelparts import write as kernelparts
from ..util import PipelineError, info, loud_warning, now_at, parse_json, parse_rfc3339, pretty_json, rfc3339, sha256_hex, utc_now, warn
from . import amazon, attacks, elts, files, makers, meta, published, readers, rebuilds, report, summary, suse, suse_osv
from .download import Downloads, Stored
from .model import NOT_AFFECTED, STRANGE, UNFIXED, FeedData, FeedError, Notes, ReleaseRows, short_id, strange

MANIFEST = "manifest.json"
REPORT = "report.md"
MANIFEST_FORMAT = 4

# A server whose clock is a little ahead is no reason to leave its feed out.
CLOCK_SKEW = timedelta(hours=1)

DEBIAN, UBUNTU, REDHAT, ALPINE, KEV = "debian", "ubuntu", "redhat", "alpine", "kev"
# Lists about attacks (attacks.py). They come after the rows: of the flaws in the
# CVE records only those are kept that a row or a detection names.
ATTACK, MAPPING, VULNRICHMENT = "attack", "ctid", "vulnrichment"
LISTS = (ATTACK, KEV, MAPPING, VULNRICHMENT)
# The file about the parts of the kernel. It comes with --prepared and is no feed that a run asks for.
KERNEL = "kernel"
APPLIES = "applies"
ALMALINUX, ROCKY, AZURELINUX, SUSE, AMAZON, ELTS = "almalinux", "rocky", "azurelinux", "suse", "amazon", "elts"
FEEDS = (DEBIAN, UBUNTU, REDHAT, ALPINE, ALMALINUX, ROCKY, AZURELINUX, SUSE, AMAZON, ELTS, *LISTS)
# The distributions of a feed that has another name than its only one.
DISTROS = {AZURELINUX: ("mariner", "azurelinux"), SUSE: ("sles", "sles_sap", "sled", "sl-micro", "sle-micro", "opensuse-leap", "opensuse-tumbleweed"), AMAZON: (amazon.AMAZON,)}

# The distribution in the files of a feed that is called otherwise. _wanted asks for the names of DISTROS only.
_IN_FILES = {REDHAT: ("rhel",), ELTS: (elts.DISTRO,), **DISTROS}

# What the header of a file says, per feed. "{id}" stands for the CVE id.
HEADERS: dict[str, dict[str, str]] = {
    DEBIAN: {"feed": debian.SOURCE_NAME, "url": config.DEBIAN_TRACKER_CVE_URL, "licence": debian.LICENCE, "ecosystem": versions.DEB},
    UBUNTU: {"feed": "ubuntu-osv", "url": "https://ubuntu.com/security/{id}", "licence": "CC-BY-SA-4.0, attribution: Canonical Ltd.", "ecosystem": versions.DEB},
    REDHAT: {"feed": redhat_vex.SOURCE_NAME, "url": "https://access.redhat.com/security/cve/{id}", "licence": redhat_vex.LICENCE, "ecosystem": versions.RPM},
    ALPINE: {"feed": alpine.SOURCE_NAME, "url": "https://security.alpinelinux.org/vuln/{id}", "licence": "CC-BY-SA-4.0, attribution: Alpine Linux", "ecosystem": versions.APK},
    ATTACK: {"feed": attacks.ATTACK}, MAPPING: {"feed": attacks.MAPPING}, VULNRICHMENT: {"feed": attacks.SSVC},
    ALMALINUX: {"feed": "almalinux-errata", "url": "https://osv.dev/list?ecosystem=AlmaLinux&q={id}", "licence": "unstated at the file. AlmaLinux gives the same data to OSV under MIT", "ecosystem": versions.RPM},
    ROCKY: {"feed": updateinfo.SOURCE_NAME, "url": "https://apollo.build.resf.org/api/v3/advisories/?cve={id}", "licence": updateinfo.LICENCE, "ecosystem": versions.RPM},
    AZURELINUX: {"feed": "azurelinux-osv", "url": "https://osv.dev/list?ecosystem=Azure%20Linux&q={id}", "licence": "MIT, attribution: Microsoft Corporation", "ecosystem": versions.RPM},
    SUSE: {"feed": suse_oval.SOURCE_NAME, "url": "https://www.suse.com/security/cve/{id}/", "licence": f"{suse_oval.LICENCE}. From https://www.suse.com/support/security/oval/, completed with SUSE's records at https://osv.dev", "ecosystem": versions.RPM},
    AMAZON: {"feed": amazon.SOURCE_NAME, "url": "https://explore.alas.aws.amazon.com/{id}.html", "licence": amazon.LICENCE, "ecosystem": versions.RPM},
    ELTS: {"feed": elts.SOURCE_NAME, "url": "https://deb.freexian.com/extended-lts/tracker/{id}", "licence": elts.LICENCE, "ecosystem": versions.DEB},
    KEV: {"feed": "cisa-kev", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "licence": "CC0-1.0"},
}
# What stands in for a feed that cannot be read when there are no older rows of it.
SECOND = {SUSE: {**HEADERS[SUSE], "feed": suse_osv.SOURCE_NAME, "licence": suse_osv.LICENCE}}
# The name of a feed in the file of a release about which it names no open flaw at all, only updates.
# FIXES_ONLY holds these and the other feeds that name only flaws with an update. A CVE without a row can be open on the
# host, so their files are never complete. internal/rows/fixesonly.go has the same table for the text of a report, and
# signing.WHOLE the feeds that are not in it.
UPDATES_ONLY = {suse_oval.SOURCE_NAME: suse_oval.UPDATES_ONLY_NAME}
FIXES_ONLY = {*UPDATES_ONLY.values(), *(head["feed"] for head in SECOND.values()), *(HEADERS[f]["feed"] for f in (AMAZON, ALMALINUX, ROCKY, ALPINE))}
# SUSE makes its files anew once a day. A second run on one day takes the copy that is there.
ONCE_A_DAY = timedelta(hours=20)
LEAP = "openSUSE"  # the archive that has Leap
SUBSCRIPTIONS = {UBUNTU: "Ubuntu Pro", SUSE: "SUSE long-term support (LTSS)"}
_VEX_ARCHIVE = r"csaf_vex_[0-9]{4}-[0-9]{2}-[0-9]{2}\.tar\.zst"


@dataclass
class FeedState:
    """What happened to one feed in this run. Goes into the manifest."""

    name: str
    label: str  # the name, for Alpine with the release
    feed: str
    status: str = "new"  # new, kept or missing
    message: str = ""
    feed_time: str | None = None
    read: bool = True  # False when the list did not arrive. One that arrived and was not taken has a message
    files: list[dict[str, Any]] = field(default_factory=list)
    left_out: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Previous:
    """The signed index in use and its bundles. The signature is checked at release, not here."""

    directory: Path
    index: dict[str, Any]
    sha256: str

    @property
    def bundles(self) -> list[dict[str, Any]]:
        """The bundles that this stage makes. Links to threat reports come from "provaforge intel"."""
        return [e for e in self.index.get("bundles") or [] if e["kind"] != "intel"]

    def of_feed(self, *feeds: str) -> list[dict[str, Any]]:
        """The rows or signals of a feed. The titles name a feed as well, and they are kept on their own."""
        return [e for e in self.bundles if e["feed"] in feeds and e["kind"] != "meta"]


def load_previous(content: Path) -> Previous | None:
    path = Path(content) / "index.json"
    if not path.is_file():
        return None
    raw = path.read_bytes()
    try:
        index = parse_json(raw)
    except ValueError as exc:
        raise PipelineError(f"{path} is not JSON: {exc}") from None
    errors = schemas.schema_errors(schemas.INDEX_REF, index)
    if errors:
        raise PipelineError(f"{path} is no content index: {errors[0]}")
    return Previous(Path(content), index, sha256_hex(raw))


def own_flaws(content: Path) -> set[str]:
    """The CVEs that our own detections answer for, without "CVE-"."""
    out: set[str] = set()
    for path in sorted((content / "detections").glob("*.json")):
        try:
            document = parse_json(path.read_bytes())
            out.update(short for i in (document["id"], *document.get("aliases", [])) if (short := short_id(i)))
        except (ValueError, KeyError, TypeError):
            warn(f"bundle: {path} is no detection and is left out here")
    return out


def rows_head(name: str, feed: str, distro: str, release: str, feed_time: str | None) -> dict[str, Any]:
    """The first line of a rows file that the feed called name has given. feed is the name in the file: the first
    source of the feed, the second one, or the one for updates alone. files.rows_raw adds what the rows need."""
    known = SECOND[name] if name in SECOND and feed == SECOND[name]["feed"] else HEADERS[name]
    head = {
        "kind": "rows", "schema_version": files.FORMAT, "distro": distro, "release": release, "ecosystem": known["ecosystem"],
        "package_kind": "source", "feed": feed, "feed_time": feed_time, "url": known["url"], "licence": known["licence"],
    }
    return {**head, "subscription": SUBSCRIPTIONS[name]} if name in SUBSCRIPTIONS else head


def meta_head(feed: str, licence: str, year: str, feed_time: str | None) -> dict[str, Any]:
    return {"kind": "meta", "schema_version": files.FORMAT, "year": year, "feed": feed, "feed_time": feed_time, "url": meta.URL, "licence": licence}


def signals_head(feed_time: str | None) -> dict[str, Any]:
    known = HEADERS[KEV]
    return {"kind": "signals", "schema_version": files.FORMAT, "feed": known["feed"], "feed_time": feed_time, "url": known["url"], "licence": known["licence"]}


def feeds_of(name: str) -> tuple[str, ...]:
    """Every name that a feed of this program has in the files that it gives."""
    first = HEADERS[name]["feed"]
    second = SECOND[name]["feed"] if name in SECOND else ""
    return tuple(filter(None, (first, UPDATES_ONLY.get(first), second, *([attacks.RECORDS] if name == VULNRICHMENT else []))))


def in_files(name: str) -> tuple[str, ...]:
    """The distributions in the rows files of a feed."""
    return _IN_FILES.get(name, (name,))


def head_of(entry: dict[str, Any], head: dict[str, Any]) -> dict[str, Any] | None:
    """The head that this program writes for an index entry, None when it writes none like it. head is the one that the file has:
    how far its lists of versions go and the form that follows from it are looked at when the rows are read."""
    feed, time = entry["feed"], entry["feed_time"]
    if entry["kind"] == "signals":
        return signals_head(time)
    if entry["kind"] == "meta":
        known = {meta.FEEDS[s]: meta.LICENCES[s] for s in meta.LICENCES} | {makers.CVE_LIST: texts.LICENCE}
        parts = str(entry["licence"]).split("; ")
        return meta_head(feed, entry["licence"], entry["year"], time) if feed in known and len(set(parts)) == len(parts) and set(parts) <= set(known.values()) else None
    if entry["kind"] == attacks.KIND:
        if feed not in attacks.HEADERS:
            return None
        # The day on which the source was asked, and the edition. Each has one form, by the schema.
        return attacks.header_of(feed, time, head.get("read_on", ""), head.get("version", ""))
    if entry["kind"] == KERNEL:  # the trees and the builds behind them are in the change report
        return {**head, "feed": kernelparts.FEED, "feed_time": time, "url": kernelparts.URL, "licence": kernelparts.LICENCE}
    if entry["kind"] == APPLIES:  # the processors and the number of conditions are looked at when it is read
        return {**head, "feed": applies.FEED, "feed_time": time, "url": applies.URLS.get(entry["distro"], ""), "licence": applies.LICENCE}
    if makers.is_header(head):
        return head if makers.known_head(head) else None
    name = next((name for name in HEADERS if name not in LISTS and entry["distro"] in in_files(name) and feed in feeds_of(name)), None)
    if name is None:
        return None
    return {**rows_head(name, feed, entry["distro"], entry["release"], time), **{key: head[key] for key in ("schema_version", "published") if key in head}}


class Builder:
    def __init__(
        self, staging: Path, downloads: Downloads, previous: Previous | None, *, releases: dict[str, tuple[str, ...]],
        accepted: list[str], meta_from: tuple[str, ...], jobs: int, now: datetime,
    ) -> None:
        self.now = now
        self.staging = staging
        self.downloads = downloads
        self.previous = previous
        self.releases = releases
        self.accepted = accepted
        self.meta_from = meta_from
        self.jobs = jobs
        self.states: list[FeedState] = []
        self.entries: list[dict[str, Any]] = []
        self.texts: dict[str, dict[str, dict[str, Any]]] = {}
        self.without_texts: set[str] = set()  # feeds of which a file could not be read
        self.cves: set[str] = set()  # every CVE that can become a finding: some row calls it affected or undetermined
        self.own: set[str] = set()  # those of our own detections
        self._matrix: attacks.Matrix | None = None
        self.raw_total = 0
        self.of_makers: set[str] = set()  # those that a file of format 1.3 names
        self.texts_of_makers: dict[str, dict[str, Any]] = {}
        self.carry = False  # carry what was read about the kernel to its new builds

    # -- fetching ------------------------------------------------------------------------

    def _not_ahead(self, state: FeedState, time: str) -> str:
        """The time a feed gives for itself, never later than now.

        One wrong header would otherwise become the feed_time of a bundle, and
        every correct file that follows would count as older.
        """
        given = parse_rfc3339(time)
        if given > self.now + CLOCK_SKEW:
            raise FeedError(f"{state.name}: the feed says it is from {time}, and that is in the future")
        return rfc3339(min(given, self.now))

    def _get(self, state: FeedState, url: str, max_bytes: int, sha256: str | None = None, every: timedelta | None = None) -> Stored:
        stored = self.downloads.get(url, max_bytes, sha256=sha256, every=every)
        state.files.append({"url": url, "size": stored.size, "sha256": stored.sha256})
        try:
            state.feed_time = max(state.feed_time or "", self._not_ahead(state, stored.time))
        except FeedError:
            # The server would say that nothing changed, and the wrong time would stay.
            self.downloads.forget(stored)
            raise
        info(f"{state.name}: {url}, {stored.size} bytes, last changed {stored.time}")
        return stored

    # -- writing -------------------------------------------------------------------------

    def _write(self, path: str, raw: bytes, records: int, header: dict[str, Any], **extra: Any) -> None:
        entry = files.write(self.staging, path, raw, records, header, **extra)
        self.raw_total += entry["raw_size"]
        self.entries.append(entry)

    def _check_rows(self, state: FeedState, all_rows: list[ReleaseRows]) -> None:
        """Compare with the files in use before anything is written, so that a feed is replaced as a whole or not at all."""
        assert state.feed_time is not None
        old_entries = {e["path"]: e for e in (self.previous.of_feed(state.feed, UPDATES_ONLY.get(state.feed, state.feed)) if self.previous else [])}
        paths = {rows.path for rows in all_rows}
        old_entries = {p: e for p, e in old_entries.items() if p in paths or any(report.group_of(p) == report.group_of(q) for q in paths)}
        if not old_entries:
            return
        newest = max(e["feed_time"] for e in old_entries.values())
        if parse_rfc3339(state.feed_time) < parse_rfc3339(newest):
            raise FeedError(f"{state.name}: the data is from {state.feed_time} and the bundles in use are from {newest}. A feed must not go back")
        before: dict[str, int] = defaultdict(int)
        after: dict[str, int] = defaultdict(int)
        for path, entry in old_entries.items():
            before[report.group_of(path)] += len(files.read_rows(self.previous.directory, entry))  # type: ignore[union-attr]
        for rows in all_rows:
            after[report.group_of(rows.path)] += len(rows)
        for group, count in sorted(before.items()):
            if after[group] < count * (1 - report.MAX_MOVE) and group not in self.accepted:
                raise FeedError(f"{state.name}: {group} would shrink from {count} to {after[group]} rows. When that is right, name it with --accept-move {group}")

    def _write_rows(self, state: FeedState, all_rows: list[ReleaseRows], whole: bool) -> None:
        prepared = []
        for rows in all_rows:
            feed = state.feed if rows.counts()[UNFIXED] else UPDATES_ONLY.get(state.feed, state.feed)
            header = rows_head(state.name, feed, rows.distro, rows.release, state.feed_time)
            prepared.append((rows, header, *files.rows_raw(rows, header)))
        for rows, header, raw, records in prepared:
            self._write(rows.path, raw, records, header, complete=whole and signing.is_complete(header["feed"], rows.distro, rows.release))
            self._count(rows)

    def _count(self, rows: ReleaseRows) -> None:
        for cves in rows.packages.values():
            self.cves.update(cve for cve, statement in cves.items() if statement[0] != NOT_AFFECTED)

    def keep(self, state: FeedState, reason: str, only: Callable[[dict[str, Any]], bool] = lambda entry: True, *, asked: bool = True) -> None:
        """Copy the bundles in use of a feed that could not be read, or that nobody asked for. only chooses among its files."""
        kept = [e for e in (self.previous.of_feed(*feeds_of(state.name)) if self.previous else []) if only(e)]
        state.status, state.message = ("kept" if kept else "missing"), reason[:1000]
        state.read = bool(state.files)
        state.files, state.left_out = [], []
        state.feed_time = max((e["feed_time"] for e in kept), default=None)
        for entry in kept:
            source = self.previous.directory / entry["path"]  # type: ignore[union-attr]
            try:
                if entry["kind"] == "rows":
                    self._count(files.read_rows(self.previous.directory, entry))  # type: ignore[union-attr]
            except FeedError as exc:
                raise PipelineError(f"{reason}. The old bundle cannot be kept either: {exc}") from None
            target = self.staging / entry["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            self.raw_total += entry["raw_size"]
            self.entries.append(dict(entry))
        what = "The old bundles stay in use" if kept else "There are no older bundles to keep, so these platforms have no version data"
        (loud_warning if asked else info)(f"bundle: {reason}. {what}.")

    # -- the feeds -----------------------------------------------------------------------

    def _rows_feed(self, name: str, read: Callable[[FeedState], FeedData], release: str = "", only: Callable[[dict[str, Any]], bool] | None = None) -> None:
        """Read one feed, or one file of it. release says which one, and only which bundles in use belong to it."""
        state = FeedState(name, f"{name} {release}".strip(), HEADERS[name]["feed"])
        self.states.append(state)
        written, raw_total = len(self.entries), self.raw_total
        try:
            try:
                data = read(state)
            except STRANGE as exc:
                raise FeedError(f"the feed has another structure than the one that is known: {strange(exc)}") from None
            self._check_rows(state, data.rows)
            self._write_rows(state, data.rows, data.whole)
        except FeedError as exc:
            for entry in self.entries[written:]:  # a later file of the feed was too large
                (self.staging / entry["path"]).unlink()
            del self.entries[written:]
            self.raw_total = raw_total
            self.keep(state, str(exc), only or (lambda entry: not release or entry["release"] == release))
            self.without_texts.add(name)
            self.texts.pop(name, None)
            return
        state.left_out = data.unusable.as_list() + data.notes.as_list()
        if name not in self.without_texts:
            self.texts.setdefault(name, {}).update(data.meta)

    def debian(self) -> None:
        def read(state: FeedState) -> FeedData:
            stored = self._get(state, config.DEBIAN_TRACKER_DATA_URL, config.MAX_DEBIAN_TRACKER_BYTES)
            return readers.read_debian(self.downloads.path(stored), (*self.releases[DEBIAN], config.DEVELOPMENT[DEBIAN]), known=published.load(DEBIAN))

        self._rows_feed(DEBIAN, read)

    def _ubuntu_vex(self, state: FeedState, cve: str) -> dict[str, Any] | None:
        """The VEX document of a CVE. Without it the scanner says that nobody knows, so one that is missing stops nothing."""
        url = config.UBUNTU_VEX_URL.format(year=cve[:4], id=f"CVE-{cve}")
        try:
            stored = self.downloads.get(url, config.MAX_VEX_DOCUMENT_BYTES)
            state.files.append({"url": stored.url, "size": stored.size, "sha256": stored.sha256})
            document = parse_json(self.downloads.path(stored).read_bytes())
        except (FeedError, OSError, ValueError) as exc:
            warn(f"ubuntu: no VEX document for CVE-{cve}: {exc}")
            return None
        return document if isinstance(document, dict) else None

    def _rows_in_use(self, state: FeedState) -> dict[str, ReleaseRows]:
        out = {}
        for entry in self.previous.of_feed(state.feed) if self.previous else []:
            try:
                out[entry["release"]] = files.read_rows(self.previous.directory, entry)  # type: ignore[union-attr]
            except FeedError as exc:
                warn(f"ubuntu: {exc}")
        return out

    def ubuntu(self) -> None:
        def read(state: FeedState) -> FeedData:
            stored = self._get(state, config.UBUNTU_OSV_ARCHIVE_URL, config.MAX_UBUNTU_ARCHIVE_BYTES)
            return readers.read_ubuntu(
                self.downloads.path(stored), self.releases[UBUNTU], known=published.load(UBUNTU), jobs=self.jobs, with_meta=meta.UBUNTU in self.meta_from,
                vex=lambda cve: self._ubuntu_vex(state, cve), before=self._rows_in_use(state),
            )

        self._rows_feed(UBUNTU, read)

    def redhat(self) -> None:
        def read(state: FeedState) -> FeedData:
            name = self.downloads.text(config.REDHAT_VEX_BASE_URL + "archive_latest.txt").strip()
            if not re.fullmatch(_VEX_ARCHIVE, name):
                raise FeedError(f"redhat: archive_latest.txt names {name[:80]!r}, which is no archive of VEX documents")
            digest = self.downloads.text(config.REDHAT_VEX_BASE_URL + name + ".sha256").split()
            if not digest or not re.fullmatch(r"[0-9a-fA-F]{64}", digest[0]):
                raise FeedError(f"redhat: {name}.sha256 holds no sha256")
            stored = self._get(state, config.REDHAT_VEX_BASE_URL + name, config.MAX_REDHAT_ARCHIVE_BYTES, digest[0])
            if self.downloads.drop_older(stored, _VEX_ARCHIVE):
                info(f"redhat: deleted the archive that {name} replaces")
            return readers.read_redhat(self.downloads.path(stored), self.releases[REDHAT], jobs=self.jobs)

        self._rows_feed(REDHAT, read)

    def alpine(self) -> None:
        for release in (*self.releases[ALPINE], config.DEVELOPMENT[ALPINE]):
            def read(state: FeedState, release: str = release) -> FeedData:
                paths = {}
                for repo in config.ALPINE_REPOS:
                    stored = self._get(state, alpine.address(config.ALPINE_SECDB_URL, release, repo), config.MAX_SMALL_FEED_BYTES)
                    paths[repo] = self.downloads.path(stored)
                indexes: list[Path] = []
                try:
                    for repo in config.ALPINE_REPOS:
                        stored = self.downloads.get(alpine.address(config.ALPINE_INDEX_URL, release, repo), config.MAX_SMALL_FEED_BYTES)
                        state.files.append({"url": stored.url, "size": stored.size, "sha256": stored.sha256})
                        indexes.append(self.downloads.path(stored))
                    return readers.read_alpine(paths, release, indexes=indexes)
                except FeedError as exc:
                    # The fixes are worth more than the list of what is published. The time of the data is that of
                    # the fixes in any case.
                    warn(f"alpine {release}: the rows do not say which versions the release has: {exc}")
                return readers.read_alpine(paths, release)

            self._rows_feed(ALPINE, read, release)

    def almalinux(self) -> None:
        for release in self.releases.get(ALMALINUX, ()):
            def read(state: FeedState, release: str = release) -> FeedData:
                stored = self._get(state, config.ALMALINUX_ERRATA_URL.format(release=release), config.MAX_ALMALINUX_ERRATA_BYTES)
                return rebuilds.read_almalinux(self.downloads.path(stored), release)

            self._rows_feed(ALMALINUX, read, release)

    def rocky(self) -> None:
        current: list[Stored] = []
        for release in self.releases.get(ROCKY, ()):
            def read(state: FeedState, release: str = release) -> FeedData:
                paths = []
                for repo in config.ROCKY_REPOS[release]:
                    base = config.ROCKY_REPO_URL.format(repo=repo)
                    try:
                        where, digest = updateinfo.location(self.downloads.text(base + "repodata/repomd.xml"))
                    except updateinfo.UpdateinfoError as exc:
                        raise FeedError(f"rocky {release}: {base}: {exc}") from None
                    stored = self._get(state, base + where, config.MAX_UPDATEINFO_BYTES, digest)
                    current.append(stored)
                    paths.append(self.downloads.path(stored))
                return rebuilds.read_rocky(paths, release)

            self._rows_feed(ROCKY, read, release)
        # Every edition has a name of its own. When a release could not be read, its last edition stays.
        if current and not any(state.name == ROCKY and state.status != "new" for state in self.states):
            self.downloads.drop_older(current[0], r"[0-9a-f]+-updateinfo\.xml\.gz", keep=current)

    def azurelinux(self) -> None:
        hosts = [(distro, release) for distro in DISTROS[AZURELINUX] for release in self.releases.get(distro, ())]

        def read(state: FeedState) -> FeedData:
            stored = self._get(state, config.AZURELINUX_OSV_URL, config.MAX_OSV_ARCHIVE_BYTES)
            return rebuilds.read_azurelinux(self.downloads.path(stored), hosts)

        if hosts:
            self._rows_feed(AZURELINUX, read)

    def amazon(self) -> None:
        for release in self.releases.get(amazon.AMAZON, ()):
            def read(state: FeedState, release: str = release) -> FeedData:
                # The list of mirrors names one directory, which has a name of its own for every edition.
                base = self.downloads.text(config.AMAZON_MIRRORS_URL.format(release=release)).strip()
                if not re.fullmatch(rf"https://cdn\.amazonlinux\.com/al{release}/core/guids/[0-9a-f]{{64}}/x86_64/", base):
                    raise FeedError(f"amazon {release}: the list of mirrors names {base[:100]!r}")
                try:
                    where, digest = updateinfo.location(self.downloads.text(base + "repodata/repomd.xml"))
                except updateinfo.UpdateinfoError as exc:
                    raise FeedError(f"amazon {release}: {base}: {exc}") from None
                stored = self._get(state, base + where, config.MAX_UPDATEINFO_BYTES, digest)
                self.downloads.drop_same_name(stored.url, base.rsplit("/guids/", 1)[0] + "/guids/")
                return amazon.read_amazon(self.downloads.path(stored), release)

            self._rows_feed(AMAZON, read, release)

    def elts(self) -> None:
        def read(state: FeedState) -> FeedData:
            stored = self._get(state, config.ELTS_TRACKER_DATA_URL, config.MAX_DEBIAN_TRACKER_BYTES, every=ONCE_A_DAY)
            return elts.read_elts(self.downloads.path(stored), self.releases[ELTS])

        self._rows_feed(ELTS, read)

    def suse(self) -> None:
        for file, holds in config.SUSE_OVAL_FILES.items():
            hosts = [(distro, release) for distro, major in holds for release in self.releases.get(distro, ()) if release == major or release.startswith(major + ".")]

            def mine(entry: dict[str, Any], hosts: list[tuple[str, str]] = hosts) -> bool:
                return (entry["distro"], entry["release"]) in hosts

            def read(state: FeedState, file: str = file, hosts: list[tuple[str, str]] = hosts, mine: Callable[[dict[str, Any]], bool] = mine) -> FeedData:
                older = any(map(mine, self.previous.of_feed(state.feed, UPDATES_ONLY[state.feed]))) if self.previous else False
                try:
                    stored = self._get(state, config.SUSE_OVAL_URL.format(file=file), config.MAX_SUSE_OVAL_BYTES, every=ONCE_A_DAY)
                    data = suse.read_suse(self.downloads.path(stored), hosts)
                except FeedError as exc:
                    if older:
                        raise
                    # A list of the updates is better than nothing. It has a name of its own, and the scanner says what it lacks.
                    loud_warning(f"bundle: {exc}. These rows of SUSE come from the records of its updates alone and name no flaw without an update")
                    state.feed, state.feed_time, state.files = suse_osv.SOURCE_NAME, None, []
                    data, leap = self._updates_of_suse(state, hosts, first=True)
                    suse_osv.fill(data, leap)
                    return data
                try:
                    updates, leap = self._updates_of_suse(state, hosts)
                except FeedError as exc:
                    if older:
                        raise FeedError(f"suse: {file} was read, and the records of updates were not: {exc}") from None
                    loud_warning(f"bundle: {exc}. These rows of SUSE come from {file} alone, and updates can be missing")
                    data.whole = False
                    return data
                suse_osv.add_updates(data, updates)
                suse_osv.fill(data, leap)
                return data

            if hosts:
                self._rows_feed(SUSE, read, file, mine)

    def _updates_of_suse(self, state: FeedState, hosts: list[tuple[str, str]], *, first: bool = False) -> tuple[FeedData, FeedData]:
        """The records of updates for some releases, and those of Leap 16 for the ones among them that get the same builds."""

        def read(archive: str, wanted: list[tuple[str, str]], first: bool) -> FeedData:
            url = config.SUSE_OSV_URL.format(archive=archive)
            if first:
                stored = self._get(state, url, config.MAX_OSV_ARCHIVE_BYTES)
            else:  # the time of the rows is that of the first source
                stored = self.downloads.get(url, config.MAX_OSV_ARCHIVE_BYTES, every=ONCE_A_DAY)
                state.files.append({"url": stored.url, "size": stored.size, "sha256": stored.sha256})
            return suse_osv.read_suse_osv(self.downloads.path(stored), archive, wanted)

        own = next(archive for archive, distros in config.SUSE_OSV_ARCHIVES.items() if hosts[0][0] in distros)
        leap = suse_osv.siblings(hosts)
        return read(own, hosts, first), read(LEAP, leap, False) if leap else FeedData()

    def kev(self) -> None:
        state = FeedState(KEV, KEV, HEADERS[KEV]["feed"])
        self.states.append(state)
        try:
            stored = self._get(state, config.KEV_URL, config.MAX_SMALL_FEED_BYTES)
            listed, released, notes = readers.read_kev(self.downloads.path(stored))
            lines, _, notes = attacks.read_catalogue(self.downloads.path(stored), self._names())
            try:
                state.feed_time = self._not_ahead(state, rfc3339(parse_rfc3339(released)))
            except ValueError:
                raise FeedError(f"kev: dateReleased {released!r} is no time") from None
            for old in self.previous.of_feed(state.feed) if self.previous else []:
                if parse_rfc3339(state.feed_time) < parse_rfc3339(old["feed_time"]):
                    raise FeedError(f"kev: the catalogue is from {state.feed_time} and the one in use from {old['feed_time']}. A feed must not go back")
                if len(listed) < old["records"] * (1 - report.MAX_MOVE) and files.SIGNALS_PATH not in self.accepted:
                    raise FeedError(f"kev: the catalogue would shrink from {old['records']} to {len(listed)} entries")
            header = signals_head(state.feed_time)
            self._list(attacks.CATALOGUE, lines, state.feed_time)
            self._write(files.SIGNALS_PATH, files.dump({**header, "kev": listed}) + b"\n", len(listed), header)
        except FeedError as exc:
            self.keep(state, str(exc))
            return
        state.left_out = notes.as_list()

    # -- the lists about attacks -----------------------------------------------------------

    def _list(self, feed: str, lines: list[dict[str, Any]], feed_time: str | None, version: str = "") -> None:
        """Write one list. Its silence counts from the day on which the source was asked: today, or the one of the download that is used again."""
        assert feed_time is not None
        read_on = self.downloads.asked_on(rfc3339(self.now))[:10]
        for old in self.previous.of_feed(feed) if self.previous else []:
            if old["kind"] == attacks.KIND and parse_rfc3339(feed_time) < parse_rfc3339(old["feed_time"]):
                raise FeedError(f"{feed}: the data is from {feed_time} and the one in use from {old['feed_time']}. A feed must not go back")
        entry = attacks.write(self.staging, feed, lines, attacks.header_of(feed, feed_time, read_on, version))
        self.raw_total += entry["raw_size"]
        self.entries.append(entry)

    def _attack_matrix(self, state: FeedState | None = None) -> attacks.Matrix:
        """ATT&CK, read once. The catalogue and the mapping need it also when nobody asked for its own list."""
        if self._matrix is None:
            stored = self._get(state or FeedState(ATTACK, ATTACK, attacks.ATTACK), config.ATTACK_STIX_URL, config.MAX_ATTACK_STIX_BYTES)
            self._matrix = attacks.Matrix(self.downloads.path(stored))
        return self._matrix

    def _names(self) -> attacks.Names | None:
        try:
            return self._attack_matrix().names
        except FeedError as exc:
            warn(f"kev: the texts of the catalogue are left out, because the names of attackers are not known: {exc}")
            return None

    def _enough(self, feed: str, lines: list[dict[str, Any]], least: int) -> None:
        if len(lines) < least:
            raise FeedError(f"{feed}: only {len(lines)} lines, at least {least} are expected. The source is cut off or has another structure")

    def attack(self) -> None:
        def read(state: FeedState) -> list[dict[str, Any]]:
            matrix = self._attack_matrix(state)
            lines, notes = matrix.lines()
            self._enough(attacks.ATTACK, lines, attacks.LEAST[attacks.ATTACK])
            state.feed_time = self._not_ahead(state, matrix.time)
            self._list(attacks.ATTACK, lines, state.feed_time, matrix.version)
            return notes.as_list()

        self._attack_feed(ATTACK, read)

    def ctid(self) -> None:
        def read(state: FeedState) -> list[dict[str, Any]]:
            stored = self._get(state, config.KEV_MAPPING_URL, config.MAX_SMALL_FEED_BYTES)
            lines, version, made, notes = attacks.read_mapping(self.downloads.path(stored), self._attack_matrix())
            self._enough(attacks.MAPPING, lines, attacks.LEAST[attacks.MAPPING])
            state.feed_time = self._not_ahead(state, f"{made}T00:00:00Z")
            self._list(attacks.MAPPING, lines, state.feed_time, version)
            return notes.as_list()

        self._attack_feed(MAPPING, read)

    def vulnrichment(self) -> None:
        wanted = self.cves | self.own

        def read(state: FeedState) -> list[dict[str, Any]]:
            stored = self._get(state, config.VULNRICHMENT_URL, config.MAX_VULNRICHMENT_BYTES)
            assessed, records, notes = attacks.read_records(self.downloads.path(stored), wanted.__contains__, jobs=self.jobs)
            # The version data of one release of a lab names few flaws.
            for feed, lines in ((attacks.SSVC, assessed), (attacks.RECORDS, records)):
                self._enough(feed, lines, min(attacks.LEAST[feed], max(1, len(wanted) // 20)))
            self._list(attacks.SSVC, assessed, state.feed_time)
            self._list(attacks.RECORDS, records, state.feed_time)
            return notes.as_list()

        self._attack_feed(VULNRICHMENT, read)

    def _attack_feed(self, name: str, read: Callable[[FeedState], list[dict[str, Any]]]) -> None:
        state = FeedState(name, name, HEADERS[name]["feed"])
        self.states.append(state)
        written, raw_total = len(self.entries), self.raw_total
        try:
            state.left_out = read(state)
        except FeedError as exc:
            for entry in self.entries[written:]:
                (self.staging / entry["path"]).unlink()
            del self.entries[written:]
            self.raw_total = raw_total
            self.keep(state, str(exc))

    def prepared(self, directories: list[Path], sources: list[dict[str, Any]]) -> None:
        """The files of format 1.3, from the directories that other programs wrote (makers.py).

        A file that goes back in time or shrinks by more than a tenth does not replace the one in use, and one that
        no directory has any more stays. sources are what "provaforge gather" says about the makers that it asked. The words
        of one that never answered are missing in the new file, so a file in use that has them stays as well.
        """
        silent = {feed: source["name"] for source in sources if source["status"] == "missing" for feed in source["feeds"]}
        old: dict[str, dict[str, Any]] = {}
        for entry in self.previous.bundles if self.previous else []:
            if entry["kind"] == "rows" and files.format_of(self.previous.directory, entry) == makers.FORMAT:  # type: ignore[union-attr]
                old[entry["path"]] = entry
        found, replaced = makers.collect(directories) if directories else ([], [])
        for text in replaced:
            info(f"bundle: {text}")
        states: dict[str, FeedState] = {}
        absent = "no directory has it"
        kept: dict[str, str] = {path: "not asked for in this run" if not directories else absent for path in old}
        for one, raw in found:
            head = one.header
            state = states.setdefault(head["feed"], FeedState(head["feed"], head["feed"], head["feed"]))
            if parse_rfc3339(head["feed_time"]) > self.now + CLOCK_SKEW:
                raise PipelineError(f"{one.path} says that it is from {head['feed_time']}, and that is in the future")
            if one.path in old:
                was = makers.read(self.previous.directory, old[one.path])  # type: ignore[union-attr]
                if parse_rfc3339(head["feed_time"]) < parse_rfc3339(was.header["feed_time"]):
                    kept[one.path] = f"the new file is from {head['feed_time']}, and the one in use from {was.header['feed_time']}"
                    continue
                times, before = ({item["feed"]: item["feed_time"] for item in h.get("more", [])} for h in (head, was.header))
                if lost := sorted({silent[feed] for feed, time in before.items() if feed in silent and times.get(feed, "") < time}):
                    kept[one.path] = f"the new file lacks what {' and '.join(lost)} says, because that could not be read"
                    continue
                if len(one) < len(was) * (1 - report.MAX_MOVE) and one.path not in self.accepted:
                    kept[one.path] = f"it would shrink from {len(was)} to {len(one)} rows. When that is right, name it with --accept-move {one.path}"
                    continue
                del kept[one.path]
            state.feed_time = max(state.feed_time or "", head["feed_time"])
            self._write(one.path, raw, len(one.lines), head, complete=False)
            self.of_makers |= one.cves()
        for path, why in sorted(kept.items()):
            entry = old[path]
            one = makers.read(self.previous.directory, entry)  # type: ignore[union-attr]
            target = self.staging / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.previous.directory / path, target)  # type: ignore[union-attr]
            self.raw_total += entry["raw_size"]
            self.entries.append(dict(entry))
            self.of_makers |= one.cves()
            state = states.setdefault(entry["feed"], FeedState(entry["feed"], entry["feed"], entry["feed"], read=False))
            state.status, state.feed_time, state.read = "kept", max(state.feed_time or "", entry["feed_time"]), state.read or why != absent
            state.message = "; ".join(filter(None, (state.message, f"{path}: {why}")))[:1000]
            (loud_warning if directories else info)(f"bundle: {path} stays as it is: {why}.")
        self.cves |= self.of_makers
        for directory in directories:
            self.texts_of_makers.update(texts.read(directory))
        self.states += [states[name] for name in sorted(states)]
        for source in sources:
            if source["status"] == "new":
                continue
            state = states.get(source["id"])
            if state is None:
                state = FeedState(source["id"], source["id"], source["feeds"][0] if source["feeds"] else source["id"], feed_time=source["time"] or None)
                self.states.append(state)
            state.status, state.message, state.read = source["status"], f"{source['name']}: {source['message']}"[:1000], False

    def kernel(self, directories: list[Path]) -> None:
        """The file about the parts of the kernel, from a directory of python -m provaforge.kernelparts.

        It says nothing about which machine has a flaw. A wrong one puts a flaw behind others, so an older or a much
        shorter file does not replace the one in use either.
        """
        old = next((e for e in (self.previous.bundles if self.previous else []) if e["kind"] == "kernel"), None)
        found = [Path(d) / kernelparts.PATH for d in directories]
        if len(found) > 1:
            raise FeedError(f"{found[0]} and {found[1]} are both about the parts of the kernel. One of the two has to go")
        if not found and old is None:
            return
        state = FeedState(KERNEL, KERNEL, kernelparts.FEED)
        self.states.append(state)
        why = "no directory has it"
        if found:
            raw = files.unpack_file(found[0])
            new = kernelparts.read(raw, str(found[0]))
            if parse_rfc3339(new.header["feed_time"]) > self.now + CLOCK_SKEW:
                raise PipelineError(f"{found[0]} says that it is from {new.header['feed_time']}, and that is in the future")
            was = kernelparts.read(files.raw_of(self.previous.directory, old)) if old else None  # type: ignore[union-attr]
            if was is not None and parse_rfc3339(new.header["feed_time"]) < parse_rfc3339(was.header["feed_time"]):
                why = f"the new file is from {new.header['feed_time']}, and the one in use from {was.header['feed_time']}"
            elif was is not None and len(new) < len(was) * (1 - report.MAX_MOVE) and kernelparts.PATH not in self.accepted:
                why = f"it would shrink from {len(was)} to {len(new)} flaws. When that is right, name it with --accept-move {kernelparts.PATH}"
            else:
                state.feed_time = new.header["feed_time"]
                self._write(kernelparts.PATH, raw, raw.count(b"\n") - 1, new.header)
                return
        assert old is not None
        shutil.copyfile(self.previous.directory / old["path"], self.staging / old["path"])  # type: ignore[union-attr]
        self.raw_total += old["raw_size"]
        self.entries.append(dict(old))
        state.status, state.feed_time, state.message = "kept", old["feed_time"], f"{old['path']}: {why}"
        (loud_warning if directories else info)(f"bundle: {old['path']} stays as it is: {why}.")

    def titles(self) -> None:
        """The meta files. They need every feed they draw from, else the old ones stay."""
        if not self.meta_from:
            return  # nobody asked for a release of a feed that has titles
        name = meta.FEEDS[self.meta_from[0]]
        states = {s.name: s for s in self.states}
        failed = [s for s in self.meta_from if s not in self.texts]
        old = [e for e in (self.previous.bundles if self.previous else []) if e["kind"] == "meta"]
        alone = all(e["feed"] == makers.CVE_LIST for e in old)  # no list of a distribution has given a title yet
        feed_time = states[self.meta_from[0]].feed_time
        why, nobody_asked, more = "", False, []
        in_use = max(old, key=lambda e: e["feed_time"])["feed"] if old else ""
        if failed:
            why = f"meta: the titles come from {', '.join(self.meta_from)}, and {', '.join(failed)} was not read in this run"
            if nobody_asked := all(states[s].message.endswith("not asked for in this run") for s in failed) and len(failed) == len(self.meta_from):
                why = "meta: not asked for in this run"  # no list failed, so no person has to hear of it
        elif meta.before(in_use, name) and in_use not in {meta.FEEDS[s] for s in self.meta_from}:
            # Debian's list has no severity. It gives only the titles that are missing.
            why, nobody_asked = f"meta: the titles in use are those of {in_use}, which has the severities and was not asked for in this run", True
            more = [self.texts[s] for s in self.meta_from]
        elif in_use == name and parse_rfc3339(feed_time) < parse_rfc3339(newest := max(e["feed_time"] for e in old)):
            # A scanner refuses a file that goes back. The clocks of two lists say nothing about each other (docs/SPEC.md, rule 6).
            why = f"meta: the titles would be from {feed_time} and the ones in use are from {newest}. A feed must not go back"
        if why:
            if alone and self.texts_of_makers:
                self._own_titles()
                return
            state = FeedState("meta", "titles", old[0]["feed"] if old else name, "kept" if old else "missing", why[:1000], max((e["feed_time"] for e in old), default=None), False)
            self.states.append(state)
            if old and (self.texts_of_makers or more):
                self._add_titles(old, more)
                added = "Those that were missing were added"
                if not nobody_asked:
                    state.message += f". {added}"
                info(f"bundle: {why}. {added}")
                return
            for entry in old:
                target = self.staging / entry["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(self.previous.directory / entry["path"], target)  # type: ignore[union-attr]
                self.raw_total += entry["raw_size"]
                self.entries.append(dict(entry))
            (info if nobody_asked else loud_warning)(f"bundle: {why}. " + ("The old titles stay in use." if old else "Findings show the CVE id as their title."))
            return
        own = self.texts_of_makers
        if self.of_makers and not own and self.previous:
            # Their texts come with the prepared files. A run without those keeps the texts in use.
            own = {cve: line for e in old for cve, line in files.read_meta(self.previous.directory, e).items() if cve in self.of_makers}
        lines = meta.merge(self.cves, [*(self.texts[s] for s in self.meta_from), own])
        licence = "; ".join([*(meta.LICENCES[s] for s in self.meta_from), *([texts.LICENCE] if own else [])])
        by_year: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for cve, line in lines.items():
            by_year[cve[:4]].append(line)
        for year in sorted(by_year):
            header = meta_head(name, licence, year, feed_time)
            raw, records = files.meta_raw(by_year[year], header)
            self._write(f"meta/{year}.jsonl.gz", raw, records, header)
        without = sorted(self.cves - lines.keys())
        unrated = sorted(cve for cve, line in lines.items() if "severity" not in line)
        notes = Notes()
        for reason, group in (("CVE without a title, the scanner shows its id", without), ("CVE without a severity", unrated)):
            for cve in group:
                notes.add(reason, f"CVE-{cve}")
        self.states.append(FeedState("meta", "titles", name, "new", "", feed_time, True, [], notes.as_list()))

    def _own_titles(self) -> None:
        """Titles from the CVE List alone, for a content without rows about distributions."""
        time = max(s.feed_time for s in self.states if s.feed_time and s.status == "new" and s.name != KEV)
        by_year: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for cve, line in meta.merge(self.of_makers, [self.texts_of_makers]).items():
            by_year[cve[:4]].append(line)
        for year in sorted(by_year):
            header = meta_head(makers.CVE_LIST, texts.LICENCE, year, time)
            raw, records = files.meta_raw(by_year[year], header)
            self._write(f"meta/{year}.jsonl.gz", raw, records, header)
        self.states.append(FeedState("meta", "titles", makers.CVE_LIST, feed_time=time))

    def _add_titles(self, old: list[dict[str, Any]], more: list[dict[str, dict[str, Any]]]) -> None:
        """The meta files in use, with texts for flaws that have none yet: those of the lists in more, and of the prepared files."""
        assert self.previous is not None
        lines = {cve: line for e in old for cve, line in files.read_meta(self.previous.directory, e).items()}
        lines.update(meta.merge((self.cves if more else self.of_makers) - lines.keys(), [*more, self.texts_of_makers]))
        licences = [*([meta.LICENCES[s] for s in self.meta_from] if more else []), *([texts.LICENCE] if self.texts_of_makers else [])]
        by_year: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for cve, line in lines.items():
            by_year[cve[:4]].append(line)
        heads = {e["year"]: e for e in old}
        for year in sorted(by_year):
            like = heads.get(year, old[0])
            licence = "; ".join([like["licence"], *(one for one in licences if one not in like["licence"])])
            header = meta_head(like["feed"], licence, year, like["feed_time"])
            raw, records = files.meta_raw(by_year[year], header)
            self._write(f"meta/{year}.jsonl.gz", raw, records, header)

    def applies(self, directories: list[Path]) -> None:
        """What the flaws of a release take, from a directory of python -m provaforge.applies write.

        A wrong one can call a machine protected that is not. So an older or a much shorter file does not replace the one
        in use, and the change report names every condition that is proven now and was not before.
        """
        old = {e["path"]: e for e in (self.previous.bundles if self.previous else []) if e["kind"] == "applies"}
        found: dict[str, Path] = {}
        for directory in directories:
            for path in sorted((Path(directory) / "applies").glob("*.jsonl.gz")):
                name = f"applies/{path.name}"
                if name in found:
                    raise FeedError(f"{found[name]} and {path} are about the same release. One of the two has to go")
                found[name] = path
        for name in sorted(found.keys() | old.keys()):
            state = FeedState(APPLIES, f"{APPLIES} {name.removeprefix('applies/').removesuffix('.jsonl.gz')}", applies.FEED)
            self.states.append(state)
            why = "no directory has it"
            if name in found:
                raw = files.unpack_file(found[name])
                new = applies.read(raw, str(found[name]))
                if self.carry and new.path == name:
                    raw = self._follow(raw, files.raw_of(self.previous.directory, old[name]) if name in old else None)  # type: ignore[union-attr]
                    new = applies.read(raw, str(found[name]))
                if new.path != name:
                    raise FeedError(f"{found[name]} says that it is {new.path}")
                if parse_rfc3339(new.header["feed_time"]) > self.now + CLOCK_SKEW:
                    raise PipelineError(f"{found[name]} says that it is from {new.header['feed_time']}, and that is in the future")
                was = applies.read(files.raw_of(self.previous.directory, old[name]), name) if name in old else None  # type: ignore[union-attr]
                if was is not None and parse_rfc3339(new.header["feed_time"]) < parse_rfc3339(was.header["feed_time"]):
                    why = f"the new file is from {new.header['feed_time']}, and the one in use from {was.header['feed_time']}"
                elif was is not None and len(new) < len(was) * (1 - report.MAX_MOVE) and name not in self.accepted:
                    why = f"it would shrink from {len(was)} to {len(new)} flaws. When that is right, name it with --accept-move {name}"
                else:
                    state.feed, state.feed_time = new.header["feed"], new.header["feed_time"]
                    self._write(name, raw, raw.count(b"\n") - 1, new.header)
                    continue
            entry = old[name]
            (self.staging / name).parent.mkdir(exist_ok=True)
            shutil.copyfile(self.previous.directory / name, self.staging / name)  # type: ignore[union-attr]
            self.raw_total += entry["raw_size"]
            self.entries.append(dict(entry))
            state.status, state.feed, state.feed_time, state.message = "kept", entry["feed"], entry["feed_time"], f"{name}: {why}"
            (loud_warning if name in found else info)(f"bundle: {name} stays as it is: {why}.")


    def _follow(self, raw: bytes, before: bytes | None) -> bytes:
        """The file with what was carried to later builds of the kernel, by an earlier run or by this one (applies/carry.py).

        A source that cannot be had holds up nothing: what was carried before stays, the report says that no answer was carried
        to the newest build, and the next run tries again. What was carried by a tool or with a list that is another one today
        is shown again, or it is gone.
        """
        lines, then = ([parse_json(line) for line in text.splitlines()] if text else None for text in (raw, before))
        assert lines is not None
        head = lines[0]
        rows = next((e for e in self.entries if e["path"] == f"rows/{head['distro']}-{head['release']}.jsonl.gz"), None)
        known = carry.known_of(lines, kernels.PACKAGE)
        if head["distro"] != "debian" or rows is None or not known:
            return raw
        statements = files.read_rows(self.staging, rows).packages.get((kernels.PACKAGE, ""), {})
        known_things = carry.load()
        now = carry.without_asking(lines, then, **known_things)
        if not self.downloads.offline:
            try:
                builds = kernels.builds(self.downloads, head["release"], kernels.series(max(known, key=kernels.order)))
                now_at(f"the kernel of Debian {head['release']}: what was read about the last build, and the new one")
                result = carry.follow(lines, then, statements, carry.Archive(self.downloads, builds), **known_things)
                now = result.lines
                for build, number in result.carried.items():
                    info(f"{kernels.PACKAGE} {build}: {number} answers carried, {len(result.waiting.get(build, []))} wait for a reader")
            except FeedError as exc:
                loud_warning(f"bundle: nothing was carried to a new build of the kernel of Debian {head['release']}: {exc}")
        if carry.equal(then, now):
            return before  # type: ignore[return-value]  # the same bytes, so that nobody has to look at them again
        # The time stays that of the readers: a file from before they went on must not replace a newer one.
        return raw if carry.equal(lines, now) else b"".join(files.dump(line) + b"\n" for line in now)


def _has_applies(directory: Path) -> bool:
    return any((Path(directory) / "applies").glob("*.jsonl.gz"))


# The order of the files in a manifest and in an index.
_KINDS = {"rows": 0, "meta": 1, "signals": 2, attacks.KIND: 3, KERNEL: 4, APPLIES: 5}


def _order(entry: dict[str, Any]) -> tuple[int, str]:
    return _KINDS[entry["kind"]], entry["path"]


def _wanted(feed: str, releases: dict[str, tuple[str, ...]]) -> bool:
    """Is there a release that gets rows from this feed?"""
    return any(releases.get(name) for name in (feed, *DISTROS.get(feed, ())))


def _hold_back(manifest: dict[str, Any], stops: list[str], staging: Path, previous: Previous | None) -> None:
    """Put the files in use back in the place of those that moved too much. manifest["held_back"] says which and why.

    A new release of a distribution has no older file. It is left out until somebody accepts it.
    """
    groups = {stop.partition(":")[0] for stop in stops}
    old = {e["path"]: e for e in (previous.bundles if previous else []) if report.group_of(e["path"]) in groups}
    for entry in manifest["bundles"]:
        if report.group_of(entry["path"]) in groups:
            (staging / entry["path"]).unlink()
    for path, entry in old.items():
        files.raw_of(previous.directory, entry)  # type: ignore[union-attr]  # a damaged copy is not carried on
        shutil.copyfile(previous.directory / path, staging / path)  # type: ignore[union-attr]
    manifest["bundles"] = [e for e in manifest["bundles"] if report.group_of(e["path"]) not in groups] + [dict(e) for e in old.values()]
    manifest["bundles"].sort(key=_order)
    manifest["held_back"] = stops


def build(
    out: Path,
    *,
    downloads: Downloads,
    content: Path,
    only: tuple[str, ...] = FEEDS,
    releases: dict[str, tuple[str, ...]] | None = None,
    meta_from: tuple[str, ...] = meta.DEFAULT_SOURCES,
    accept_moves: list[str] | None = None,
    prepared: list[Path] | None = None,
    sources: list[dict[str, Any]] | None = None,
    hold_back: bool = False,
    jobs: int = 1,
    now: datetime | None = None,
    carry_on: bool = False,
) -> dict[str, Any]:
    """Write a set of bundles with its manifest and change report to out. Returns a summary.

    content is the directory of the release in use. Feeds that are not in only
    keep their bundles in use. accept_moves names groups that may move by more
    than a tenth, for example rows/debian-12.jsonl.gz, and "new" stands for every file
    that the release in use does not have. prepared names directories with
    files about Windows, systems, programs and libraries, and sources what
    became of the makers that "provaforge gather" asked for them. With hold_back a
    group that moved too much keeps its old files, and the others go on: for a
    run that nobody watches. Without it the gate stops the batch as a whole.
    With carry_on what was read about the kernel of Debian is carried to its new
    builds, as far as code can show that it still holds.
    """
    out = Path(out)
    if out.exists() and any(out.iterdir()) and not (out / MANIFEST).is_file():
        raise PipelineError(f"{out} is not empty and holds no {MANIFEST}. It is not overwritten")
    unknown = [name for name in only if name not in FEEDS] + [name for name in meta_from if name not in meta.LICENCES]
    if unknown or not meta_from:
        raise PipelineError(f"unknown feed: {', '.join(unknown) or 'none given'}")
    previous = load_previous(content)
    releases = releases or config.BUNDLE_RELEASES
    accepted = sorted({a if a.endswith(".gz") or a in ("meta", report.NEW) else f"{a}.jsonl.gz" for a in accept_moves or []})
    now = now or utc_now()
    for line in platforms.out_of_step(platforms.load(content), releases, now.date()):
        warn(line)

    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".provaforge-bundle-", dir=out.parent) as name:
        staging = Path(name) / "new"
        staging.mkdir()
        meta_from = tuple(s for s in meta_from if _wanted(s, releases))
        builder = Builder(staging, downloads, previous, releases=releases, accepted=accepted, meta_from=meta_from, jobs=jobs, now=now)
        builder.own, builder.carry = own_flaws(Path(content)), carry_on
        with_kernel = [Path(d) for d in prepared or [] if (Path(d) / kernelparts.PATH).is_file()]
        with_applies = [Path(d) for d in prepared or [] if _has_applies(Path(d))]
        for feed in FEEDS:
            if feed == LISTS[0]:  # the lists have to know every flaw that some row names
                try:
                    builder.prepared([Path(d) for d in prepared or [] if Path(d) not in with_kernel + with_applies or (Path(d) / "rows").is_dir()], sources or [])
                except FeedError as exc:
                    raise PipelineError(f"--prepared: {exc}. Nothing was written") from None
            if feed not in LISTS and not _wanted(feed, releases):
                continue  # no release of it gets rows
            if feed in only:
                now_at(f"the list of {summary.LISTS.get(feed, feed)}")
                getattr(builder, feed)()
            else:
                state = FeedState(feed, feed, HEADERS[feed]["feed"])
                builder.states.append(state)
                builder.keep(state, f"{feed}: not asked for in this run", asked=False)
        try:
            builder.kernel(with_kernel)
            builder.applies(with_applies)
        except FeedError as exc:
            raise PipelineError(f"--prepared: {exc}. Nothing was written") from None
        builder.titles()
        if not builder.entries:
            raise PipelineError("no feed could be read and there is nothing to keep. Nothing was written")
        if builder.raw_total > config.MAX_BUNDLES_RAW_BYTES:
            raise PipelineError(f"all bundles together unpack to {builder.raw_total} bytes, over the cap of {config.MAX_BUNDLES_RAW_BYTES}")
        entries = sorted(builder.entries, key=_order)
        manifest = {
            "format": MANIFEST_FORMAT,
            "made_on": now.date().isoformat(),
            "previous": {"content_version": previous.index["content_version"], "index_sha256": previous.sha256, "bundles": previous.bundles} if previous else None,
            "accepted_moves": accepted,
            "held_back": [],
            "feeds": [vars(state) for state in builder.states],
            "bundles": entries,
        }
        now_at("comparing the new data with the one in use")
        text, stops = report.make(manifest, staging, previous.directory if previous else None)
        if hold_back and stops:
            _hold_back(manifest, stops, staging, previous)
            text, stops = report.make(manifest, staging, previous.directory if previous else None)
            entries = manifest["bundles"]
        (staging / MANIFEST).write_bytes(pretty_json(manifest))
        (staging / REPORT).write_bytes(text)
        if out.exists():
            out.rename(Path(name) / "old")
        staging.rename(out)

    return {
        "out": str(out),
        "report": str(out / REPORT),
        "report_sha256": sha256_hex(text),
        "gate": "stopped" if stops else "passed",
        "stops": stops,
        "held_back": manifest["held_back"],
        "feeds": {s.label: s.status + (f": {s.message}" if s.message else "") for s in builder.states},
        "bundles": len(entries),
        "bytes": sum(e["size"] for e in entries),
        "raw_bytes": sum(e["raw_size"] for e in entries),
        "cves": len(builder.cves),
        "kinds": _kinds(entries),
    }


def _kinds(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """What the batch holds of each kind: its files, and from when the oldest and the newest one is."""
    out: dict[str, dict[str, Any]] = {kind: {"files": [], "oldest": None, "newest": None} for kind in KINDS}
    for entry in entries:
        if entry["kind"] == "rows":
            one = out[kind_of(entry)]
            one["files"].append(entry["path"])
            one["oldest"] = min(one["oldest"] or entry["feed_time"], entry["feed_time"])
            one["newest"] = max(one["newest"] or "", entry["feed_time"])
    return out

