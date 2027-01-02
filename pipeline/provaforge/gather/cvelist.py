"""The CVE List on this machine: small enough to keep, and brought up to date every night.

The whole list is one archive of 600 MB with 450,000 records, and the rows need a few of its makers. So the archive is
read once, while it arrives, and nothing of it is written as it came. Two files stay:

    records-<digest>.jsonl.gz   the records that a reader of this program can use, without the parts that nobody reads
    texts-<digest>.jsonl.gz     title, severity, score and addresses of every other flaw. A notice of Cisco or a line that
                                was typed can name any flaw, and a finding needs a title

What a reader can use is what the reader itself says: each one has wants(), and its take() begins with that question. So
rows made from this extract are the rows made from the whole list.

After that the list tells what changed: cves/deltaLog.json names every record that was new or changed in the last thirty
days. Those are fetched one by one, some hundred to some thousand in a day. The archive is read again when the log does not
reach back to the last run, when more changed than is worth asking for one by one, when the tables of the readers are
others than before, and once a month in any case.

A run that ends early changes nothing: the new files get names of their own, and state.json, which names them, is
replaced at the end.
"""

from __future__ import annotations

import gzip
import hashlib
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

import httpx

from .. import config
from ..advisories.shelf import _Stream
from ..bundles import files, meta
from ..bundles.archive import members_of
from ..bundles.model import STRANGE, FeedError, short_id, strange
from ..cvelist import devices, record, texts, windows
from ..cvelist import programs as on_windows
from ..feeds import deltalog
from ..fetch import PURPOSE_FEED, FetchError, read_body, check_url
from ..lists import rows as lists_rows
from ..programs import reader as programs
from ..util import info, now_at, parse_json, parse_rfc3339, read_json, rfc3339, sha256_hex, utc_now, write_json

LOG_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
RECORD_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{place}"
FORMAT = 1
STATE = "state.json"
LEAST = 400_000  # fewer records mean that the archive is cut off
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024
MAX_LOG_BYTES = 256 * 1024 * 1024
MOST_SINGLE = 6_000  # more changed records than this, and the whole archive is the shorter way
WHOLE_AGAIN = timedelta(days=30)
ATTEMPTS = 3
_MEMBER = re.compile(r"(?:^|/)cves/([0-9]{4}/[0-9]+xxx/CVE-([0-9]{4}-[0-9]{4,})\.json)$")
_DELTA = re.compile(r"^[^/]+/cves/delta\.json$")
_KEPT = ("title", "affected", "references", "metrics")
# The files that decide what wants() answers.
_TABLES = ("cvelist/devices.py", "cvelist/windows.py", "cvelist/programs.py", "data/windows_programs.yaml", "programs/reader.py", "programs/table.yaml", "programs/libraries.yaml", "lists/rows.py", "gather/cvelist.py")


@dataclass
class Done:
    """What one run did."""

    whole: bool  # the archive was read, and not single records
    changed: int  # records that are new or other than before
    time: str  # until when the list is known


def place(cve: str) -> str:
    """Where a record stands in the list, "2026/159xxx/CVE-2026-159651.json". The archive has its files in the order of these texts."""
    year, _, number = cve.partition("-")
    return f"{year}/{number[:-3] or 0}xxx/CVE-{cve}.json"


def tables() -> str:
    """The digest of everything that decides which records are kept."""
    home = Path(__file__).resolve().parent.parent
    return sha256_hex(b"".join((home / name).read_bytes() for name in _TABLES))


class Wanted:
    """Which records some reader can use."""

    def __init__(self) -> None:
        self._windows, self._linux = on_windows.Reader(), programs.Reader([*programs.load(programs.TABLE), *programs.load(programs.LIBRARIES)])
        self._makers = {cna for cna, _ in lists_rows.RECORDS.values()}

    def __call__(self, one: record.Record) -> bool:
        return one.cna == windows.CNA or one.cna in self._makers or windows.Reader.wants(one) or devices.Reader.wants(one) or self._windows.wants(one) or self._linux.wants(one)


def _english(said: Any) -> list[dict[str, str]]:
    """The first English text of a list. The readers take no other."""
    value = record._english(said)
    return [{"lang": "en", "value": value}] if value else []


def slim(document: dict[str, Any]) -> dict[str, Any]:
    """A record without what no reader looks at: credits, timelines, workarounds, other languages."""
    cna = document["containers"]["cna"]
    own = {key: cna[key] for key in _KEPT if cna.get(key)}
    for key in ("descriptions", "solutions"):
        if said := _english(cna.get(key)):
            own[key] = said
    out: dict[str, Any] = {"cveMetadata": document["cveMetadata"], "containers": {"cna": own}}
    added = [{key: part[key] for key in ("references", "metrics") if part.get(key)} for part in document["containers"].get("adp") or [] if isinstance(part, dict)]
    if any(added):
        out["containers"]["adp"] = [part for part in added if part]
    return out


def line_of(cve: str, content: bytes, wanted: Callable[[record.Record], bool]) -> tuple[str, bytes] | None:
    """("records" or "texts", the line that is kept) of a record, None for one that was withdrawn or says nothing."""
    document = parse_json(content)
    one = record.from_document(document)
    if one is None:
        return None
    if one.id != cve:
        raise ValueError(f"the file of CVE-{cve} holds CVE-{one.id}")
    if wanted(one):
        return "records", files.dump(slim(document))
    text = texts.text(document)
    return ("texts", files.dump({**text, "title": meta.title_of(text["title"])})) if text else None


_ID = {"records": re.compile(rb'"cveId":"CVE-([0-9]{4}-[0-9]{4,})"'), "texts": re.compile(rb'^\{"id":"([0-9]{4}-[0-9]{4,})"')}


class _Pack:
    """Writes one of the two files and counts its lines."""

    def __init__(self, directory: Path, kind: str) -> None:
        self.kind, self.path, self.lines = kind, directory / f".new-{kind}.jsonl.gz", 0
        self._raw = open(self.path, "wb")
        self._out = gzip.GzipFile(filename="", mode="wb", fileobj=self._raw, compresslevel=5, mtime=0)

    def add(self, line: bytes) -> None:
        self._out.write(line + b"\n")
        self.lines += 1

    def done(self) -> dict[str, Any]:
        self.close()
        digest, size = _digest(self.path), self.path.stat().st_size
        name = f"{self.kind}-{digest[:16]}.jsonl.gz"
        self.path.replace(self.path.with_name(name))
        return {"name": name, "sha256": digest, "size": size, "lines": self.lines}

    def close(self) -> None:
        self._out.close()
        self._raw.close()


def _digest(path: Path) -> str:
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


class Store:
    """The directory with the two files and state.json."""

    def __init__(self, directory: Path, *, policy: config.HostPolicy | None = None, transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], datetime] = utc_now, least: int = LEAST) -> None:
        self.directory, self._policy, self._sleep, self._clock, self._least = Path(directory), policy or config.HostPolicy(), sleep, clock, least
        self._client = httpx.Client(timeout=config.HTTP_TIMEOUT_SECONDS, follow_redirects=False, transport=transport, limits=httpx.Limits(max_connections=1), headers={"User-Agent": config.USER_AGENT})

    def close(self) -> None:
        self._client.close()

    # -- the disk --------------------------------------------------------------------

    def state(self) -> dict[str, Any] | None:
        """What the directory holds, None when it holds nothing or something is damaged."""
        try:
            state = read_json(self.directory / STATE)
            for kind in ("records", "texts"):
                entry = state["files"][kind]
                path = self.directory / entry["name"]
                if path.stat().st_size != entry["size"] or _digest(path) != entry["sha256"]:
                    return None
            parse_rfc3339(state["time"])
            return state if state["format"] == FORMAT else None
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _need(self) -> dict[str, Any]:
        state = self.state()
        if state is None:
            raise FeedError(f"{self.directory} holds no usable copy of the CVE List")
        return state

    @property
    def records(self) -> Path:
        """The file with the records, in the form that record.records() reads."""
        return self.directory / self._need()["files"]["records"]["name"]

    def texts(self) -> Path:
        return self.directory / self._need()["files"]["texts"]["name"]

    def _lines(self, state: dict[str, Any], kind: str) -> Iterator[tuple[str, bytes]]:
        """(place, line) of a file, in its order."""
        entry, count = state["files"][kind], 0
        with gzip.open(self.directory / entry["name"], "rb") as handle:
            for line in handle:
                match = _ID[kind].search(line)
                if match is None:
                    raise FeedError(f"{entry['name']} is damaged")
                count += 1
                yield place(match.group(1).decode()), line.rstrip(b"\n")
        if count != entry["lines"]:
            raise FeedError(f"{entry['name']} has {count} lines, and {entry['lines']} were written")

    def _write(self, fill: Callable[[dict[str, _Pack]], dict[str, Any]]) -> dict[str, Any]:
        """Two new files and a new state, or nothing."""
        self.directory.mkdir(parents=True, exist_ok=True)
        packs = {kind: _Pack(self.directory, kind) for kind in ("records", "texts")}
        try:
            state = fill(packs)
            state = {"format": FORMAT, "tables": tables(), **state, "files": {kind: pack.done() for kind, pack in packs.items()}}
            write_json(self.directory / STATE, state)
        finally:
            for pack in packs.values():
                pack.close()
                pack.path.unlink(missing_ok=True)
        names = {entry["name"] for entry in state["files"].values()}
        for old in self.directory.glob("*.jsonl.gz"):
            if old.name not in names:
                old.unlink()
        return state

    # -- the network -----------------------------------------------------------------

    def _get(self, url: str, limit: int) -> tuple[int, bytes]:
        """(status, body). One more attempt when the connection breaks or the site asks for a pause."""
        for last in (False, True):
            try:
                check_url(url, self._policy, PURPOSE_FEED)
                with self._client.stream("GET", url) as response:
                    if response.status_code in (429, 500, 502, 503, 504) and not last:
                        wait = response.headers.get("retry-after", "")
                        pause = int(wait) if wait.isdigit() else 10
                        if pause > 120:
                            raise FeedError(f"{url}: HTTP {response.status_code}, the site asks to wait {pause} s")
                    else:
                        return response.status_code, read_body(response, url, limit) if response.status_code == 200 else b""
            except FetchError as exc:
                raise FeedError(str(exc)) from None
            except httpx.HTTPError as exc:
                if last:
                    raise FeedError(f"{url}: {type(exc).__name__}: {exc}") from None
                pause = 5
            self._sleep(pause)
        raise AssertionError

    def bring_up_to_date(self) -> Done:
        """Read what changed, or the whole list. FeedError when neither works. What was there stays then."""
        now, state = self._clock(), self.state()
        why = "there is no copy of it here" if state is None else "the tables of this program changed" if state["tables"] != tables() else "the last time was a month ago" if now - parse_rfc3339(state["whole_on"]) > WHOLE_AGAIN else ""
        if state is not None and not why:
            try:
                changed = self._changed(state)
                if changed is not None:
                    return self._single(state, *changed)
                why = "more changed than is worth asking for one by one"
            except FeedError as exc:
                why = f"the single records could not be read ({exc})"
        info(f"cve-list: the whole list is read, because {why}. That is one download of some 600 MB")
        return self._whole(state)

    def _changed(self, state: dict[str, Any]) -> tuple[dict[str, str], str] | None:
        """(flaw -> when it changed, how far the log goes). None when the whole list is the better way."""
        status, body = self._get(LOG_URL, MAX_LOG_BYTES)
        try:
            log = parse_json(body) if status == 200 else None
            times = [run["fetchTime"] for run in log or ()]
            for time_ in (*times[:1], *times[-1:]):
                parse_rfc3339(time_)
        except (ValueError, KeyError, TypeError) as exc:
            raise FeedError(f"{LOG_URL} has another form: {type(exc).__name__}") from None
        if not times:
            raise FeedError(f"{LOG_URL}: HTTP {status}, no log of changes")
        if min(times) > state["log_time"]:
            return None  # it begins behind the last run
        found = {one["id"].removeprefix("CVE-"): one["date_updated"] for one in deltalog.changes(log, since=state["log_time"])}
        found = {cve: day for cve, day in found.items() if short_id(f"CVE-{cve}")}
        found = {**state["waiting"], **found}
        return None if len(found) > MOST_SINGLE else (found, max(times[0], state["log_time"]))

    def _single(self, state: dict[str, Any], changed: dict[str, str], log_time: str) -> Done:
        """Fetch the changed records and put them into the two files."""
        wanted, new, waiting, damaged = Wanted(), {"records": {}, "texts": {}}, {}, 0
        for number, (cve, day) in enumerate(sorted(changed.items()), 1):
            status, body = self._get(RECORD_URL.format(place=place(cve)), config.MAX_CVE_RECORD_BYTES)
            if status == 404:
                waiting[cve] = day  # the log is ahead of the files by some minutes
                continue
            if status != 200:
                raise FeedError(f"CVE-{cve}: HTTP {status}")
            try:
                if _older(body, day):
                    waiting[cve] = day
                made = line_of(cve, body, wanted)
            except STRANGE:
                damaged += 1
                waiting[cve] = day
                continue
            for kind, lines in new.items():
                lines[place(cve)] = made[1] if made and made[0] == kind else None
            if number % 500 == 0:
                info(f"cve-list: {number} of {len(changed)} changed records")
        if damaged > max(5, len(changed) // 10):
            raise FeedError(f"{damaged} of {len(changed)} changed records do not have the known form")
        waiting = {cve: day for cve, day in waiting.items() if self._clock() - _day(day, self._clock()) < timedelta(days=3)}

        def fill(packs: dict[str, _Pack]) -> dict[str, Any]:
            for kind, pack in packs.items():
                for line in _merged(self._lines(state, kind), new[kind]):
                    pack.add(line)
            return {"time": rfc3339(parse_rfc3339(log_time)), "log_time": log_time, "whole_on": state["whole_on"], "count": state["count"], "waiting": waiting}

        info(f"cve-list: {len(changed)} records changed since {state['time']}")
        if not any(new.values()):
            write_json(self.directory / STATE, {**state, "time": rfc3339(parse_rfc3339(log_time)), "log_time": log_time, "waiting": waiting})
            return Done(False, 0, rfc3339(parse_rfc3339(log_time)))
        return Done(False, len(changed), self._write(fill)["time"])

    def _whole(self, before: dict[str, Any] | None) -> Done:
        """Read the archive while it arrives."""
        for attempt in range(1, ATTEMPTS + 1):
            try:
                state = self._write(self._read_archive(before))
                return Done(True, state["count"], state["time"])
            except _Broken as exc:
                if attempt == ATTEMPTS:
                    raise FeedError(f"{exc}. Gave up after {ATTEMPTS} attempts") from None
                info(f"cve-list: {exc}. Trying again in 20 s")
                self._sleep(20)
        raise AssertionError

    def _read_archive(self, before: dict[str, Any] | None) -> Callable[[dict[str, _Pack]], dict[str, Any]]:
        def fill(packs: dict[str, _Pack]) -> dict[str, Any]:
            wanted, count, damaged, last, log_time = Wanted(), 0, 0, "", ""
            try:
                check_url(record.ARCHIVE_URL, self._policy, PURPOSE_FEED)
                with self._client.stream("GET", record.ARCHIVE_URL, headers={"Accept-Encoding": "identity"}) as response:
                    if response.status_code != 200:
                        raise FeedError(f"{record.ARCHIVE_URL}: HTTP {response.status_code}")
                    body = _Stream(response.iter_raw(1 << 16), MAX_ARCHIVE_BYTES)
                    for name, content in members_of(body, "cvelist.tar.gz", record.MAX_UNPACKED_BYTES, wanted=lambda name: bool(_MEMBER.search(name) or _DELTA.match(name))):
                        match = _MEMBER.search(name)
                        if match is None:
                            log_time = str(parse_json(content)["fetchTime"])
                            continue
                        if match.group(1) <= last:
                            raise FeedError("the archive of the CVE List has its records in another order than before")
                        last, count = match.group(1), count + 1
                        try:
                            made = line_of(match.group(2), content, wanted)
                        except STRANGE as exc:
                            damaged += 1
                            info(f"cve-list: {name} has no known form: {strange(exc)}")
                            continue
                        if made:
                            packs[made[0]].add(made[1])
                        if count % 20_000 == 0:
                            now_at(f"{count:,} of some {before['count'] if before else 450_000:,} records")
                        if count % 100_000 == 0:
                            info(f"cve-list: {count} records")
            except FetchError as exc:
                raise FeedError(str(exc)) from None
            except httpx.HTTPError as exc:
                raise _Broken(f"{record.ARCHIVE_URL}: {type(exc).__name__}: {exc}") from None
            except FeedError as exc:
                raise (_Broken if "damaged or cut off" in str(exc) else FeedError)(str(exc)) from None
            except STRANGE as exc:
                raise FeedError(f"the archive of the CVE List has another structure: {strange(exc)}") from None
            least = max(self._least, before["count"] - before["count"] // 100 if before else 0)
            if count < least or not log_time:
                raise FeedError(f"the archive of the CVE List has only {count} records, at least {least} are expected" if count < least else "the archive of the CVE List does not say from when it is")
            if damaged > count // 1000:
                raise FeedError(f"{damaged} of {count} records of the CVE List do not have the known form")
            return {"time": rfc3339(parse_rfc3339(log_time)), "log_time": log_time, "whole_on": rfc3339(self._clock()), "count": count, "waiting": {}}

        return fill


class _Broken(FeedError):
    """The connection broke. Worth another attempt."""


def _day(value: str, otherwise: datetime) -> datetime:
    try:
        return parse_rfc3339(value)
    except ValueError:
        return otherwise - timedelta(days=10)


def _older(body: bytes, day: str) -> bool:
    """Whether the record that came is one from before the change: the servers keep a copy for some minutes."""
    said = str((parse_json(body)["cveMetadata"]).get("dateUpdated") or "")
    try:
        return bool(day and said) and parse_rfc3339(said) < parse_rfc3339(day)
    except ValueError:
        return False


def _merged(old: Iterable[tuple[str, bytes]], new: dict[str, bytes | None]) -> Iterator[bytes]:
    """The lines of a file with the new ones in their place. None takes a line out."""
    rest = sorted(new)
    at = 0
    for where, line in old:
        while at < len(rest) and rest[at] < where:
            if (put := new[rest[at]]) is not None:
                yield put
            at += 1
        if at < len(rest) and rest[at] == where:
            if (put := new[where]) is not None:
                yield put
            at += 1
        else:
            yield line
    yield from (line for where in rest[at:] if (line := new[where]) is not None)
