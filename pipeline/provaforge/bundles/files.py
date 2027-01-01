"""The bundle files of SPEC section 7.1: writing them, and reading them back.

Rows about something else than packages (format 1.3) are in makers.py.

The same statements give the same bytes: every list and every line is sorted,
the JSON is compact and the gzip header has no time and no name. (The packed
bytes also depend on the zlib library. Another one may pack differently, and
the text inside is the same.)

Reading is strict. It is used to compare a new bundle with the one before and
to check, right before signing, that the files are what the report says.
"""

from __future__ import annotations

import json
import re
import zlib
from pathlib import Path
from typing import Any

from .. import config, versions
from ..feeds import BINARY, split_kind, valid_package
from ..util import parse_json, sha256_hex
from .model import ALL, FIXED, LATEST, NOT_AFFECTED, RANGE, SUBSCRIPTION, UNDETERMINED, UNFIXED, FeedError, ReleaseRows, file_order

FORMAT = "1.0"
ROWS_FORMAT = "1.1"  # a rows file that tells which versions the release has published
BOTH_FORMAT = "1.2"  # and has fixes that subscribers got in another version than everybody
# In a file of these feeds the versions that a release has published are from a source of their own, with its own terms.
PUBLISHED_FROM = {"alpine-secdb": "alpine-index"}
# What the first source lacks in a file of these feeds is from the others.
COMPLETED_FROM = {"suse-oval": ("suse-osv",), "suse-oval-updates": ("suse-osv",)}
_GZIP_HEAD = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff"
_ID_RE = re.compile(r"[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11})", re.ASCII)
_COPIED = ("distro", "release", "year", "feed", "feed_time", "url", "licence")
SIGNALS_PATH = "signals.json.gz"
SUBSCRIBERS = "subscribers"


def dump(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def pack(raw: bytes) -> bytes:
    """One gzip member without a time and a name."""
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    body = packer.compress(raw) + packer.flush()
    return _GZIP_HEAD + body + zlib.crc32(raw).to_bytes(4, "little") + (len(raw) & 0xFFFFFFFF).to_bytes(4, "little")


def unpack(packed: bytes, raw_size: int) -> bytes:
    """The content of a gzip file, which must have exactly raw_size bytes. Never unpacks more."""
    unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        raw = unpacker.decompress(packed, raw_size + 1)
        if len(raw) == raw_size and not unpacker.eof:
            raw += unpacker.decompress(unpacker.unconsumed_tail, 1)
    except zlib.error as exc:
        raise FeedError(f"not a gzip file: {exc}") from None
    if len(raw) != raw_size or not unpacker.eof or unpacker.unused_data:
        raise FeedError(f"does not unpack to exactly {raw_size} bytes of one gzip member")
    return raw


# --- lines ---------------------------------------------------------------------------


def package_line(
    package: str, module: str, cves: dict[str, tuple[str, str]], published: list[str] | None = None, subscribers: dict[str, str] | None = None
) -> dict[str, Any]:
    """One line of a rows file, keys in the order of the SPEC."""
    by_status: dict[str, dict[str, list[str]]] = {}
    for cve in sorted(cves):
        status, version = cves[cve]
        by_status.setdefault(status, {}).setdefault(version, []).append(cve)
    name, is_binary = split_kind(package)
    line: dict[str, Any] = {"package": name}
    if module:
        line["module"] = module
    if is_binary:
        line["package_kind"] = "binary"
    if published:
        line["published"] = sorted(published)
    for status in (FIXED, SUBSCRIPTION):
        if status in by_status:
            line[status] = {version: by_status[status][version] for version in sorted(by_status[status])}
    if subscribers:
        line[SUBSCRIBERS] = {version: sorted(cve for cve, v in subscribers.items() if v == version) for version in sorted(set(subscribers.values()))}
    for status in (UNFIXED, NOT_AFFECTED, UNDETERMINED):
        if status in by_status:
            line[status] = by_status[status][""]
    if RANGE in by_status:
        line["ranges"] = []
        for limits in sorted(by_status[RANGE]):
            introduced, _, fixed = limits.partition(" ")
            line["ranges"].append({"introduced": introduced, **({"fixed": fixed} if fixed else {}), "ids": by_status[RANGE][limits]})
    return line


def rows_raw(rows: ReleaseRows, header: dict[str, Any]) -> tuple[bytes, int]:
    """(text of a rows file, number of its package lines)."""
    if rows.how:
        header = {**header, "schema_version": BOTH_FORMAT if any(rows.subscribers.values()) else ROWS_FORMAT, "published": rows.how}
    lines = [dump(header)]
    for package, module in sorted(rows.packages, key=file_order):
        published = rows.published.get(package) if rows.how and not module else None
        line = dump(package_line(package, module, rows.packages[(package, module)], published, rows.subscribers.get(package) if rows.how and not module else None))
        if len(line) > config.MAX_BUNDLE_LINE_BYTES:
            raise FeedError(f"{rows.path}: the line of {package} has {len(line)} bytes, over the cap of {config.MAX_BUNDLE_LINE_BYTES}")
        lines.append(line)
    return b"\n".join(lines) + b"\n", len(lines) - 1


def meta_raw(lines: list[dict[str, Any]], header: dict[str, Any]) -> tuple[bytes, int]:
    ordered = sorted(lines, key=lambda line: line["id"])
    return b"\n".join([dump(header), *map(dump, ordered)]) + b"\n", len(ordered)


def write(directory: Path, path: str, raw: bytes, records: int, header: dict[str, Any], **extra: Any) -> dict[str, Any]:
    """Write one bundle file and return its index entry."""
    if len(raw) > config.MAX_BUNDLE_RAW_BYTES:
        raise FeedError(f"{path} has {len(raw)} bytes before packing, over the cap of {config.MAX_BUNDLE_RAW_BYTES}")
    packed = pack(raw)
    if len(packed) > config.MAX_BUNDLE_BYTES:
        raise FeedError(f"{path} has {len(packed)} bytes, over the cap of {config.MAX_BUNDLE_BYTES}")
    target = directory / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(packed)
    entry = {"path": path, "kind": header["kind"], "sha256": sha256_hex(packed), "size": len(packed), "raw_size": len(raw), "records": records}
    entry.update({key: header[key] for key in _COPIED if key in header})
    entry.update(extra)
    return entry


# --- reading ---------------------------------------------------------------------------


def unpack_file(path: Path) -> bytes:
    """The text of a packed file for which there is no entry yet."""
    try:
        packed = Path(path).read_bytes()
    except OSError as exc:
        raise FeedError(f"{path} cannot be read: {exc.strerror}") from None
    size = int.from_bytes(packed[-4:], "little")
    if len(packed) > config.MAX_BUNDLE_BYTES or not 0 < size <= config.MAX_BUNDLE_RAW_BYTES:
        raise FeedError(f"{path} is too large")
    try:
        return unpack(packed, size)
    except FeedError as exc:
        raise FeedError(f"{path} {exc}") from None


def raw_of(directory: Path, entry: dict[str, Any]) -> bytes:
    path = Path(directory) / entry["path"]
    try:
        packed = path.read_bytes()
    except OSError as exc:
        raise FeedError(f"{path} cannot be read: {exc.strerror}") from None
    if len(packed) != entry["size"] or sha256_hex(packed) != entry["sha256"]:
        raise FeedError(f"{path} is not the file that its entry describes")
    if not 0 < entry["raw_size"] <= config.MAX_BUNDLE_RAW_BYTES:
        raise FeedError(f"{path}: raw_size {entry['raw_size']} is out of bounds")
    try:
        return unpack(packed, entry["raw_size"])
    except FeedError as exc:
        raise FeedError(f"{path} {exc}") from None


def format_of(directory: Path, entry: dict[str, Any]) -> str:
    """The version of the format of a bundle file, which decides what engine can read it."""
    raw = raw_of(directory, entry)
    return str(parse_json(raw if entry["kind"] == "signals" else raw.partition(b"\n")[0]).get("schema_version"))


def differs(header: dict[str, Any], entry: dict[str, Any]) -> bool:
    """Whether the header of a file says something else than its entry in an index."""
    return header.get("kind") != entry["kind"] or any(header.get(key) != entry.get(key) for key in _COPIED)


def head(directory: Path, entry: dict[str, Any]) -> dict[str, Any]:
    """The first line of a rows or meta file, and what a signals file says besides its list."""
    document = parse_json(raw if entry["kind"] == "signals" else raw.partition(b"\n")[0]) if (raw := raw_of(directory, entry)) else None
    if not isinstance(document, dict):
        raise FeedError(f"{entry['path']} has no head")
    return {key: value for key, value in document.items() if key != "kev"}


def as_written(entry: dict[str, Any], raw: bytes, again: bytes) -> None:
    """What was read, written once more, has to be the same bytes.

    A line can say more than what was read from it: a name that stands twice, a number in another form. This program
    takes one of two values, and the scanner refuses the line. Its rows would be gone there, and no report would tell.
    """
    if raw != again:
        lines, others = raw.split(b"\n"), again.split(b"\n")
        number = next((n for n, (a, b) in enumerate(zip(lines, others), 1) if a != b), min(len(lines), len(others)))
        raise FeedError(f"{entry['path']}, line {number}: it is not written the way that this program writes it, so the scanner could read something else in it")


def lines_in(raw: bytes, entry: dict[str, Any]) -> list[bytes]:
    """The header line and the lines of a file whose frame is the one of its entry."""
    lines = raw.split(b"\n")
    if lines.pop() != b"" or len(lines) != entry["records"] + 1:
        raise FeedError(f"{entry['path']} does not have {entry['records']} lines after its header")
    header = parse_json(lines[0])
    formats = (FORMAT, ROWS_FORMAT, BOTH_FORMAT) if entry["kind"] == "rows" else (FORMAT,)
    if header.get("schema_version") not in formats or differs(header, entry):
        raise FeedError(f"{entry['path']}: the header is not the one of its entry")
    return lines


def _ascending(values: list[Any]) -> bool:
    return all(a < b for a, b in zip(values, values[1:]))


def read_rows(directory: Path, entry: dict[str, Any], *, exact: bool = False) -> ReleaseRows:
    """Read a rows file and check everything the scanner checks, so that no line is skipped there.

    exact wants every byte to be the one that this program writes. That is for files that come from another job.
    """
    whole = raw_of(directory, entry)
    lines = lines_in(whole, entry)
    header = parse_json(lines[0])
    ecosystem = header.get("ecosystem")
    if ecosystem not in (versions.DEB, versions.RPM, versions.APK) or header.get("package_kind") != "source":
        raise FeedError(f"{entry['path']}: the header names another kind of package")
    rows = ReleaseRows(entry["distro"], entry["release"])
    rows.how = header.get("published", "")
    if (header["schema_version"] != FORMAT) != (rows.how in (ALL, LATEST)):
        raise FeedError(f"{entry['path']}: published does not fit the version of the format")
    last = ("", "", False)
    for number, raw in enumerate(lines[1:], 2):
        try:
            line = parse_json(raw)
            if line.get("package_kind", "binary") != "binary" or not valid_package(line["package"]):
                raise ValueError("the kind or the name of the package is wrong")
            key = ((BINARY if "package_kind" in line else "") + line["package"], line.get("module", ""))
            if file_order(key) <= last or set(line) - {"package", "module", "package_kind", FIXED, SUBSCRIPTION, UNFIXED, NOT_AFFECTED, UNDETERMINED, "ranges", *(("published",) if rows.how else ()), *((SUBSCRIBERS,) if header["schema_version"] == BOTH_FORMAT else ())}:
                raise ValueError("the order or the keys are wrong")
            last = file_order(key)
            cves: dict[str, tuple[str, str]] = {}

            def take(status: str, version: str, ids: list[str]) -> None:
                if not ids or not _ascending(ids) or not all(_ID_RE.fullmatch(i) for i in ids):
                    raise ValueError("a list of ids is empty, not in order or not of ids")
                if any(i in cves for i in ids):
                    raise ValueError("an id stands twice")
                cves.update(dict.fromkeys(ids, (status, version)))

            for status in (FIXED, SUBSCRIPTION):
                by_version = line.get(status, {})
                if not _ascending(list(by_version)) or not all(versions.usable(ecosystem, v) for v in by_version):
                    raise ValueError("versions are not in order or not versions")
                for version, ids in by_version.items():
                    take(status, version, ids)
            for status in (UNFIXED, NOT_AFFECTED, UNDETERMINED):
                if status in line:
                    take(status, "", line[status])
            for item in line.get("ranges", []):
                limits = [item["introduced"], item.get("fixed", "")]
                if not all(versions.usable(ecosystem, v) for v in limits if v):
                    raise ValueError("a range has no versions")
                take(RANGE, " ".join(limits), item["ids"])
            if not cves:
                raise ValueError("no statement")
            for version, ids in line.get(SUBSCRIBERS, {}).items():
                known = rows.subscribers.setdefault(key[0], {})
                if not versions.usable(ecosystem, version) or not ids or not _ascending(ids) or any(cves.get(i, ("",))[0] != FIXED or i in known for i in ids):
                    raise ValueError("subscribers names no version, or a CVE that has no fix for everybody")
                known.update(dict.fromkeys(ids, version))
            if "published" in line:
                listed = line["published"]
                if not listed or not _ascending(listed) or not all(versions.usable(ecosystem, v) for v in listed) or "module" in line:
                    raise ValueError("published is no list of versions in order")
                rows.published[key[0]] = listed
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise FeedError(f"{entry['path']}, line {number}: {exc}") from None
        rows.packages[key] = cves
    if exact:
        as_written(entry, whole, rows_raw(rows, header)[0])
    return rows


def read_meta(directory: Path, entry: dict[str, Any], *, exact: bool = False) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    last = ""
    whole = raw_of(directory, entry)
    lines = lines_in(whole, entry)
    for number, raw in enumerate(lines[1:], 2):
        try:
            line = parse_json(raw)
            identifier = line["id"]
            if identifier <= last or not _ID_RE.fullmatch(identifier) or not identifier.startswith(entry["year"] + "-") or not line["title"]:
                raise ValueError("the order, the id or the title is wrong")
        except (ValueError, KeyError, TypeError) as exc:
            raise FeedError(f"{entry['path']}, line {number}: {exc}") from None
        out[identifier] = line
        last = identifier
    if exact:
        as_written(entry, whole, meta_raw(list(out.values()), parse_json(lines[0]))[0])
    return out


def read_signals(directory: Path, entry: dict[str, Any], *, exact: bool = False) -> dict[str, dict[str, Any]]:
    whole = raw_of(directory, entry)
    try:
        document = parse_json(whole)
        listed = {item["id"]: item for item in document["kev"]}
        if len(listed) != entry["records"] or len(document["kev"]) != entry["records"] or not _ascending([i["id"] for i in document["kev"]]):
            raise ValueError("the entries are not in order or their number is wrong")
        if document.get("schema_version") != FORMAT or any(document.get(key) != entry.get(key) for key in _COPIED):
            raise ValueError("the header is not the one of its entry")
    except (ValueError, KeyError, TypeError) as exc:
        raise FeedError(f"{entry['path']}: {exc}") from None
    if exact:
        as_written(entry, whole, dump(document) + b"\n")
    return listed
