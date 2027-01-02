"""Systems whose records name several branches in one breath: Sophos Firewall, DSM, QTS, QuTS hero and RouterOS.

A record says "unspecified below 18.5 MR5" and "unspecified below 19.0 MR2" for one flaw, or "7.2.1 below 7.2.1-69057-6"
beside "7.2 below 7.2-64570-4". Read one by one, the higher end would call the repaired version of the lower branch
affected. So the ends of a record are put in order first, and a range without a start begins where the branch of the one
before it is over. What lies between two branches is then affected, as the record says: "below 19.0 MR2" is everything
older that no other end repairs.

These makers write "before" and mean it: from the named version on the flaw is gone, to the end of its branch, and from
the highest named version on in later branches too. That last step needs a record that could be read to its end. A record
that somebody else wrote (RouterOS: MikroTik writes none) is believed for "affected" only.

What a person read on a page of the maker stands in data/device_typed.yaml, with the words and the address. It is put
beside the record, and "affected" of either one counts.
"""

from __future__ import annotations

import re
from functools import cmp_to_key
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..bundles.model import FeedError
from ..util import read_yaml
from .schemes import branch, compare, parse

if TYPE_CHECKING:
    from .devices import Said, System

TYPED = Path(__file__).resolve().parent.parent / "data" / "device_typed.yaml"
WHERE_DSM = "Control Panel, Update & Restore: the number behind \"Update\""

_LOWEST = {"sfos": "0.0.0", "dsm": "0.0-0", "qts": "0.0.0.0", "routeros": "0.0"}
_FIRST = {"sfos": "{}.{}.0", "dsm": "{}.{}-0", "qts": "{}.{}.0.0", "routeros": "{}.{}beta0"}
RECORD = "cve-record"  # the words of the record itself, which the header of the file names already
NOWHERE = ("", "0", "?", "-", "unspecified")


def clean(scheme: str, text: str) -> str:
    """How the scheme writes a version of a record. A text that is no version comes back as it is."""
    text = " ".join(text.split())
    if scheme == "sfos":  # "19.0 GA", "18.5 MR3", "21.0 MR1 (21.0.1)"
        match = re.fullmatch(r"v?([0-9]{1,2}\.[0-9]{1,2}) (?:GA|MR([0-9]{1,2}))(?: \([0-9.]+\))?", text)
        return f"{match.group(1)}.{match.group(2) or 0}" if match else text.removeprefix("v")
    if scheme == "qts":  # "QTS 5.1.2.2533 build 20230926", "h5.1.2.2534 build 20230927"
        return re.sub(r"(?i)^(?:QTS |QuTS hero )?h?([0-9][0-9.x*]*)(?: build [0-9]{8})?$", r"\1", text)
    return text


def _place(scheme: str, start: str, end: str, before: str) -> str:
    """The first affected version of a range that ends at end. before is the end of the range in front of it, or ""."""
    if parse(scheme, start) is not None and not (scheme == "routeros" and start.count(".") == 1):
        return start
    lower = min((one.strip() for one in start.split(",")), key=lambda one: [int(n) for n in re.findall("[0-9]+", one)] or [0])
    lower = lower.removeprefix("h")
    here = (branch(scheme, end) or (0, 0))[:2]
    same = bool(before) and branch(scheme, before) == branch(scheme, end)
    if match := re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,3})(?:\.[x*])?", lower):
        if same and (int(match.group(1)), int(match.group(2))) == here:
            return _behind(scheme, before, end)
        return _FIRST[scheme].format(*match.groups())
    if re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}", lower):  # "7.2.1", "5.0.1"
        return _behind(scheme, before, end) if same else _within(scheme, end)
    if match := re.fullmatch(r"([0-9]{1,2})(?:\.[x*]){1,2}", lower):
        return _FIRST[scheme].format(match.group(1), 0)
    if lower not in NOWHERE:
        return ""
    if not before:
        return _LOWEST[scheme]
    return _behind(scheme, before, end) if same and scheme == "dsm" else line_end(scheme, before)


def line_end(scheme: str, version: str) -> str:
    """The first version behind the branch that gets its repairs together: 18.6.0 for 18.5.5. QTS 4 has one for each third number."""
    if scheme == "qts" and version.startswith("4."):
        major, minor, micro, _ = version.split(".")
        return f"{major}.{minor}.{int(micro) + 1}.0"
    major, minor = (int(n) for n in re.findall("[0-9]+", version)[:2])  # type: ignore[assignment]
    return _FIRST[scheme].format(major, minor + 1)


def _within(scheme: str, end: str) -> str:
    """The first version of the release that end belongs to: 5.0.1.0 for 5.0.1.2376, and build 69057 for 7.2.1-69057-6."""
    if scheme == "qts":
        return end.rpartition(".")[0] + ".0"
    return re.sub(r"^([^-]+-[0-9]+).*$", r"\1", end) if scheme == "dsm" else end.rpartition(".")[0] + ".0"


def _behind(scheme: str, before: str, end: str) -> str:
    """Where the next range of the same branch begins: 7.2-64571 behind 7.2-64570-4, and 4.3.4.0 behind 4.3.3.1252."""
    if scheme == "dsm":
        line, build = re.match(r"([0-9]+\.[0-9]+)[^-]*-([0-9]+)", before).groups()  # type: ignore[union-attr]
        return f"{line}-{int(build) + 1}"
    return _within(scheme, end) if _within(scheme, before) != _within(scheme, end) else before


def read(system: System, said: Said, entries: list[dict[str, Any]], count: Any, unreadable: Any) -> None:
    """Put all entries of one record about one system into said."""
    from .devices import DEFAULT, NOT_READ, _versions, text  # here, because that module reads this one

    scheme = system.scheme
    ends: list[tuple[str, str, bool]] = []  # (start as written, end, whether the maker names it as good)
    if system.foreign:
        said.open = True  # its "unaffected" is not the word of the maker
    for entry in entries:
        default = entry.get("defaultStatus")
        if default == "affected":
            said.doubts.add(DEFAULT)
        elif default != "unaffected":
            said.open = True
        for version in _versions(entry):
            version = version if isinstance(version, dict) else {}
            if any(not isinstance(version.get(key) or "", str) for key in ("version", "lessThan", "lessThanOrEqual")):
                version = {}
            start, below, last = (clean(scheme, text(version.get(key))) for key in ("version", "lessThan", "lessThanOrEqual"))
            if version.get("status") == "unaffected":
                if not system.foreign and (match := re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,3})(?:\.[x*])?", start)) and not last and (not below or below.startswith(f"{match.group(1)}.{match.group(2)}.")):
                    end = below if parse(scheme, below) else _FIRST[scheme].format(match.group(1), int(match.group(2)) + 1)
                    said.repaired.add((_FIRST[scheme].format(*match.groups()), end))
                continue
            if version.get("status") == "unknown":
                said.open = True
                continue
            count[system.id] += 1
            if not below and not last:
                match = re.fullmatch(r"(?:([0-9.]+x) )?(?:before |All versions prior to version |< ?)(.+)", start)
                if match:
                    start, below = match.group(1) or "", clean(scheme, match.group(2))
                elif parse(scheme, start) is not None:
                    said.listed.add(start)
                    continue
            if match := re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,3})\.\*", below):  # the whole branch
                below, named = _FIRST[scheme].format(match.group(1), int(match.group(2)) + 1), False
            else:
                named = bool(below)
            if last:
                below = system_behind(scheme, last)
            if parse(scheme, below) is None or version.get("changes"):
                unreadable[system.id] += 1
                said.doubts.add(NOT_READ)
                continue
            ends.append((start, below, named))
    unread = NOT_READ in said.doubts
    ends = sorted(set(ends), key=cmp_to_key(lambda a, b: compare(scheme, a[1], b[1]) or 0))
    before = ""
    for number, (start, end, named) in enumerate(ends):
        first = _place(scheme, start, end, before)
        if parse(scheme, first) is None:
            unreadable[system.id] += 1
            said.doubts.add(NOT_READ)
            continue
        if compare(scheme, first, end) == -1:
            said.ranges.add((first, end))
        if named and not system.foreign:
            if number + 1 == len(ends):
                until = "" if not unread else line_end(scheme, end)
            else:  # Synology repairs several releases of one branch side by side: 7.2, 7.2.1 and 7.2.2
                beside = scheme == "dsm" and branch(scheme, ends[number + 1][1]) == branch(scheme, end)
                until = _behind(scheme, end, end) if beside else line_end(scheme, end)
            said.repaired.add((end, until))
        if scheme == "dsm" and (match := re.fullmatch(r"([0-9.]+-[0-9]+)-([1-9][0-9]*)", end)):
            said.unless.add((f"{match.group(1)} Update {match.group(2)}", WHERE_DSM, match.group(1), end))
        before = end


def system_behind(scheme: str, last: str) -> str:
    from .schemes import SCHEMES

    after = SCHEMES[scheme].after
    return after(last) if after and parse(scheme, last) is not None else ""


def typed(path: Path = TYPED) -> list[dict[str, Any]]:
    """What was typed from the pages of the makers, checked."""
    entries = []
    for entry in read_yaml(path)["flaws"]:
        cves, systems = entry.pop("cves", None) or [entry.get("cve")], entry.pop("systems", None) or [entry.get("system")]
        entries += [{**entry, "system": system, "cve": cve} for system in systems for cve in cves]
    from .devices import BY_ID

    for entry in entries:
        where = f"{path.name}, {entry.get('system')} {entry.get('cve')}"
        if set(entry) - {"system", "cve", "feed", "affected", "good", "unless", "page", "words", "read_on", "seen", "record", "listed"} or not {"system", "cve", "feed", "affected", "page", "words", "read_on"} <= set(entry):
            raise FeedError(f"{where}: the members are not the known ones")
        if entry["system"] not in BY_ID or not str(entry["page"]).startswith("https://") or not str(entry["words"]).strip():
            raise FeedError(f"{where}: the system, the page or the words are missing")
        if entry.get("record", "adds") not in ("adds", "stands", "fills", "is wrong"):
            raise FeedError(f"{where}: {entry['record']!r} says nothing about the record")
        if entry.get("record") == "fills" and entry.get("good"):
            raise FeedError(f"{where}: what fills a gap between other sources calls no version good")
        scheme = BY_ID[entry["system"]].scheme
        for version in entry.get("listed", []):
            if parse(scheme, version) is None:
                raise FeedError(f"{where}: {version} is no version")
        for start, end in [*entry["affected"], *entry.get("good", []), *((u["from"], u["below"]) for u in entry.get("unless", []))]:
            if parse(scheme, start) is None or (end and compare(scheme, start, end) != -1):
                raise FeedError(f"{where}: {start} to {end or 'the end'} is no range")
    return entries


def typed_on(entries: list[dict[str, Any]]) -> dict[str, str]:
    """Feed -> the last day on which a page of it was read for a typed line."""
    out: dict[str, str] = {}
    for entry in entries:
        out[entry["feed"]] = max(out.get(entry["feed"], ""), f"{entry['read_on']}T00:00:00Z")
    return out


def merge(reader: Any, entries: list[dict[str, Any]], *, last: bool = False) -> None:
    """Put the typed flaws beside the records. With last, behind the notices of the makers, only those that take the place of
    everything else, because a maker has corrected his notice and not the record, and those that fill a gap which all other
    sources leave. Whatever stands beside a record before that keeps the NVD out, and its list would be gone."""
    from .devices import BY_ID, Said

    for entry in entries:
        wrong = entry.get("record") == "is wrong"
        fills = entry.get("record") == "fills"
        if last and not wrong and not fills or fills and not last:
            continue
        system = BY_ID[entry["system"]]
        cve = str(entry["cve"]).removeprefix("CVE-")
        if wrong:
            # What the record says about versions that it does not name still holds.
            before = reader.said[system.id].get(cve)
            reader.said[system.id][cve] = Said(open=before is None or before.open)
        if system.foreign:  # the maker's own page counts before the record that somebody else wrote
            reader.said[system.id][cve] = Said()
        said = reader.said[system.id].setdefault(cve, Said())
        said.ranges |= {(start, end or "") for start, end in entry["affected"]}
        said.listed |= {*entry.get("listed", [])}
        said.repaired |= {(start, end or "") for start, end in entry.get("good", [])}
        said.unless |= {(u["patch"], u.get("where", ""), u["from"], u["below"]) for u in entry.get("unless", [])}
        if entry.get("record", "adds") == "adds":
            said.open = True  # a version that neither names is unknown
        if entry["feed"] != RECORD:
            said.by.add(entry["feed"])
