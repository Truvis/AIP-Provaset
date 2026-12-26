"""ports, enterprise-numbers and algorithms from the registries of IANA, card-makers from the one of IEEE.

- ports: what a port is reserved for, and the names that mDNS uses. It does not
  say what answers there.
- enterprise-numbers: the organisation behind a number in SNMP.
- algorithms: names of the methods of TLS and SSH, and what the IETF says about
  each: recommended or not.
- card-makers: the organisation behind the first digits of a MAC address.

The registries also hold names, mail addresses, postal addresses and dates of
people. None of that is read into a list.
"""

from __future__ import annotations

import csv
import io
import re
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from typing import Iterable

from ..bundles.model import FeedError
from .model import Made, day, put, text

_PORT_HEAD = ["Service Name", "Port Number", "Transport Protocol", "Description"]
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+*/-]{0,63}", re.ASCII)
_PROTOCOLS = ("tcp", "udp", "sctp", "dccp")
_NS = "{http://www.iana.org/assignments}"
_VALUE = re.compile(r"[!-~]{1,80}", re.ASCII)
_CARD_HEAD = ["Registry", "Assignment", "Organization Name", "Organization Address"]
_CARD_DIGITS = {"MA-L": 6, "MA-M": 7, "MA-S": 9}
_IEEE = "IEEE Registration Authority"  # it holds the blocks that it hands out in smaller parts

# Registry -> (name in the list, field with the judgement). Without a judgement the table is names only.
_TLS = {"tls-parameters-4": ("tls-cipher", "rec"), "tls-parameters-8": ("tls-group", "rec"), "tls-signaturescheme": ("tls-signature", "recommended")}
_SSH = {"ssh-parameters-16": ("ssh-kex", "implement"), "ssh-parameters-17": ("ssh-cipher", "implement"), "ssh-parameters-18": ("ssh-mac", "implement"), "ssh-parameters-19": ("ssh-key", "implement")}
_JUDGED = {
    "Y": "recommended", "N": "not judged", "D": "discouraged",
    "MUST": "recommended", "SHOULD": "recommended", "MAY": "not judged", "SHOULD NOT": "discouraged", "MUST NOT": "forbidden",
}


def read_ports(path: Path) -> Made:
    raw = Path(path).read_bytes().decode("utf-8", "replace")
    rows = csv.reader(io.StringIO(raw, newline=""))
    if next(rows, [])[:4] != _PORT_HEAD:
        raise FeedError("ports: the first line does not name the known columns")
    made = Made()
    names: dict[str, dict[str, str]] = {}
    for row in rows:
        made.entries += 1
        if len(row) < 4:
            made.unusable.add("line with too few columns", ",".join(row)[:80])
            continue
        name, number, protocol = row[0].strip(), row[1].strip(), row[2].strip().lower()
        if not name:
            continue  # reserved, or free
        if not _SERVICE.fullmatch(name) or protocol not in (*_PROTOCOLS, "") or not re.fullmatch(r"(?:[0-9]{1,5}(?:-[0-9]{1,5})?)?", number, re.ASCII):
            made.unusable.add("line without a usable name, port or protocol", ",".join(row[:3])[:80])
            continue
        about = text(row[3], 200)
        if not number:
            if protocol:  # a name for mDNS without a port of its own
                names.setdefault(f"_{name.lower()}._{protocol}", {}).setdefault(name, about)
            continue
        if not protocol:
            made.notes.add("port without a protocol", ",".join(row[:3])[:80])
            continue
        first, _, last = number.partition("-")
        if int(last or first) > 65535 or int(last or first) - int(first) > 1000:
            made.unusable.add("port that does not exist", number)
            continue
        for port in range(int(first), int(last or first) + 1):
            names.setdefault(f"{port}/{protocol}", {}).setdefault(name, about)
    for identifier, known in names.items():
        made.add(put({"id": identifier, "names": sorted(known)}, about=next((a for a in known.values() if a), None)))
    return made


def read_enterprises(path: Path) -> Made:
    """The number and the organisation. The two lines after them name a person and an address and are skipped."""
    lines = Path(path).read_bytes().decode("utf-8", "replace").splitlines()
    if not lines or lines[0].strip() != "PRIVATE ENTERPRISE NUMBERS":
        raise FeedError("enterprise-numbers: the file does not begin with its title")
    made = Made()
    for match in re.finditer(r"\(last updated ([0-9-]{10})\)", "\n".join(lines[:10])):
        made.time = f"{match.group(1)}T00:00:00Z" if day(match.group(1)) else None
    last = -1
    for number, line in enumerate(lines[:-1]):
        if not re.fullmatch(r"[0-9]{1,8}", line, re.ASCII):
            continue
        organisation = lines[number + 1]
        if not organisation.startswith("  ") or organisation.startswith("    "):
            continue  # a contact that is a number
        made.entries += 1
        if int(line) <= last:
            made.unusable.add("number that is not above the one before", line)
            continue
        last = int(line)
        name = text(re.sub(r"\S+[@&]\S+\.\S+", " ", organisation), 160)
        if not name or name.lower().strip("- ") in ("none", "reserved", "unassigned"):
            made.notes.add("number without an organisation", line)
            continue
        made.add({"id": line, "name": name})
    return made


def _tables(path: Path, wanted: dict[str, tuple[str, str]], made: Made) -> None:
    raw = Path(path).read_bytes()
    if re.search(rb"<!(DOCTYPE|ENTITY)", raw):
        raise FeedError(f"{Path(path).name}: the XML defines entities, and no registry of IANA does")
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise FeedError(f"{Path(path).name}: not XML: {exc}") from None
    updated = day((root.findtext(f"{_NS}updated") or "").strip())
    if updated:
        made.time = max(made.time or "", f"{updated}T00:00:00Z")
    found = 0
    for table in root.iter(f"{_NS}registry"):
        if table.get("id") not in wanted:
            continue
        found += 1
        kind, judge = wanted[table.get("id", "")]
        for record in table.findall(f"{_NS}record"):
            value, name = (record.findtext(f"{_NS}value") or "").strip(), (record.findtext(f"{_NS}description") or "").strip()
            if kind.startswith("ssh-"):
                name = name or value
            if not name or not _VALUE.fullmatch(name) or not _VALUE.fullmatch(value) or name.lower().startswith(("unassigned", "reserved")) or "-" in value and kind.startswith("tls-"):
                continue  # free, reserved, or a whole range
            made.entries += 1
            word = " ".join((record.findtext(f"{_NS}{judge}") or "").split()).upper().rstrip("*")
            if word == "RESERVED":
                continue
            if word and word not in _JUDGED:
                made.unusable.add("a judgement that nobody has named yet", f"{kind} {name}: {word[:60]}")
                continue
            line = put({"id": f"{kind}/{name}"}, code=value if kind.startswith("tls-") else None, judged=_JUDGED.get(word), said=word or None)
            if line["id"] in made.lines:
                made.notes.add("name that stands twice", line["id"])
                continue
            made.add(line)
    if found != len(wanted):
        raise FeedError(f"{Path(path).name}: {found} of {len(wanted)} tables were found")


def read_algorithms(tls: Path, ssh: Path) -> Made:
    made = Made()
    _tables(tls, _TLS, made)
    _tables(ssh, _SSH, made)
    return made


def read_card_makers(paths: Iterable[Path]) -> Made:
    """First digits of a MAC address -> who has them. The longest beginning that is in the list counts."""
    made = Made()
    names: dict[str, set[str]] = {}
    for path in paths:
        rows = csv.reader(io.StringIO(Path(path).read_bytes().decode("utf-8", "replace"), newline=""))
        if next(rows, []) != _CARD_HEAD:
            raise FeedError("card-makers: the first line does not name the known columns")
        for row in rows:
            made.entries += 1
            name = text(row[2], 200) if len(row) == 4 else ""
            if not name or len(row[1]) != _CARD_DIGITS.get(row[0]) or not re.fullmatch(r"[0-9A-F]+", row[1]):
                made.unusable.add("line in another form", ",".join(row[:3])[:80])
            elif name == "Private":
                made.notes.add("the owner does not want to be named", row[1])
            elif name != _IEEE:
                names.setdefault(row[1], set()).add(name)
            else:
                made.notes.add("block that is given out in smaller parts", row[1])
    for digits, owners in names.items():
        made.add({"id": digits, "names": sorted(owners)})
    return made
