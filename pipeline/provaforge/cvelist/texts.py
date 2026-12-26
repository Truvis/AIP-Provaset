"""Titles, severities and references for the flaws in a directory of rows files.

    python -m provaforge.cvelist texts cvelist.tar.gz /tmp/work/new [/tmp/work/more]...

Most flaws of Windows, of network systems and of programs are in no feed of a Linux
distribution, so nothing else says what they are about. The CVE List does. "texts" writes
texts.jsonl.gz into each directory, one line for each flaw that its files name, and
"provaforge bundle --prepared" puts the texts behind those of the distributions.

The score is the one of the organisation that wrote the record. Where it gave none, the
one that CISA added counts. A record that is scored by CVSS 4 only has no score here, because
the rest of Provaset counts by CVSS 3, and has the word for its severity all the same.
"""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any

from ..bundles import files
from ..bundles.model import FeedError, short_id
from ..feeds.cve import parse_cve_record
from ..util import parse_json, write_bytes_atomic
from .record import Read, contents

FILE = "texts.jsonl.gz"
LICENCE = "CVE records: CVE Terms of Use"
MAX_BYTES = 200_000_000
SEVERITIES = ("low", "medium", "high", "critical")
_FIELDS = {"id", "title", "severity", "cvss_v3", "vector", "references"}
_CVE = re.compile(rb'"([0-9]{4}-[0-9]{4,12})"')


def named(directory: Path) -> set[str]:
    """Every flaw that a rows file of a directory names."""
    found: set[str] = set()
    for path in sorted(Path(directory).glob("rows/*.jsonl.gz")):
        found.update(match.decode() for match in _CVE.findall(files.unpack_file(path)))
    return found


def text(document: dict[str, Any]) -> dict[str, Any] | None:
    """What a record says about its flaw, None for one that has no text."""
    record = parse_cve_record(document)
    cve = short_id(record.id)
    if cve is None or record.state != "PUBLISHED" or not (record.title or record.description):
        return None
    line: dict[str, Any] = {"id": cve, "title": record.title or record.description}
    if record.cvss and record.cvss["version"].startswith("3"):
        line.update(cvss_v3=record.cvss["score"], vector=record.cvss["vector"])
    elif record.cvss and record.cvss["severity"] in SEVERITIES:
        line["severity"] = record.cvss["severity"]
    if record.references:
        line["references"] = record.references
    return line


def write(archive: Path, directories: list[Path], *, ready: Path | None = None) -> dict[str, int]:
    """Write texts.jsonl.gz into each directory. Returns how many flaws of each one have a text.

    ready is a file with lines that text() made before, for flaws that the archive does not hold (gather/cvelist.py).
    """
    wanted = {Path(d): named(d) for d in directories}
    every = set().union(*wanted.values())
    if not every:
        raise FeedError("the directories hold no rows file")
    found: dict[str, dict[str, Any]] = {}
    seen = Read()
    for name, content in contents(Path(archive)):
        match = re.search(r"CVE-([0-9]{4}-[0-9]{4,12})", name) or re.search(rb'"cveId": ?"CVE-([0-9]{4}-[0-9]{4,12})"', content)
        cve = match.group(1) if match else ""
        if (cve if isinstance(cve, str) else cve.decode()) not in every:
            continue
        try:
            line = text(json.loads(content))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            seen.unusable.add(f"no CVE record: {type(exc).__name__}", name)
            continue
        if line:
            found[line["id"]] = line
    rest = every - found.keys()
    for _, content in contents(ready) if ready else ():
        match = re.match(rb'\{"id":"([0-9]{4}-[0-9]{4,12})"', content)
        if match and match.group(1).decode() in rest:
            found[match.group(1).decode()] = parse_json(content)
    for directory, cves in wanted.items():
        raw = b"".join(files.dump(found[cve]) + b"\n" for cve in sorted(cves) if cve in found)
        write_bytes_atomic(directory / FILE, files.pack(raw))
    return {str(directory): sum(cve in found for cve in cves) for directory, cves in wanted.items()}


def read(directory: Path) -> dict[str, dict[str, Any]]:
    """The texts of a directory in the form that bundles/meta.py merges, {} when it has none."""
    path = Path(directory) / FILE
    if not path.is_file():
        return {}
    out: dict[str, dict[str, Any]] = {}
    try:
        with gzip.open(path, "rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("it is too large")
        for line in raw.splitlines():
            one = parse_json(line)
            if set(one) - _FIELDS or short_id("CVE-" + one["id"]) is None or not isinstance(one["title"], str) or one.get("severity", "low") not in SEVERITIES:
                raise ValueError(f"a line has another form: {line[:80]!r}")
            if "cvss_v3" in one:
                one["cvss_v3"] = float(one["cvss_v3"])
            out[one["id"]] = one
    except (OSError, EOFError, ValueError, KeyError, TypeError) as exc:
        raise FeedError(f"{path}: {exc}") from None
    return out
