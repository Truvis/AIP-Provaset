"""What Palo Alto Networks says about PAN-OS on its own site, for flaws whose record in the CVE List leaves something open.

The site gives every notice as a CVE record at /json/<CVE id>. Older records were
sent to the CVE List as a sentence ("PAN-OS 7.1.18 and earlier"), or under the
name of a part ("GlobalProtect Portal"), and stand here with their versions.

The CSAF documents of the same site are not used. A program makes them, and on
2026-12-26 it gave one number to "below 12.1.8" and to "from 12.1.8 on" in 498
statements of 215 documents, and named products that the tree lacks in 248 others.
"""

from __future__ import annotations

import re
from typing import Any, Iterator

from ..cvelist import devices
from ..cvelist.record import from_document
from .shelf import Listed

FEED = "panw-notices"
RECORD_URL = "https://security.paloaltonetworks.com/json/{cve}"


def address(csaf: str) -> str | None:
    """The address of the record for a path of changes.csv, None for a notice that is about several flaws (PAN-SA-...)."""
    match = re.search(r"/(cve-[0-9]{4}-[0-9]{4,})\.json$", csaf)
    return RECORD_URL.format(cve=match.group(1).upper()) if match else None


def wanted(first: set[str], there: set[str]) -> list[Listed]:
    """The records that changes.csv does not name. A notice with a number of its own (PAN-SA-2024-0015) stands there under that number,
    and the record of its flaw, CVE-2024-0012, is at the same place as all others."""
    return [Listed(RECORD_URL.format(cve=name.upper()), "once") for name in sorted(first - there) if re.fullmatch(r"cve-[0-9]{4}-[0-9]{4,}", name)]


def read(document: Any) -> Iterator[tuple[devices.System, str, devices.Said]]:
    """The statement about PAN-OS, read by the rules for the CVE List."""
    try:
        record = from_document({**document, "cveMetadata": {**document["cveMetadata"], "assignerShortName": "palo_alto"}})
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"no CVE record: {type(exc).__name__}") from None
    if record is None:
        return
    reader = devices.Reader()
    reader.take(record)
    for cve, said in reader.said["panos"].items():
        yield devices.BY_ID["panos"], cve, said
