"""attacked: the CISA catalogue of flaws in use by attackers, with every field. decisions: what CISA adds to a CVE record.

The signals bundle of the scanner has three fields of the catalogue. This list
has the others: maker, product, what CISA asks to do, the weakness and the
addresses in the notes.

A decision (SSVC) answers three questions about a CVE: is it used by attackers,
can an attack run without a person, and does it give full control. CISA gives
them for most CVEs since 2024, often with a score where the maker gave none.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .. import config
from ..bundles import readers
from ..bundles.archive import work_on
from ..bundles.model import FeedError, short_id
from ..util import parse_json
from .model import Made, cwes, day, put, text, vector, web
from .stream import zip_members

_CVE_FILE = re.compile(r"[^/]+/(?:[^/]+/)*[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,12})\.json", re.ASCII)
EXPLOITATION, IMPACT = ("none", "poc", "active"), ("partial", "total")


def read_kev(path: Path, *, least: int | None = None) -> Made:
    """The usable entries are the ones of the signals bundle, so the two never disagree about what is listed."""
    base, released, notes = readers.read_kev(path, least=least)
    made = Made(time=released, notes=notes)
    details = {short_id(item.get("cveID")): item for item in parse_json(Path(path).read_bytes())["vulnerabilities"] if isinstance(item, dict)}
    for entry in base:
        made.entries += 1
        item = details[str(entry["id"])]
        addresses = [url for word in re.split(r"[\s;]+", str(item.get("notes") or "")) if (url := web(word.rstrip(".,")))]
        made.add(put(
            {"id": entry["id"], "vendor": text(item.get("vendorProject"), 120), "product": text(item.get("product"), 160), "name": text(item.get("vulnerabilityName"), 200)},
            added=entry["added"], due=entry.get("due"), ransomware=entry["ransomware"], about=text(item.get("shortDescription"), 800),
            action=text(item.get("requiredAction"), 600), cwe=cwes(item.get("cwes") or []), references=list(dict.fromkeys(addresses))[:12],
        ))
    return made


def decision(record: Any) -> dict[str, Any] | None:
    """The line for one record, None when CISA said nothing in it. Raises ValueError when the form is another one."""
    containers = record.get("containers") if isinstance(record, dict) else None
    adp = containers.get("adp") if isinstance(containers, dict) else None
    short = short_id(record["cveMetadata"]["cveId"]) if containers else None
    if short is None:
        raise ValueError("no CVE record")
    line: dict[str, Any] = {"id": short}
    for container in adp or []:
        if not isinstance(container, dict) or container.get("title") != "CISA ADP Vulnrichment":
            continue
        for metric in container.get("metrics") or []:
            other = metric.get("other") if isinstance(metric, dict) else None
            if isinstance(other, dict) and other.get("type") == "ssvc":
                content = other["content"]
                answers = {str(k): str(v).lower() for option in content.get("options") or [] for k, v in option.items()}
                exploitation, impact = answers.get("Exploitation"), answers.get("Technical Impact")
                if exploitation not in EXPLOITATION or impact not in IMPACT or answers.get("Automatable") not in ("yes", "no"):
                    raise ValueError(f"unknown answers {json.dumps(answers)[:120]}")
                put(line, exploitation=exploitation, automatable=answers["Automatable"] == "yes", impact=impact, on=day(content.get("timestamp")))
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                score = metric.get(key) if isinstance(metric, dict) else None
                if isinstance(score, dict) and "vector" not in line and isinstance(score.get("baseScore"), (int, float)) and vector(score.get("vectorString")):
                    put(line, score=float(score["baseScore"]), vector=vector(score["vectorString"]))
        found = [d.get("cweId") for p in container.get("problemTypes") or [] for d in p.get("descriptions") or []]
        put(line, cwe=cwes(found))
    return line if len(line) > 1 else None


def _decisions(batch: list[tuple[str, bytes]]) -> tuple[int, list[dict[str, Any]], list[str]]:
    lines, bad = [], []
    for name, raw in batch:
        try:
            line = decision(json.loads(raw)) if b"CISA ADP Vulnrichment" in raw else None
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            bad.append(f"{name.rpartition('/')[2]}: {str(exc)[:120]}")
            continue
        if line:
            lines.append(line)
    return len(batch), lines, bad


def read_decisions(path: Path, *, jobs: int = 1) -> Made:
    made = Made()
    members = zip_members(path, config.MAX_VULNRICHMENT_UNPACKED_BYTES, wanted=lambda name: bool(_CVE_FILE.fullmatch(name)), max_member=config.MAX_VULNRICHMENT_RECORD_BYTES)
    for count, lines, bad in work_on(members, _decisions, jobs=jobs):
        made.entries += count
        for line in lines:
            made.add(line)
        for example in bad:
            made.unusable.add("record that does not have the known form", example)
    if not made.entries:
        raise FeedError("vulnrichment: the archive holds no CVE record under the known path")
    return made
