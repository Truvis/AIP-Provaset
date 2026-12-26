"""Signs that a flaw is used or that code for it is public, from lists beside the one of CISA.

    attacked-eu           the CSIRTs network of the EU, ENISA or CIRCL say that attackers use it
    exploit-db            the index of Exploit-DB has an entry about it
    exploit-repositories  a repository at GitHub names it (PoC-in-GitHub)
    exploit-forecast      EPSS: how likely somebody tries to use it in the next 30 days

Each list has its own file, so that one can go without the others. Every line
names a day, and the header names the source and the day on which it was asked.
"provaforge lists attacks" writes the same lines as attacks/<feed>.jsonl.gz, the
form in which the console reads what is known about attacks (attacks.py).

What no list here may do:

- Say that a flaw is not attacked. A flaw without a line was not named, and that
  is all. A low forecast is a low forecast. The word "none" does not exist here.
- Link to code, or name the file, the title or the author of an entry. The name of the
  site, the day and the number of entries are what is kept.
- Name an attacker. The list of the EU has a field for that, and it is left out
  and counted: a name comes from a page that a person has read.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .. import config
from ..bundles.model import FeedError, short_id
from ..util import parse_json
from .model import Made, cwes, day, put, text, web
from .stream import tar_members

EXPLOIT_DB, GITHUB = "www.exploit-db.com", "github.com"
# The kinds of Exploit-DB that say how code is used. "dos" stops a program and gives no access.
KINDS = ("dos", "hardware", "local", "remote", "webapps")
_EUVD = re.compile(r"EUVD-[0-9]{4}-[1-9][0-9]{0,11}", re.ASCII)
_TEAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()/-]{0,59}", re.ASCII)
_SLASHED = re.compile(r"([0-9]{4})/([0-9]{2})/([0-9]{2})", re.ASCII)
_USE = {"ransomware": "ransomware", "APT": "state", "unknown": None}


def _json(path: Path, what: str) -> Any:
    try:
        return parse_json(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise FeedError(f"{what}: not readable JSON: {exc}") from None


# --- the EU -----------------------------------------------------------------------------


def _eu_day(value: object) -> str | None:
    match = _SLASHED.fullmatch(value) if isinstance(value, str) else None
    return day("-".join(match.groups())) if match else None


def _long_day(value: object) -> str | None:
    """"Dec 23, 2026, 12:00:00 AM", as the EUVD writes it."""
    try:
        return datetime.strptime(str(value), "%b %d, %Y, %I:%M:%S %p").date().isoformat()
    except ValueError:
        return None


def _teams(entry: dict[str, Any]) -> list[str] | None:
    """Who says so. None when a name is no name."""
    out = []
    for key in ("originCNW", "originCTI"):
        names = entry.get(key) or []
        if not isinstance(names, list) or not all(isinstance(n, str) and _TEAM.fullmatch(n) for n in names):
            return None
        # "CNW" is the network as a whole, without the name of a team.
        out += ["CSIRTs network" if n == "CNW" else n for n in names]
    if entry.get("originSupplier"):
        out.append("maker of the product")
    return sorted(set(out))


def read_eu(path: Path, pages: Iterable[Path] = (), known: Iterable[str] = (), circl: Path | None = None) -> Made:
    """The list of the CSIRTs network, what CIRCL has seen itself, and what the EUVD marks as used beyond both.

    pages are the answers of the EUVD, known the CVEs of CISA's list without
    "CVE-". The EUVD passes on both lists, so only what neither of them has is
    a statement of its own. circl is the list of CIRCL with its own entries.
    """
    entries = _json(path, "attacked-eu")
    if not isinstance(entries, list):
        raise FeedError("attacked-eu: the file is no list of entries")
    made = Made()
    for entry in entries:
        made.entries += 1
        entry = entry if isinstance(entry, dict) else {}
        short, added, by, uses = short_id(entry.get("cveID")), _eu_day(entry.get("dateReported")), _teams(entry), entry.get("exploitationType")
        if short is None or added is None or by is None or not isinstance(uses, list) or not uses:
            made.unusable.add("entry without a usable id, day or source", json.dumps(entry, ensure_ascii=False)[:120])
            continue
        addresses = [url for word in re.split(r"[\s;,]+", str(entry.get("notes") or "")) if (url := web(word.rstrip(".)")))]
        if entry.get("threatActorsExploiting"):
            made.notes.add("name of an attacker left out with its addresses, no person has read the source of it", f"CVE-{short}")
            addresses = []
        kinds = set()
        for use in uses:
            if use not in _USE:
                made.notes.add("another word for the kind of use, left out", f"CVE-{short}: {str(use)[:60]}")
            elif _USE[use]:
                kinds.add(_USE[use])
        line = put(
            {"id": short, "vendor": text(entry.get("vendorProject"), 120) or "not named", "product": text(entry.get("product"), 160) or "not named", "added": added},
            by=by, use=sorted(kinds), fixed_since=_eu_day(entry.get("patchedSince")), cwe=cwes(entry.get("cwes") or []),
            euvd=entry["euvdID"] if _EUVD.fullmatch(str(entry.get("euvdID"))) else None,
            references=list(dict.fromkeys(addresses))[:12],
        )
        if short in made.lines:
            made.unusable.add("CVE that stands twice", f"CVE-{short}")
            continue
        made.add(line)
    if circl is not None:
        _add_circl(made, circl)
    named = set(known) | made.lines.keys()
    seen = 0
    pages = list(pages)
    for page in pages:
        for entry in _euvd_items(page):
            made.entries += 1
            seen += 1
            shorts = [s for word in str(entry.get("aliases") or "").split() if (s := short_id(word))]
            since = _long_day(entry.get("exploitedSince"))
            if not shorts:
                made.notes.add("flaw of the EUVD without a CVE", str(entry.get("id"))[:60])
            elif since is None:
                made.unusable.add("flaw that the EUVD marks as used, without a day", str(entry.get("id"))[:60])
            for short in shorts if since else ():
                if short in named:
                    continue
                named.add(short)
                vendors = [v["vendor"]["name"] for v in entry.get("enisaIdVendor") or [] if isinstance(v, dict) and isinstance(v.get("vendor"), dict)]
                products = [p["product"]["name"] for p in entry.get("enisaIdProduct") or [] if isinstance(p, dict) and isinstance(p.get("product"), dict)]
                made.add(put(
                    {"id": short, "vendor": text(next(iter(vendors), ""), 120) or "not named", "product": text(next(iter(products), ""), 160) or "not named", "added": since},
                    by=["ENISA"], euvd=entry["id"] if _EUVD.fullmatch(str(entry.get("id"))) else None,
                ))
    if pages and seen < 0.99 * _json(pages[0], "attacked-eu")["total"]:
        raise FeedError(f"attacked-eu: the answers of the EUVD hold {seen} flaws and the first one speaks of {_json(pages[0], 'attacked-eu')['total']}")
    return made


# The entries that CIRCL made itself carry this id. Its service passes on the lists of others under other ids.
CIRCL = "1a89b78e-f703-45f3-bb86-59eb712668bd"


def _add_circl(made: Made, path: Path) -> None:
    """What CIRCL, the CERT of Luxembourg, has seen. Its proofs hold recorded attacks with their code, and none of that is read."""
    document = _json(path, "attacked-eu")
    entries, count = (document.get("data"), (document.get("metadata") or {}).get("count")) if isinstance(document, dict) else (None, None)
    if not isinstance(entries, list) or count != len(entries):
        raise FeedError("attacked-eu: the list of CIRCL does not have the known form, or it has more than one page")
    for entry in entries:
        made.entries += 1
        try:
            name, since = entry["vulnerability"]["vulnId"], day(entry["timestamps"]["asserted_at"])
            if entry["gcve"]["origin_uuid"] != CIRCL or since is None:
                raise ValueError
            confirmed = entry["status"]["exploited"] is True and entry["status"]["status_reason"] == "confirmed"
        except (KeyError, TypeError, ValueError):
            made.unusable.add("entry of CIRCL in another form", json.dumps(entry)[:80])
            continue
        short = short_id(name)
        if short is None:
            made.notes.add("entry of CIRCL without a CVE", str(name)[:60])
        elif not confirmed:
            made.notes.add("entry of CIRCL that is not confirmed", name)
        elif short in made.lines:
            line = made.lines[short]
            line.update(by=sorted({*line["by"], "CIRCL"}), added=min(line["added"], since))
        else:
            made.add({"id": short, "vendor": "not named", "product": "not named", "added": since, "by": ["CIRCL"]})


def _euvd_items(page: Path) -> list[dict[str, Any]]:
    document = _json(page, "attacked-eu")
    items = document.get("items") if isinstance(document, dict) else None
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise FeedError("attacked-eu: an answer of the EUVD does not have the known form")
    return items


def euvd_pages(page: Path, size: int) -> int:
    """How many pages there are, from the first one. The API has no list as a file."""
    total = _json(page, "attacked-eu").get("total")
    if not isinstance(total, int) or not 0 < total <= config.MAX_EUVD_PAGES * size:
        raise FeedError(f"attacked-eu: the EUVD says that {total!r} flaws are used, and that cannot be right")
    return -(-total // size)


# --- public code ---------------------------------------------------------------------------


def read_exploit_db(path: Path) -> Made:
    """One line per CVE: how many entries, since when, of which kind, and whether Exploit-DB has tried one."""
    try:
        rows = csv.DictReader(io.StringIO(Path(path).read_bytes().decode("utf-8"), newline=""))
        if not {"date_published", "type", "verified", "codes"} <= set(rows.fieldnames or ()):
            raise FeedError("exploit-db: the first line does not name the known columns")
        entries = list(rows)
    except (UnicodeDecodeError, csv.Error) as exc:
        raise FeedError(f"exploit-db: the index is no CSV: {exc}") from None
    made = Made()
    found: dict[str, list[tuple[str, str, bool]]] = {}
    for row in entries:
        made.entries += 1
        on, kind = day(row["date_published"]), row["type"]
        if on is None or kind not in KINDS or row["verified"] not in ("0", "1"):
            made.unusable.add("entry without a usable day, kind or mark", f"{row.get('id')} {row['date_published']} {kind}"[:80])
            continue
        shorts = {s for word in re.split(r"[;,\s]+", row["codes"] or "") if (s := short_id(word))}
        if not shorts:
            made.notes.add("entry without a CVE", str(row.get("id"))[:20])
        for short in shorts:
            found.setdefault(short, []).append((on, kind, row["verified"] == "1"))
    for short, seen in found.items():
        made.add({"id": short, "at": EXPLOIT_DB, "since": min(s[0] for s in seen), "entries": len(seen), "kinds": sorted({s[1] for s in seen}), "tried": any(s[2] for s in seen)})
    return made


_POC_FILE = re.compile(r"[0-9]{4}/(CVE-[0-9]{4}-[0-9]{4,12})\.json", re.ASCII)


def read_repositories(path: Path) -> Made:
    """One line per CVE: how many repositories at GitHub name it, and since when. Nobody has looked into them."""
    made = Made()
    for name, raw in tar_members(path, config.MAX_REPOSITORY_UNPACKED_BYTES, wanted=lambda n: bool(_POC_FILE.fullmatch(n)), max_member=config.MAX_REPOSITORY_FILE_BYTES):
        made.entries += 1
        short = short_id(_POC_FILE.fullmatch(name).group(1))  # type: ignore[union-attr]
        try:
            listed = json.loads(raw)
            days = sorted(d for item in listed if not item.get("fork") and (d := day(item["created_at"])))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            made.unusable.add("file that is no list of repositories", f"{name}: {str(exc)[:80]}")
            continue
        if short is None or not days:
            made.notes.add("file without a repository of its own, or without a usable CVE", name)
            continue
        made.add({"id": short, "at": GITHUB, "since": days[0], "entries": len(days)})
    return made


# --- the forecast ----------------------------------------------------------------------------

_EPSS_HEAD = re.compile(r"#model_version:(v[0-9]{4}\.[0-9]{2}\.[0-9]{2}),score_date:([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8})(?:Z|\+0000|\+00:00)", re.ASCII)


def read_forecast(path: Path) -> Made:
    """Every score of one day. The model and the day stand in each header, because scores of two models do not compare."""
    try:
        with gzip.open(path, "rb") as handle:
            raw = handle.read(config.MAX_EPSS_UNPACKED_BYTES + 1)
    except (OSError, EOFError, zlib.error) as exc:
        raise FeedError(f"exploit-forecast: the file is damaged or cut off: {exc}") from None
    if len(raw) > config.MAX_EPSS_UNPACKED_BYTES:
        raise FeedError("exploit-forecast: the file unpacks to more than the cap")
    lines = raw.decode("ascii", "replace").splitlines()
    head = _EPSS_HEAD.fullmatch(lines[0]) if lines else None
    if head is None or lines[1:2] != ["cve,epss,percentile"]:
        raise FeedError("exploit-forecast: the file does not say which model and which day it is of")
    made = Made(time=f"{head.group(2)}Z", version=head.group(1))
    for line in lines[2:]:
        made.entries += 1
        words = line.split(",")
        try:
            short, probability, percentile = short_id(words[0]), float(words[1]), float(words[2])
            if short is None or len(words) != 3 or not (0 <= probability <= 1 and 0 <= percentile <= 1):
                raise ValueError
        except (ValueError, IndexError):
            made.unusable.add("line without a usable CVE or score", line[:80])
            continue
        made.add({"id": short, "probability": probability, "percentile": percentile})
    return made
