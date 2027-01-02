"""What public lists say about attacks: attacks/<feed>.jsonl.gz (SPEC section 7.4, docs/research/intel.md).

One file for each list, so that a list goes when its entry goes. The register of
sources (sources/register.yaml) says what each may be used for. The lists here are
the ones that it calls green:

    cisa-kev      kev       the catalogue of known exploited flaws, every field
    cisa-ssvc     vulnrich  CISA's assessment: exploitation, automatable, impact
    cve-records   vulnrich  the day of a CVE record, and its references with the tag "exploit"
    mitre-attack  attack    techniques, and the logs that show them
    ctid-kev      ctid      which techniques go with a flaw of the catalogue

Not here, because a written answer is missing or the register refuses them: the
list of the EU (eukev, euvd), EPSS, VulnCheck, Metasploit, Exploit-DB.

Two rules that no list may break:

- Exploit code is never linked. The name of the site and who says so is all.
- The name of an attacker comes from a page that a person has read, never from a
  list. The comments of the mapping are left out for that reason, and a text of
  the catalogue or of ATT&CK that holds a name which ATT&CK gives to a group or a
  campaign is left out as well.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable

from .. import config, schemas
from ..util import host_of, parse_json, parse_rfc3339, rfc3339, truncate
from . import files
from .archive import work_on, zip_members
from .meta import one_line
from .model import MAX_UNUSABLE_ALWAYS, MAX_UNUSABLE_SHARE, FeedError, Notes, short_id
from .readers import read_kev

KIND, DIRECTORY = "attacks", "attacks"
CATALOGUE, SSVC, RECORDS, ATTACK, MAPPING = "cisa-kev", "cisa-ssvc", "cve-records", "mitre-attack", "ctid-kev"

ATTACK_NOTICE = (
    "The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial "
    "purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such "
    "copy. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
)
MAPPING_NOTICE = (
    "© 2024 MITRE. Approved for public release. Document number(s) CT0104. Licensed under the Apache License, Version 2.0, "
    "http://www.apache.org/licenses/LICENSE-2.0. Changed by Provaset: only ids and roles are kept, and an id that ATT&CK has replaced is followed to the new one."
)
HEADERS: dict[str, dict[str, str]] = {
    CATALOGUE: {"url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={id}", "licence": "CC0-1.0"},
    SSVC: {"url": "https://www.cve.org/CVERecord?id={id}", "licence": "CC0-1.0, source: CISA Vulnrichment"},
    RECORDS: {"url": "https://www.cve.org/CVERecord?id={id}", "licence": "CVE Terms of Use, https://www.cve.org/Legal/TermsOfUse"},
    ATTACK: {"url": "https://attack.mitre.org/techniques/{id}/", "licence": "MITRE ATT&CK terms of use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/", "notice": ATTACK_NOTICE},
    MAPPING: {"url": "https://ctid.mitre.org/mappings/external/kev/", "licence": "Apache-2.0", "notice": MAPPING_NOTICE},
}
LINES = {CATALOGUE: "kev_line", SSVC: "ssvc_line", RECORDS: "record_line", ATTACK: "technique_line", MAPPING: "mapping_line"}
# Fewer lines than this mean that a source is cut off or has another structure.
# The two lists from the CVE records hold only what the version data names.
LEAST = {CATALOGUE: 1500, SSVC: 1000, RECORDS: 1000, ATTACK: 300, MAPPING: 300}

EXPLOITATION, IMPACT = ("none", "poc", "active"), ("partial", "total")
ROLES = {"exploitation_technique": "way_in", "primary_impact": "first_effect", "secondary_impact": "later_effect"}
_ROLE_ORDER = list(ROLES.values())
PLATFORMS = ("Linux", "Containers", "Windows", "Network Devices", "ESXi")
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?", re.ASCII)
_DAY = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])", re.ASCII)
_HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.ASCII)
_RECORD_FILE = re.compile(r"[^/]+/(?:[^/]+/)*[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,12})\.json", re.ASCII)
_ASSESSED, _PROGRAM = "CISA ADP Vulnrichment", "CVE Program Container"
MAX_PLACES = 5
_MIN_NAME = 5  # a shorter name of a group is an ordinary word too often
_SAMPLE = 3000  # a file with more lines is checked against the schema in a sample; the readers check every line


def path_of(feed: str) -> str:
    return f"{DIRECTORY}/{feed}.jsonl.gz"


def text(value: object, limit: int) -> str:
    """One line without hidden characters, cut at a word. "" for anything that is no text."""
    return truncate(one_line(value[: limit * 8]), limit) if isinstance(value, str) else ""


def day(value: object) -> str | None:
    return value[:10] if isinstance(value, str) and _DAY.fullmatch(value[:10]) else None


# --- the catalogue -----------------------------------------------------------------


def read_catalogue(path: Path, names: "Names | None", *, least: int | None = None) -> tuple[list[dict[str, Any]], str, Notes]:
    """(lines, release time, notes). The usable entries are those of signals.json.gz, so the two never disagree about what is listed."""
    listed, released, notes = read_kev(path, least=least)
    details = {short_id(item.get("cveID")): item for item in parse_json(Path(path).read_bytes())["vulnerabilities"] if isinstance(item, dict)}
    out = []
    for entry in listed:
        item = details[str(entry["id"])]
        line: dict[str, Any] = {"id": entry["id"], "name": text(item.get("vulnerabilityName"), 300) or f"CVE-{entry['id']}", "added": entry["added"]}
        if "due" in entry:
            line["due"] = entry["due"]
        line["ransomware"] = entry["ransomware"]
        triage = item.get("forensicTriage", "No")
        if triage not in ("Yes", "No"):
            notes.add("another word for the forensic triage than Yes or No, read as Yes", f"CVE-{entry['id']}: {str(triage)[:60]}")
        # Who saves the evidence without need loses an hour, who does not loses the evidence.
        line["triage"] = triage != "No"
        for key, field in (("about", "shortDescription"), ("asked", "requiredAction")):
            words = text(item.get(field), 1000)
            if words and names is None:
                notes.add(f"{field} left out: without ATT&CK nobody knows whether it names an attacker", f"CVE-{entry['id']}")
            elif words and (found := names.inside(words)):  # type: ignore[union-attr]
                notes.add(f"{field} left out: it names {found}, and no person has read the source of that", f"CVE-{entry['id']}")
            elif words:
                line[key] = words
        out.append(line)
    return out, released, notes


# --- CVE records -------------------------------------------------------------------


def read_record(record: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """(the line of cisa-ssvc, the line of cve-records) for one CVE record. ValueError when it has another form."""
    if not isinstance(record, dict) or not isinstance(record.get("containers"), dict):
        raise ValueError("no CVE record")
    meta = record["cveMetadata"]
    short = short_id(meta["cveId"])
    if short is None:
        raise ValueError(f"no usable id {str(meta['cveId'])[:40]}")
    if meta.get("state") != "PUBLISHED":
        return None, None
    containers = [("issuer", record["containers"].get("cna") or {})]
    assessment = None
    for container in record["containers"].get("adp") or []:
        title = container.get("title")
        if title == _ASSESSED:
            containers.append(("cisa", container))
            for metric in container.get("metrics") or []:
                other = metric.get("other")
                if isinstance(other, dict) and other.get("type") == "ssvc":
                    content = other["content"]
                    answers = {str(k): str(v).lower() for option in content.get("options") or [] for k, v in option.items()}
                    exploitation, impact, on = answers.get("Exploitation"), answers.get("Technical Impact"), day(content.get("timestamp"))
                    if exploitation not in EXPLOITATION or impact not in IMPACT or answers.get("Automatable") not in ("yes", "no") or on is None:
                        raise ValueError(f"unknown answers {json.dumps(answers)[:120]}")
                    assessment = {"id": short, "exploitation": exploitation, "automatable": answers["Automatable"] == "yes", "impact": impact, "on": on}
        elif title == _PROGRAM:
            containers.append(("program", container))
    places: dict[str, str] = {}
    for by, container in containers:
        for reference in container.get("references") or []:
            if isinstance(reference, dict) and "exploit" in (reference.get("tags") or []):
                host = host_of(str(reference.get("url", ""))).lower().rstrip(".")
                if _HOST.fullmatch(host) and len(host) <= 253 and not config.host_is_denied(host):
                    places.setdefault(host, by)
    line: dict[str, Any] = {"id": short}
    if published := day(meta.get("datePublished")):
        line["published"] = published
    if places:
        line["exploit"] = [{"at": host, "by": places[host]} for host in sorted(places)[:MAX_PLACES]]
    return assessment, line if len(line) > 1 else None


def _records(batch: list[tuple[str, bytes]]) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    assessed, records, bad = [], [], []
    for name, raw in batch:
        try:
            one, two = read_record(json.loads(raw))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            bad.append(f"{name.rpartition('/')[2]}: {str(exc)[:120]}")
            continue
        assessed += [one] if one else []
        records += [two] if two else []
    return len(batch), assessed, records, bad


def read_records(path: Path, wanted: Callable[[str], bool], *, jobs: int = 1) -> tuple[list[dict[str, Any]], list[dict[str, Any]], Notes]:
    """The lines of cisa-ssvc and of cve-records for the flaws that wanted names, from the archive of Vulnrichment."""
    assessed: dict[str, dict[str, Any]] = {}
    records: dict[str, dict[str, Any]] = {}
    unusable, entries = Notes(), 0

    def take(name: str) -> bool:
        match = _RECORD_FILE.fullmatch(name)
        return bool(match) and wanted(match.group(1).removeprefix("CVE-"))  # type: ignore[union-attr]

    members = zip_members(path, config.MAX_VULNRICHMENT_UNPACKED_BYTES, wanted=take, max_member=config.MAX_VULNRICHMENT_RECORD_BYTES)
    for count, one, two, bad in work_on(members, _records, jobs=jobs):
        entries += count
        assessed.update((line["id"], line) for line in one)
        records.update((line["id"], line) for line in two)
        for example in bad:
            unusable.add("CVE record that does not have the known form", example)
    _believe("vulnrichment", entries, unusable)
    return [assessed[i] for i in sorted(assessed)], [records[i] for i in sorted(records)], unusable


def _believe(feed: str, entries: int, unusable: Notes) -> None:
    if len(unusable) > max(MAX_UNUSABLE_ALWAYS, entries * MAX_UNUSABLE_SHARE):
        first = unusable.as_list()[0]
        raise FeedError(f"{feed}: {len(unusable)} of {entries} entries do not have the known form, for example: {first['examples'][0]}")  # type: ignore[index]


# --- ATT&CK ------------------------------------------------------------------------


class Names:
    """The names that ATT&CK gives to groups and campaigns, to keep them out of texts that no person has read."""

    def __init__(self, names: Iterable[str]) -> None:
        self._names = {n for n in names if len(n) >= _MIN_NAME}
        alternatives = "|".join(re.escape(n) for n in sorted(self._names, key=lambda n: (-len(n), n)))
        self._pattern = re.compile(rf"(?<!\w)(?:{alternatives})(?!\w)") if alternatives else None

    def __len__(self) -> int:
        return len(self._names)

    def inside(self, words: str) -> str:
        """The first name in a text, "" for none. Upper and lower case count: many names are ordinary words."""
        found = self._pattern.search(words) if self._pattern else None
        return found.group(0) if found else ""


def _external(item: dict[str, Any]) -> str:
    return next((str(r.get("external_id", "")) for r in item.get("external_references") or [] if r.get("source_name") == "mitre-attack"), "")


class Matrix:
    """What the STIX file of ATT&CK holds, as far as it is needed here."""

    def __init__(self, path: Path) -> None:
        try:
            document = parse_json(Path(path).read_bytes())
            objects = [o for o in document["objects"] if isinstance(o, dict)]
        except (ValueError, KeyError, TypeError) as exc:
            raise FeedError(f"mitre-attack: the file does not have the known form: {type(exc).__name__}") from None
        collection = next((o for o in objects if o.get("type") == "x-mitre-collection"), None)
        if collection is None or not isinstance(collection.get("modified"), str):
            raise FeedError("mitre-attack: the file does not say which version it is")
        self.version, self.time = str(collection.get("x_mitre_version", "")), rfc3339(parse_rfc3339(collection["modified"]))
        self._by_id = {o["id"]: o for o in objects if "id" in o}
        self._techniques = {_external(o): o for o in objects if o.get("type") == "attack-pattern"}
        self.names = Names(
            str(n) for o in objects if o.get("type") in ("intrusion-set", "campaign") for n in [o.get("name"), *(o.get("aliases") or [])] if isinstance(n, str) and not re.fullmatch(r"[GC][0-9]{4}", n)
        )
        self._replaced: dict[str, str] = {}
        self._detected_by: dict[str, list[str]] = {}
        for o in objects:
            if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
                self._replaced[o["source_ref"]] = o["target_ref"]
            elif o.get("type") == "relationship" and o.get("relationship_type") == "detects":
                self._detected_by.setdefault(o["target_ref"], []).append(o["source_ref"])

    @staticmethod
    def _gone(item: dict[str, Any]) -> bool:
        return bool(item.get("revoked") or item.get("x_mitre_deprecated"))

    def now(self, technique: str) -> str | None:
        """The id that stands for a technique today, None when ATT&CK has none any more."""
        item = self._techniques.get(technique)
        for _ in range(5):
            if item is None or not self._gone(item):
                break
            item = self._by_id.get(self._replaced.get(item["id"], ""))
        return _external(item) or None if item is not None and not self._gone(item) else None

    def fits(self, technique: str) -> bool:
        return bool(set(PLATFORMS) & set(self._techniques[technique].get("x_mitre_platforms") or []))

    def lines(self) -> tuple[list[dict[str, Any]], Notes]:
        """One line for each technique that a system of ours can meet, with the logs for these systems."""
        out, notes = [], Notes()
        for identifier in sorted(self._techniques):
            item = self._techniques[identifier]
            if self._gone(item) or not _TECHNIQUE.fullmatch(identifier) or not self.fits(identifier):
                continue
            logs = []
            for strategy in sorted((self._by_id[s] for s in self._detected_by.get(item["id"], []) if s in self._by_id), key=_external):
                if strategy.get("type") != "x-mitre-detection-strategy" or self._gone(strategy):
                    continue
                for analytic in sorted((self._by_id[a] for a in strategy.get("x_mitre_analytic_refs") or [] if a in self._by_id), key=_external):
                    systems = [p for p in PLATFORMS if p in (analytic.get("x_mitre_platforms") or [])]
                    if not systems or self._gone(analytic):
                        continue
                    entry: dict[str, Any] = {"id": _external(analytic), "strategy": _external(strategy), "platforms": systems}
                    words = text(analytic.get("description"), 1000)
                    if words and (found := self.names.inside(words)):
                        notes.add(f"text of an analytic left out: it names {found}, and no person has read the source of that", entry["id"])
                    elif words:
                        entry["text"] = words
                    sources = []
                    for source in analytic.get("x_mitre_log_source_references") or []:
                        component = self._by_id.get(source.get("x_mitre_data_component_ref", ""), {})
                        one = {"name": text(source.get("name"), 200), "channel": text(source.get("channel"), 600), "shows": text(component.get("name"), 200)}
                        if one["name"] and len(sources) < 20:
                            sources.append({k: v for k, v in one.items() if v})
                    entry["sources"] = sources
                    logs.append(entry)
            out.append({"id": identifier, "name": text(item.get("name"), 200), "platforms": [text(p, 60) for p in item.get("x_mitre_platforms") or []], "logs": logs[:20]})
        return out, notes


# --- the mapping -------------------------------------------------------------------


def read_mapping(path: Path, matrix: Matrix | None) -> tuple[list[dict[str, Any]], str, str, Notes]:
    """(lines, version of the mapping, its day, notes). Without ATT&CK the ids stay as they are."""
    raw = Path(path).read_bytes()
    notes, unusable = Notes(), Notes()
    by_cve: dict[str, dict[tuple[str, str], dict[str, str]]] = {}
    versions: Counter[str] = Counter()
    entries = 0
    try:
        rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8"))))
    except (UnicodeDecodeError, csv.Error) as exc:
        raise FeedError(f"ctid-kev: the file is no CSV: {exc}") from None
    for row in rows:
        entries += 1
        short, technique, role = short_id(row.get("capability_id")), str(row.get("attack_object_id")), ROLES.get(str(row.get("mapping_type")))
        if short is None or role is None or not _TECHNIQUE.fullmatch(technique):
            unusable.add("row without a usable id, technique or role", json.dumps(row)[:120])
            continue
        versions[str(row.get("mapping_framework_version"))] += 1
        line = {"id": technique, "role": role}
        if matrix is not None:
            now = matrix.now(technique)
            if now is None:
                notes.add("technique that ATT&CK no longer has", f"CVE-{short}: {technique}")
                continue
            if now != technique:
                line = {"id": now, "role": role, "was": technique}
            if not matrix.fits(now):
                notes.add("technique for a system that Provaset does not check", f"CVE-{short}: {now}")
                continue
        by_cve.setdefault(short, {}).setdefault((line["id"], role), line)
    _believe("ctid-kev", entries, unusable)
    if len(versions) != 1:
        raise FeedError(f"ctid-kev: the file has rows of {len(versions)} versions")
    version = next(iter(versions))
    found = re.fullmatch(r"([0-9]{2})/([0-9]{2})/([0-9]{4})", version)
    if not found:
        raise FeedError(f"ctid-kev: {version[:40]!r} is no version of the mapping")
    lines = []
    for short in sorted(by_cve):
        rows_ = sorted(by_cve[short].values(), key=lambda r: (_ROLE_ORDER.index(r["role"]), r["id"]))
        lines.append({"id": short, "techniques": rows_[:40]})
    notes.merge(unusable)
    return lines, version, f"{found[3]}-{found[1]}-{found[2]}", notes


# --- the files ---------------------------------------------------------------------


def header_of(feed: str, feed_time: str, read_on: str, version: str = "") -> dict[str, Any]:
    head = HEADERS[feed]
    return {
        "kind": KIND, "schema_version": files.FORMAT, "feed": feed, "feed_time": feed_time, "url": head["url"], "licence": head["licence"], "read_on": read_on,
        **({"notice": head["notice"]} if "notice" in head else {}), **({"version": version} if version else {}),
    }


def _check(feed: str, lines: list[dict[str, Any]], header: dict[str, Any]) -> bytes:
    """The text of a file. Every line is checked, those of a long file in a sample."""
    ref = schemas.ATTACKS_REF + "#/$defs/"
    for name, items in (("header", [header]), (LINES[feed], lines[:: max(1, len(lines) // _SAMPLE)])):
        for item in items:
            errors = schemas.schema_errors(ref + name, item)
            if errors:
                raise FeedError(f"{feed}: {str(item.get('id', 'the header'))[:40]} does not fit the schema: {errors[0][:200]}")
    return b"\n".join([files.dump(header), *map(files.dump, lines)]) + b"\n"


def write(directory: Path, feed: str, lines: list[dict[str, Any]], header: dict[str, Any]) -> dict[str, Any]:
    """Write one file and return its index entry."""
    return files.write(directory, path_of(feed), _check(feed, lines, header), len(lines), header)


def read(directory: Path, entry: dict[str, Any], *, exact: bool = False) -> dict[str, dict[str, Any]]:
    """Read a file back and check its frame, its order and its ids. exact is for a file from another job: see files.read_rows."""
    out: dict[str, dict[str, Any]] = {}
    last = ""
    whole = files.raw_of(directory, entry)
    lines = files.lines_in(whole, entry)
    for number, raw in enumerate(lines[1:], 2):
        try:
            line = parse_json(raw)
            if not isinstance(line["id"], str) or line["id"] <= last:
                raise ValueError("the order or the id is wrong")
        except (ValueError, KeyError, TypeError) as exc:
            raise FeedError(f"{entry['path']}, line {number}: {exc}") from None
        out[line["id"]] = line
        last = line["id"]
    if exact:
        if entry["feed"] not in LINES:
            raise FeedError(f"{entry['path']}: there is no list {entry['feed']}")
        files.as_written(entry, whole, _check(entry["feed"], list(out.values()), parse_json(lines[0])))
    return out


def weaker(feed: str, old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> list[str]:
    """What says less about attacks than before: a line that is gone, and a value that went down. A person reads each of them."""
    out = [f"{key}: no longer listed" for key in sorted(old.keys() - new.keys())]
    for key in sorted(old.keys() & new.keys()):
        was, now = old[key], new[key]
        if feed == CATALOGUE:
            out += [f"{key}: {words}" for field, words in (("ransomware", "ransomware use is no longer known"), ("triage", "no longer asks to save the evidence")) if was[field] and not now[field]]
        elif feed == SSVC and EXPLOITATION.index(now["exploitation"]) < EXPLOITATION.index(was["exploitation"]):
            out.append(f"{key}: was {was['exploitation']}, now {now['exploitation']}")
        elif feed == RECORDS and was.get("exploit") and not now.get("exploit"):
            out.append(f"{key}: no reference with the tag exploit any more")
    return out
