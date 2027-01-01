"""CVE Record Format 5 documents from cveawg.mitre.org or the cvelistV5 repository."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..config import host_is_denied
from ..util import split_url
from . import make_row, skip, valid_version

SOURCE_NAME = "cve-record"
LICENCE = "CVE Program Terms of Use (cve.org/Legal/TermsOfUse)"

# Words a CNA writes when it has no start of range.
_NO_VERSION = {"", "0", "*", "n/a", "unspecified", "unknown"}


@dataclass
class CveRecord:
    id: str
    state: str
    assigner: str
    title: str
    description: str
    date_published: str
    cvss: dict[str, Any] | None
    references: list[str] = field(default_factory=list)
    dropped_references: int = 0
    workarounds: list[str] = field(default_factory=list)
    configurations: list[str] = field(default_factory=list)
    solutions: list[str] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)


def _english(entries: Any) -> list[str]:
    """Values of the English entries of a CVE text list, in order."""
    out: list[str] = []
    if not isinstance(entries, list):
        return out
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        lang = str(entry.get("lang", "en")).lower()
        value = entry.get("value")
        if lang.startswith("en") and isinstance(value, str) and value.strip():
            out.append(value.strip())
    return out


def _cvss_from_metrics(metrics: Any, source: str) -> dict[str, Any] | None:
    if not isinstance(metrics, list):
        return None
    for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
        for metric in metrics:
            block = metric.get(key) if isinstance(metric, dict) else None
            if not isinstance(block, dict):
                continue
            score = block.get("baseScore")
            vector = block.get("vectorString")
            if isinstance(score, (int, float)) and isinstance(vector, str):
                return {
                    "version": key[len("cvssV") :].replace("_", "."),
                    "score": float(score),
                    "vector": vector,
                    "severity": str(block.get("baseSeverity", "")).lower(),
                    "source": source,
                }
    return None


def clean_urls(urls: list[str]) -> tuple[list[str], int]:
    """Keep http(s) URLs once each, in order, and drop hosts under the clean-room rule."""
    seen: set[str] = set()
    kept: list[str] = []
    dropped = 0
    for url in urls:
        if not isinstance(url, str):
            continue
        url = url.strip()
        parts = split_url(url)
        if parts is None or parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        if host_is_denied(parts.hostname):
            dropped += 1
            continue
        if url not in seen:
            seen.add(url)
            kept.append(url)
    return kept, dropped


def parse_cve_record(document: dict[str, Any]) -> CveRecord:
    meta = document.get("cveMetadata") or {}
    containers = document.get("containers") or {}
    cna = containers.get("cna") or {}
    adps = [a for a in containers.get("adp") or [] if isinstance(a, dict)]

    descriptions = _english(cna.get("descriptions"))
    cvss = _cvss_from_metrics(cna.get("metrics"), "cna")
    if cvss is None:
        for adp in adps:
            cvss = _cvss_from_metrics(adp.get("metrics"), "adp")
            if cvss is not None:
                break

    urls: list[str] = []
    for container in [cna, *adps]:
        for reference in container.get("references") or []:
            if isinstance(reference, dict) and isinstance(reference.get("url"), str):
                urls.append(reference["url"])
    references, dropped = clean_urls(urls)

    return CveRecord(
        id=str(meta.get("cveId", "")),
        state=str(meta.get("state", "")),
        assigner=str(meta.get("assignerShortName", "")),
        title=str(cna.get("title") or "").strip(),
        description=descriptions[0] if descriptions else "",
        date_published=str(meta.get("datePublished", "")),
        cvss=cvss,
        references=references,
        dropped_references=dropped,
        workarounds=_english(cna.get("workarounds")),
        configurations=_english(cna.get("configurations")),
        solutions=_english(cna.get("solutions")),
        affected=[a for a in cna.get("affected") or [] if isinstance(a, dict)],
    )


def record_text(record: CveRecord) -> str:
    """The parts of a CVE record that a model reads, as labelled plain text."""
    parts: list[str] = []
    if record.title:
        parts.append("Title: " + record.title)
    if record.description:
        parts.append("Description: " + record.description)
    for label, values in (
        ("Configurations", record.configurations),
        ("Workarounds", record.workarounds),
        ("Solutions", record.solutions),
    ):
        for value in values:
            parts.append(f"{label}: {value}")
    return "\n\n".join(parts)


def affected_terms(record: CveRecord) -> list[str]:
    """Vendor, product and package names of the record, lower case, for scope matching."""
    terms: list[str] = []
    for entry in record.affected:
        for key in ("vendor", "product", "packageName"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip() and value.strip().lower() != "n/a":
                terms.append(value.strip().lower())
    return terms


# Ubuntu writes records with the versions of its own packages. The program itself never has such a version.
_BUILD = re.compile(r"^[0-9]+:|[0-9]ubuntu[0-9]|[+~]deb[0-9]|\.el[0-9]")


def product_rows(
    record: CveRecord, product_matches: dict[str, list[str]], source_url: str
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Product rows from the machine-readable version ranges of the CVE record.

    Every range is a row of its own. The scanner calls a product affected when
    it is in any of them, which is what several release branches need.

    product_matches maps a scanner product name (for example "nginx") to the
    lower-case names a record may use for it. A range becomes a row only when
    the record states it with an exclusive upper bound ("lessThan"), which is
    the first fixed version. Free text and inclusive bounds are never
    interpreted: they are listed as skipped.
    """
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for entry in record.affected:
        names = {str(entry.get(key, "")).strip().lower() for key in ("product", "packageName")}
        product = next((p for p, terms in sorted(product_matches.items()) if names & set(terms)), None)
        if product is None:
            near = next((p for p, terms in sorted(product_matches.items()) if _names_word(names, terms)), None)
            if near is not None:
                label = str(entry.get("product") or entry.get("packageName"))
                skipped.append(
                    skip(SOURCE_NAME, label, f"looks like {near} and is not one of its names in the scope file, so its version ranges were not used")
                )
            continue
        label = str(entry.get("product") or entry.get("packageName") or product)
        if entry.get("defaultStatus") == "affected":
            skipped.append(skip(SOURCE_NAME, label, "defaultStatus is affected: the listed ranges are the unaffected ones"))
            continue
        for version in entry.get("versions") or []:
            if not isinstance(version, dict) or version.get("status") != "affected":
                continue
            start = str(version.get("version", "")).strip()
            upper = version.get("lessThan")
            changes = _changes(version)
            if isinstance(changes, str):
                skipped.append(skip(SOURCE_NAME, label, changes))
                continue
            if changes is None:
                if version.get("lessThanOrEqual") is not None:
                    skipped.append(skip(SOURCE_NAME, label, "inclusive upper bound (lessThanOrEqual): first fixed version not stated"))
                    continue
                if not isinstance(upper, str) or upper.strip() in ("", "*"):
                    skipped.append(skip(SOURCE_NAME, label, f"no exclusive upper bound for {start!r}: range not machine-readable"))
                    continue
                spans = [(start, upper.strip())]
            else:
                spans = changes
            for first, last in spans:
                introduced = None if first.lower() in _NO_VERSION else first
                if build := next((v for v in (last, introduced or "") if _BUILD.search(v)), None):
                    skipped.append(skip(SOURCE_NAME, label, f"{build!r} is the build of a distribution and no version of the project"))
                    continue
                if not valid_version(last) or not last[0].isdigit():
                    skipped.append(skip(SOURCE_NAME, label, f"upper bound {last!r} is not a plain version"))
                    continue
                if introduced is not None and (not valid_version(introduced) or not introduced[0].isdigit()):
                    skipped.append(skip(SOURCE_NAME, label, f"start of range {introduced!r} is not a plain version"))
                    continue
                row = make_row(
                    ecosystem="product",
                    distro=None,
                    release=None,
                    package=product,
                    package_kind=None,
                    introduced=introduced,
                    fixed=last,
                    status="fixed",
                    source_name=SOURCE_NAME,
                    source_url=source_url,
                    licence=LICENCE,
                )
                if row not in rows:
                    rows.append(row)
    return rows, skipped


def _names_word(names: set[str], terms: list[str]) -> bool:
    """True when one of the names contains one of the terms as a whole word."""
    return any(
        re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", name) for name in names for term in terms
    )


def _changes(version: dict[str, Any]) -> list[tuple[str, str]] | str | None:
    """The affected spans of a range that lists changes of status inside it.

    "version" starts the range as affected. Each change says from which
    version on another status holds, so a range up to 1.27.1 with a change to
    unaffected at 1.26.2 is affected below 1.26.2 only. The upper bound of the
    range ends the last span. None when there are no changes, a string when
    they cannot be used.
    """
    changes = version.get("changes")
    if not changes:
        return None
    if not isinstance(changes, list):
        return "changes is not a list"
    spans: list[tuple[str, str]] = []
    start: str | None = str(version.get("version", "")).strip()
    for change in changes:
        at = change.get("at") if isinstance(change, dict) else None
        status = change.get("status") if isinstance(change, dict) else None
        if not isinstance(at, str) or not at.strip() or status not in ("affected", "unaffected"):
            return "a change of status inside the range has no version or no usable status"
        if status == "unaffected" and start is not None:
            spans.append((start, at.strip()))
            start = None
        elif status == "affected" and start is None:
            start = at.strip()
    if start is not None:
        upper = version.get("lessThan")
        if not isinstance(upper, str) or upper.strip() in ("", "*"):
            return f"no exclusive upper bound for {start!r}: range not machine-readable"
        spans.append((start, upper.strip()))
    return spans
