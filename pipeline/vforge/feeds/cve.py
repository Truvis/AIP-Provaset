"""CVE Record Format 5 documents from cveawg.mitre.org or the cvelistV5 repository."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..config import host_is_denied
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
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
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


def product_rows(
    record: CveRecord, product_matches: dict[str, list[str]], source_url: str
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Product rows from the machine-readable version ranges of the CVE record.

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
            if version.get("lessThanOrEqual") is not None:
                skipped.append(skip(SOURCE_NAME, label, "inclusive upper bound (lessThanOrEqual): first fixed version not stated"))
                continue
            if not isinstance(upper, str) or upper.strip() in ("", "*"):
                skipped.append(skip(SOURCE_NAME, label, f"no exclusive upper bound for {start!r}: range not machine-readable"))
                continue
            upper = upper.strip()
            introduced = None if start.lower() in _NO_VERSION else start
            if not valid_version(upper) or not upper[0].isdigit():
                skipped.append(skip(SOURCE_NAME, label, f"upper bound {upper!r} is not a plain version"))
                continue
            if introduced is not None and (not valid_version(introduced) or not introduced[0].isdigit()):
                skipped.append(skip(SOURCE_NAME, label, f"start of range {introduced!r} is not a plain version"))
                continue
            rows.append(
                make_row(
                    ecosystem="product",
                    distro=None,
                    release=None,
                    package=product,
                    package_kind=None,
                    introduced=introduced,
                    fixed=upper,
                    status="fixed",
                    source_name=SOURCE_NAME,
                    source_url=source_url,
                    licence=LICENCE,
                )
            )
    # The first matching row decides a verdict, so two ranges for one product
    # (for example two release branches) cannot both be rows. Emit none then.
    by_product: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_product.setdefault(row["package"], []).append(row)
    single: list[dict[str, Any]] = []
    for product in sorted(by_product):
        group = by_product[product]
        if len(group) == 1:
            single.append(group[0])
        else:
            skipped.append(
                skip(SOURCE_NAME, product, f"{len(group)} version ranges for one product cannot be expressed as rows")
            )
    return single, skipped
