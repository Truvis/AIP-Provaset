"""The searchable catalogue and the readable coverage list (docs/CONTENT_LAYOUT.md section 6).

Both are built, never edited:

    catalogue.json       every own check with its words, for the console and for customers
    catalogue.json.sig   detached signature over its exact bytes, in the form of index.json.sig
    coverage.md          the same for people, sorted by product group. It is made of
                         catalogue.json alone

The catalogue has no clock and lists nothing in the order of a file system, so the
same content gives the same bytes. With a signed index it is the catalogue of
that release: it holds exactly the detections of the index and names the digest
of the index. Without one it is a list of work in progress.

(The module catalogue.py is about facts, the closed list of what a detection may ask
a target for.)
"""

from __future__ import annotations

import json
import re
import zlib
from pathlib import Path
from typing import Any, Iterable

from . import config, schemas, signing, taxonomy
from .intel import links as intel_links
from .release import DEV_KEY_PREFIX, check_index, is_reviewed
from .signing import INDEX_FILE, SIGNATURE_FILE, SigningKey, signature_document, verify_signature
from .taxonomy import CATALOGUE_REF, Checked, Detection
from .util import PipelineError, is_cve_id, loud_warning, parse_json, pretty_json, sha256_hex, write_bytes_atomic

FORMAT = "provaset-catalogue/1"
CATALOGUE_FILE = "catalogue.json"
CATALOGUE_SIGNATURE = "catalogue.json.sig"
COVERAGE_FILE = "coverage.md"
MAX_CATALOGUE_BYTES = 64 * 1024 * 1024
MAX_BUNDLE_RAW_BYTES = 64 * 1024 * 1024
ANY_PLATFORM = "any"
RELEASED, PROPOSED, WITHDRAWN = "released", "proposed", "withdrawn"


# --- one entry --------------------------------------------------------------------------


def _natural(text: str) -> list[Any]:
    """9 before 10, 22.04 before 24.04."""
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.split(r"([0-9]+)", text) if part]


def platforms_of(detection: Detection) -> list[str]:
    """Where a detection has an answer, read from its rows. Nobody writes this down, so it cannot be wrong."""
    found = {f"{row['distro']}-{row['release']}" for row in detection.rows if row.get("distro")}
    if any(row["ecosystem"] == "product" for row in detection.rows):
        found.add(ANY_PLATFORM)
    return sorted(found, key=_natural)


def entry_of(detection: Detection, state: str) -> dict[str, Any]:
    document, own = detection.document, detection.taxonomy or {}
    severity = document["severity"]
    entry = {
        "id": detection.id,
        "state": state,
        "cves": detection.cves,
        "names": sorted({name for name in document.get("aliases", []) if not is_cve_id(name)}),
        "title": document["title"],
        "summary": document["summary"],
        "type": own.get("type"),
        "products": sorted(own.get("products", [])),
        "subsystems": sorted(own.get("subsystems", [])),
        "tags": sorted(own.get("tags", [])),
        "platforms": platforms_of(detection),
        "without_login": bool(document.get("probes")),
        "severity": severity["label"],
    }
    if severity.get("cvss_v3") is not None:
        entry["cvss_v3"] = severity["cvss_v3"]
    tier = document["validation"]["tier"]
    return {**entry, "tier": tier, "lab_tested": tier == "T1", "reviewed": is_reviewed(document), "sha256": detection.sha256}


# --- the numbers of the feeds ---------------------------------------------------------------
#
# Only counts. The CVEs of the feeds are not copied into the catalogue: each feed has
# its own licence and its own file, and the console joins them on the machine of the
# customer. provaforge/bundles/files.py has a stricter reader of these files. This one
# only counts files whose digest a signed index or a manifest has already named.


def _bundle_lines(directory: Path, entry: dict[str, Any]) -> Iterable[dict[str, Any]]:
    path = Path(directory) / entry["path"]
    try:
        packed = path.read_bytes()
        if sha256_hex(packed) != entry["sha256"]:
            raise ValueError("it is not the file that is listed")
        unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = unpacker.decompress(packed, MAX_BUNDLE_RAW_BYTES)
        if not unpacker.eof or len(raw) != entry["raw_size"]:
            raise ValueError("it does not unpack to the size that is listed")
        lines = raw.decode("utf-8").splitlines()
        if json.loads(lines[0])["kind"] != "rows":
            raise ValueError("it has no header for rows")
        return map(json.loads, lines[1:])
    except (OSError, ValueError, KeyError, IndexError, TypeError, zlib.error) as exc:
        raise PipelineError(f"{path} cannot be used: {exc}") from None


def _can_become_a_finding(line: dict[str, Any]) -> set[str]:
    ids: set[str] = set(line.get("unfixed", []))
    for status in ("fixed", "fixed_subscription"):
        for listed in line.get(status, {}).values():
            ids.update(listed)
    for item in line.get("ranges", []):
        ids.update(item["ids"])
    return ids


def count_feeds(directory: Path, words: taxonomy.Taxonomy, bundles: list[dict[str, Any]] | None = None, seen: set[str] | None = None) -> dict[str, Any]:
    """The numbers for the bundles in a directory: those of a signed index, or without one those of the manifest that "provaforge bundle" wrote.

    Each file has to have the digest that is listed for it, so the numbers of a
    release are about exactly the files of its index. The CVEs themselves go into seen, when it is given.
    """
    manifest = Path(directory) / "manifest.json"
    try:
        listed = [entry for entry in (parse_json(manifest.read_bytes())["bundles"] if bundles is None else bundles) if entry["kind"] == "rows"]
        # Nobody runs the line that a distribution develops on. It is there to judge packages, and no platform.
        listed = [entry for entry in listed if config.DEVELOPMENT.get(entry["distro"]) != entry["release"]]
        listed.sort(key=lambda entry: _natural(f"{entry['distro']}-{entry['release']}"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise PipelineError(f"{manifest} is not the manifest of row bundles: {type(exc).__name__}: {exc}") from None
    everything: set[str] = set()
    sorted_in: set[str] = set()
    by_product: dict[str, set[str]] = {}
    files = []
    for entry in listed:
        here: set[str] = set()
        for line in _bundle_lines(directory, entry):
            ids = _can_become_a_finding(line)
            here |= ids
            product = words.product_of(line["package"])
            if product and ids:
                by_product.setdefault(product, set()).update(ids)
                sorted_in |= ids
        everything |= here
        if seen is not None:
            seen |= here
        files.append(
            {"platform": f"{entry['distro']}-{entry['release']}", "cves": len(here), **{key: entry[key] for key in ("feed", "feed_time", "url", "licence", "sha256")}}
        )
    return {
        "cves": len(everything),
        "by_product": {product: len(by_product[product]) for product in sorted(by_product)},
        "in_no_product": len(everything - sorted_in),
        "files": files,
    }


# --- threat reports -------------------------------------------------------------------------------


def threat_reports(found: dict[str, Any], entries: list[dict[str, Any]], in_feeds: set[str] | None) -> dict[str, Any]:
    """The CVEs that a threat report proves to be exploited, and who here answers for them.

    in_feeds holds the CVEs of the row bundles, None when no bundles were read.
    """
    checks: dict[str, list[str]] = {}
    for entry in entries:
        if entry["state"] != WITHDRAWN:
            for cve in entry["cves"]:
                checks.setdefault(cve, []).append(entry["id"])
    cves: dict[str, dict[str, Any]] = {}
    for link in found["links"]:
        cve = link["id"]
        item = cves.setdefault(cve, {"id": cve, "checks": sorted(checks.get(cve, [])), "in_feeds": None if in_feeds is None else cve.removeprefix("CVE-") in in_feeds, "reports": []})
        item["reports"].append({key: link[key] for key in ("report", "url", "activity", "last_reported", "as_of") if key in link})
    return {**{key: found[key] for key in ("publisher", "feed", "feed_time", "url", "licence")}, "cves": [cves[cve] for cve in sorted(cves, key=_natural)]}


def _links_of(content: Path, index_dir: Path | None, index: dict[str, Any]) -> dict[str, Any] | None:
    """The links in the source, or the ones of a signed index."""
    if index_dir is None:
        return intel_links.load(Path(content) / intel_links.DIRECTORY)
    for entry in index.get("bundles", []):
        if entry["kind"] == intel_links.KIND:
            path = Path(index_dir) / entry["path"]
            raw = path.read_bytes() if path.is_file() else b""
            if sha256_hex(raw) != entry["sha256"]:
                raise PipelineError(f"{path} is not the file that the index lists")
            return intel_links.check(raw, str(path))
    return None


# --- the catalogue ----------------------------------------------------------------------------


def _trusted(directory: Path) -> list[dict[str, Any]]:
    """The valid public keys in a directory."""
    keys = []
    for path in sorted(Path(directory).glob("*.json")) if Path(directory).is_dir() else []:
        try:
            document = parse_json(path.read_bytes())
        except ValueError:
            continue
        if not schemas.schema_errors(schemas.PUBLIC_KEY_REF, document):
            keys.append(document)
    return keys


def _read_index(directory: Path) -> tuple[dict[str, Any], bytes, str]:
    """The signed index of a release directory, its bytes and the id of its key."""
    directory = Path(directory)
    try:
        raw, signature = (directory / INDEX_FILE).read_bytes(), (directory / SIGNATURE_FILE).read_bytes()
    except OSError as exc:
        raise PipelineError(f"{directory} holds no signed index: {exc.strerror}: {exc.filename}") from None
    result = check_index(raw, signature, _trusted(directory / "keys"))
    if result != "ok":
        raise PipelineError(f"the index in {directory} cannot be used: {result.replace('_', ' ')}")
    return parse_json(raw), raw, parse_json(signature)["key_id"]


def _released(checked: Checked, index: dict[str, Any]) -> list[dict[str, Any]]:
    """The entries for the detections of an index, which have to be the files in the source."""
    problems = []
    known = {detection.id: detection for detection in checked.detections}
    gone = checked.withdrawn_ids
    out = []
    for listed in index["entries"]:
        detection = known.get(listed["id"])
        if detection is None:
            problems.append(f"{listed['id']} is in the index and not in the content directory")
        elif detection.sha256 != listed["sha256"]:
            problems.append(f"{listed['id']} is another file than the one in the index")
        elif listed["id"] in gone:
            problems.append(f"{listed['id']} is in the index, and content/{taxonomy.WITHDRAWN_FILE} takes it back")
        else:
            out.append(entry_of(detection, RELEASED))
    unexplained = sorted(set(index["revoked"]) - gone)
    problems += [f"{name} is revoked in the index, and content/{taxonomy.WITHDRAWN_FILE} gives no reason" for name in unexplained]
    if problems:
        raise PipelineError("the index does not fit the content directory:\n  " + "\n  ".join(problems))
    return out


def _dump(document: dict[str, Any]) -> bytes:
    """JSON with one entry per line: small enough to ship, and a comparison of two versions shows single entries."""
    compact = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":"))  # noqa: E731
    parts = []
    for key, value in document.items():
        if key in ("entries", "taken_back") and value:
            parts.append(f'"{key}":[\n' + ",\n".join(map(compact, value)) + "\n]")
        elif key == "threat_reports":
            head = compact({name: part for name, part in value.items() if name != "cves"})
            parts.append(f'"{key}":{head[:-1]},"cves":[\n' + ",\n".join(map(compact, value["cves"])) + "\n]}")
        else:
            parts.append(f'"{key}":{compact(value)}')
    return ("{" + ",\n".join(parts) + "}\n").encode("utf-8")


def make(checked: Checked, *, index_dir: Path | None = None, bundles: Path | None = None, content: Path | None = None) -> bytes:
    """The bytes of catalogue.json for a content directory without errors.

    content is that directory. The links to threat reports are read from it, or from
    the directory of the index when there is one.
    """
    if checked.errors:
        raise PipelineError("the content has errors, nothing was written:\n  " + "\n  ".join(checked.errors))
    index: dict[str, Any] = {}
    digest = None
    if index_dir is not None:
        index, raw, _ = _read_index(index_dir)
        digest = sha256_hex(raw)
        entries = _released(checked, index)
    else:
        entries = [entry_of(detection, PROPOSED) for detection in checked.detections if detection.id not in checked.withdrawn_ids]
    entries += [entry_of(detection, WITHDRAWN) for detection in checked.detections if detection.id in checked.withdrawn_ids]
    links = _links_of(content, index_dir, index) if content is not None or index_dir is not None else None
    in_feeds: set[str] | None = set() if bundles is not None else None
    document = {
        "format": FORMAT,
        "content_version": index.get("content_version"),
        "generated_at": index.get("generated_at"),
        "index_sha256": digest,
        "words": checked.taxonomy.words,
        "entries": sorted(entries, key=lambda entry: entry["id"]),
        "taken_back": checked.withdrawn,
        "feeds": count_feeds(bundles, checked.taxonomy, index.get("bundles", []) if index_dir is not None else None, in_feeds) if bundles is not None else None,
    }
    if links and links["links"]:
        document["threat_reports"] = threat_reports(links, document["entries"], in_feeds)
    errors = schemas.schema_errors(CATALOGUE_REF, document)
    if errors:
        raise PipelineError("the catalogue fails its schema: " + "; ".join(errors[:3]))
    raw = _dump(document)
    if len(raw) > MAX_CATALOGUE_BYTES:
        raise PipelineError(f"the catalogue has {len(raw)} bytes, over the cap of {MAX_CATALOGUE_BYTES}")
    return raw


def verify(raw: bytes, signature: bytes, trusted: list[dict[str, Any]], index: bytes | None = None) -> dict[str, Any]:
    """The catalogue, after the checks that a reader has to make, in this order.

    The signature is checked before anything looks inside. The key signs
    indexes too, so the format line decides that this is a catalogue. With the
    bytes of the index in use the catalogue has to be the one of that index,
    which also rules out an older one.
    """
    try:
        document = parse_json(signature)
    except ValueError:
        raise PipelineError("the signature of the catalogue is not JSON") from None
    if schemas.schema_errors(schemas.SIGNATURE_REF, document) or not any(verify_signature(raw, document, key) for key in trusted):
        raise PipelineError("the signature of the catalogue does not verify against a trusted key")
    try:
        catalogue = parse_json(raw)
    except ValueError:
        raise PipelineError("the catalogue is not JSON") from None
    errors = schemas.schema_errors(CATALOGUE_REF, catalogue)
    if errors:
        raise PipelineError(f"this is not a catalogue: {errors[0]}")
    if index is not None and catalogue["index_sha256"] != sha256_hex(index):
        raise PipelineError("the catalogue belongs to another index")
    return catalogue


def build(
    content: Path, out: Path, *, key: SigningKey | None = None, index_dir: Path | None = None, bundles: Path | None = None
) -> dict[str, Any]:
    """Write the catalogue, its signature and the coverage list to a directory of their own. Returns a summary.

    Without a key the catalogue is not signed, and a signature of an earlier
    run is removed. A key whose id does not start with "dev-" signs only the
    catalogue of an index that the same key has signed. The numbers of version
    data go into it under the rule of the index: one person has approved every
    file that is counted, and the approval stands in content/approvals.
    """
    content, out = Path(content), Path(out)
    if out.resolve() == content.resolve() or content.resolve() in out.resolve().parents:
        raise PipelineError(f"{out} is inside the source directory {content}. Nothing that is built is written there")
    if key is not None and not key.key_id.startswith(DEV_KEY_PREFIX):
        if index_dir is None or _read_index(index_dir)[2] != key.key_id:
            raise PipelineError(f"key {key.key_id!r} signs only the catalogue of an index that it has signed itself (--index)")
        if bundles is not None:
            index = _read_index(index_dir)[0]
            listed = signing.feed_bundles(index.get("bundles", []))
            # The same check as for the index itself. What is in use and what is counted is one set, so nothing is new here.
            problems = signing.batch_problems(listed, listed, content, version=index["content_version"], required=True)
            if not listed or problems:
                raise PipelineError("the numbers of version data are not signed:\n  " + "\n  ".join(dict.fromkeys(problems) or ["the index lists none"]))
    checked = taxonomy.check(content)
    raw = make(checked, index_dir=index_dir, bundles=bundles, content=content)
    signature = pretty_json(signature_document(key, raw)) if key is not None else None
    if signature is None:
        loud_warning(f"catalogue: {out / CATALOGUE_FILE} is NOT signed. A console or a customer must not get it")
        (out / CATALOGUE_SIGNATURE).unlink(missing_ok=True)
    else:
        verify(raw, signature, [key.public_document()])
        write_bytes_atomic(out / CATALOGUE_SIGNATURE, signature)
    write_bytes_atomic(out / CATALOGUE_FILE, raw)
    write_bytes_atomic(out / COVERAGE_FILE, coverage_list(raw).encode("utf-8"))
    catalogue = parse_json(raw)
    states = [entry["state"] for entry in catalogue["entries"]]
    return {
        "out": str(out),
        "content_version": catalogue["content_version"],
        **{state: states.count(state) for state in (RELEASED, PROPOSED, WITHDRAWN)},
        "without_taxonomy": sum(entry["type"] is None for entry in catalogue["entries"]),
        "feed_cves": catalogue["feeds"]["cves"] if catalogue["feeds"] else None,
        "exploited_cves": len(catalogue["threat_reports"]["cves"]) if "threat_reports" in catalogue else 0,
        "size": len(raw),
        "sha256": sha256_hex(raw),
        "key_id": key.key_id if key else None,
        "warnings": checked.warnings,
    }


# --- the coverage list ------------------------------------------------------------------------------


def _text(value: str) -> str:
    """Text for a table cell. Titles come from people and must not become markup."""
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", " ".join(value.split()))


def _releases(platforms: list[str], words: dict[str, Any]) -> str:
    by_distro: dict[str, list[str]] = {}
    for platform in platforms:
        distro, _, release = platform.partition("-")
        by_distro.setdefault(distro, []).append(release)
    # An installed build that no package manager knows is found by the version the program prints.
    own_builds = by_distro.pop(ANY_PLATFORM, None)
    parts = [f"{_text(words['platforms'].get(distro, {}).get('label', distro))} {', '.join(releases)}" for distro, releases in sorted(by_distro.items())]
    return "; ".join(parts + (["builds from other sources"] if own_builds else []))


def _table(head: list[str], lines: Iterable[list[str]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head), *("| " + " | ".join(line) + " |" for line in lines), ""]


def coverage_list(raw: bytes) -> str:
    """The catalogue as a page, for people who do not read JSON."""
    catalogue = parse_json(raw)
    words, feeds = catalogue["words"], catalogue["feeds"]
    entries = [entry for entry in catalogue["entries"] if entry["state"] != WITHDRAWN]
    out = ["# What Provaset covers", ""]
    if catalogue["content_version"] is None:
        out += ["**Work in progress. These checks are not released.** They are the files in the source directory.", ""]
    else:
        out += [f"Content version {catalogue['content_version']}, made on {catalogue['generated_at'][:10]}.", ""]
    unread = sum(not entry["reviewed"] for entry in entries)
    out += [
        f"- **{len(entries)} own checks.** Each one was researched for itself and says, where a setting decides, whether the machine is exposed.",
        f"- **{unread} of them were not yet reviewed by a person.**" if unread else "- All of them were reviewed by a person.",
    ]
    if feeds:
        out += [f"- **{feeds['cves']:,} CVEs from the data of the distributions.** They are decided by the installed version alone."]
    else:
        out += ["- The CVEs that come from the data of the distributions are not counted here."]
    threats = catalogue.get("threat_reports")
    if threats:
        own = sum(bool(item["checks"]) for item in threats["cves"])
        out += [f"- **{len(threats['cves'])} CVEs that a report of {_text(threats['publisher'])} proves to be exploited** are linked to that report. {own} of them have an own check."]
    out += ["- A flaw that is not covered does not appear in a scan report. That does not mean that a machine is free of it.", ""]

    groups: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        for group in sorted({words["products"][product]["group"] for product in entry["products"]}):
            groups.setdefault(group, []).append(entry)
    in_group: dict[str, list[str]] = {}
    for product, item in words["products"].items():
        in_group.setdefault(item["group"], []).append(product)
    by_product = feeds["by_product"] if feeds else {}

    head = ["Product group", "Products", "Own checks"] + (["CVEs from feeds, per product"] if feeds else [])
    lines = []
    for group in sorted(words["groups"], key=lambda slug: words["groups"][slug].lower()):
        products = [p for p in in_group.get(group, []) if by_product.get(p) or any(p in entry["products"] for entry in entries)]
        if products:
            labels = {p: _text(words["products"][p]["label"]) for p in products}
            line = [_text(words["groups"][group]), ", ".join(labels.values()), str(len(groups.get(group, [])))]
            lines.append(line + (["; ".join(f"{labels[p]} {by_product[p]:,}" for p in products if p in by_product)] if feeds else []))
    out += ["## By product group", "", *_table(head, lines)]
    if feeds:
        out += [f"{feeds['in_no_product']:,} CVEs are in packages that are in no product group yet. They are checked all the same.", ""]

    def rows(listed: list[dict[str, Any]]) -> Iterable[list[str]]:
        for entry in sorted(listed, key=lambda e: (e["products"], _natural(e["id"]))):
            yield [
                ", ".join([entry["id"], *(name for name in entry["cves"] if name != entry["id"])]),
                ", ".join(_text(words["products"][p]["label"]) for p in entry["products"]) or "not sorted",
                _text(entry["title"]),
                _text(words["types"][entry["type"]]["label"]) if entry["type"] else "not sorted",
                entry["severity"],
                _releases(entry["platforms"], words),
                "yes" if entry["lab_tested"] else "no",
                "yes" if entry["reviewed"] else "no",
            ]

    columns = ["Check", "Product", "What it finds", "Rests on", "Severity", "Platforms", "Tested in a lab", "Reviewed"]
    out += ["## Own checks", ""]
    for group in sorted(groups, key=lambda slug: words["groups"][slug].lower()):
        out += [f"### {_text(words['groups'][group])}", "", *_table(columns, rows(groups[group]))]
    unsorted = [entry for entry in entries if not entry["products"]]
    if unsorted:
        out += ["### Not sorted yet", "", *_table(columns, rows(unsorted))]

    if feeds:
        # A minor release such as rhel-9.4 has a file of its own beside the one of rhel-9.
        shown = {f["platform"] for f in feeds["files"]}
        minor = {p: major for p in shown if (major := p.rpartition(".")[0]) in shown}
        lines = []
        for f in feeds["files"]:
            if f["platform"] not in minor:
                beside = sum(major == f["platform"] for major in minor.values())
                name = _releases([f["platform"]], words) + (f" (and {beside} of its minor releases)" if beside else "")
                lines.append([name, f"{f['cves']:,}", _text(f["feed"]), f["feed_time"][:10], _text(f["licence"])])
        out += ["## Data of the distributions", "", *_table(["Platform", "CVEs", "Feed", "Feed of", "Licence"], lines)]
    if threats:
        out += [
            "## Exploited, with a threat report", "",
            f"A scan shows the report at its finding when a machine has the flaw. A CVE without a check and without data of the distributions is never found, so it stands here as work to do. Links of {_text(threats['publisher'])} as of {threats['feed_time'][:10]}.", "",
        ]
        in_feeds = {True: "yes", False: "no", None: "not counted here"}
        out += _table(
            ["CVE", "Report", "What it says", "Own check", "Data of the distributions"],
            (
                [item["id"], f"[{_text(r['report'])}]({r['url']})", f"{r['activity']}, {'latest activity in the report ' + r['last_reported'] if 'last_reported' in r else 'date of the last activity not given'}, as of {r['as_of']}", ", ".join(item["checks"]) or "no", in_feeds[item["in_feeds"]]]
                for item in threats["cves"]
                for r in item["reports"]
            ),
        )
    if catalogue["taken_back"]:
        out += ["## Taken back", ""]
        out += _table(
            ["Id", "What", "Date", "Reason", "Instead"],
            (
                [
                    entry["id"],
                    {"detection": "our own check. Data of the distributions still counts", "id": "everything about it", "row": _text(entry.get("row", ""))}[entry["takes_back"]],
                    entry["date"],
                    f"{_text(words['reasons'][entry['reason']])}. {_text(entry['note'])}",
                    entry.get("replaced_by", ""),
                ]
                for entry in catalogue["taken_back"]
            ),
        )
    out += [f"Made by `provaforge catalogue` from `{CATALOGUE_FILE}` with the sha256 `{sha256_hex(raw)}`. Do not edit it."]
    return "\n".join(out) + "\n"
