"""How detections are sorted and where they lie (docs/CONTENT_LAYOUT.md).

Two files in the content directory are edited by people:

    taxonomy.yaml    the closed lists: types, tags, platforms, groups, products
    withdrawn.yaml   what was taken back, and why

This module reads both strictly and checks every detection against them. The
scanner knows neither file. It checks the form of a detection's taxonomy only,
so that a new word in a list never makes an installed scanner refuse content.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from functools import cached_property
from pathlib import Path
from typing import Any, Iterator

import yaml

from . import config, schemas
from .util import PipelineError, is_cve_id, parse_json, sha256_hex

TAXONOMY_FILE = "taxonomy.yaml"
WITHDRAWN_FILE = "withdrawn.yaml"
CATALOGUE_REF = schemas.BASE_URL + "catalogue.schema.json"
LISTS = ("types", "tags", "families", "platforms", "groups", "products", "reasons")

# Checks without a CVE get an id of their own. It holds the year in which the
# id was given and a number, and nothing that could turn out wrong later: no
# type, no product, no brand.
CHECK_ID_RE = re.compile(r"CHK-(20[0-9]{2})-[0-9]{4,6}", re.ASCII)

VERSION, CONFIGURATION, WEB, END_OF_LIFE, POLICY = "version", "configuration", "web", "end-of-life", "policy"


# --- reading the two files ------------------------------------------------------------


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key that stands twice.

    YAML would silently keep the last one. Two branches that each add the same
    product merge without a conflict and leave exactly that behind.
    """


def _mapping(loader: _StrictLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise yaml.constructor.ConstructorError(None, None, f"the key {key!r} is not text, put it in quotes", key_node.start_mark)
        if key in out:
            raise yaml.constructor.ConstructorError(None, None, f"the key {key!r} stands twice", key_node.start_mark)
        out[key] = loader.construct_object(value_node, deep=True)
    return out


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)
# A date stays the text that was written.
_StrictLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def read_yaml(path: Path, ref: str) -> dict[str, Any]:
    """A YAML file that people edit, read strictly and checked against a schema definition."""
    try:
        document = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)
    except OSError as exc:
        raise PipelineError(f"cannot read {path}: {exc.strerror}") from None
    except (yaml.YAMLError, UnicodeDecodeError, RecursionError) as exc:
        raise PipelineError(f"{path} cannot be used: {' '.join(str(exc).split())}") from None
    errors = schemas.schema_errors(ref, document)
    if errors:
        raise PipelineError(f"{path}: {errors[0]}")
    return document


def _read_yaml(path: Path, definition: str) -> dict[str, Any]:
    return read_yaml(path, f"{CATALOGUE_REF}#/$defs/{definition}")


@dataclass(frozen=True)
class Taxonomy:
    """The closed lists of content/taxonomy.yaml."""

    words: dict[str, Any]

    def __getattr__(self, name: str) -> dict[str, Any]:
        if name in LISTS:
            return self.words[name]
        raise AttributeError(name)

    @cached_property
    def _exact(self) -> dict[str, str]:
        return {package: slug for slug, item in self.products.items() for package in item["packages"] if not package.endswith("*")}

    @cached_property
    def _endings(self) -> list[tuple[str, str, tuple[str, ...]]]:
        found = [(p[:-1], slug, tuple(item.get("except", []))) for slug, item in self.products.items() for p in item["packages"] if p.endswith("*")]
        return sorted(found, key=lambda e: -len(e[0]))

    def product_of(self, package: str) -> str | None:
        """The product a package name belongs to. The most exact entry of the list wins."""
        slug = self._exact.get(package)
        if slug is not None:
            return slug
        for start, slug, exceptions in self._endings:
            if package.startswith(start) and not any(package == e or (e.endswith("*") and package.startswith(e[:-1])) for e in exceptions):
                return slug
        return None


def load_taxonomy(content: Path) -> Taxonomy:
    path = Path(content) / TAXONOMY_FILE
    document = _read_yaml(path, "taxonomy_file")
    words = {key: value for key, value in document.items() if key != "format"}
    errors = schemas.schema_errors(f"{CATALOGUE_REF}#/$defs/words", words)
    problems = errors[:3]
    if not errors:
        for name in LISTS:
            problems += _not_sorted(words[name], name)
        for name, item in words["platforms"].items():
            if item["family"] not in words["families"]:
                problems.append(f"platforms/{name}: the family {item['family']!r} is not in the list of families")
        owners: dict[str, str] = {}
        for slug, item in words["products"].items():
            problems += _not_sorted(item.get("subsystems", {}), f"products/{slug}/subsystems")
            if item["group"] not in words["groups"]:
                problems.append(f"products/{slug}: the group {item['group']!r} is not in the list of groups")
            for package in item["packages"]:
                if package in owners:
                    problems.append(f"the package {package} belongs to {owners[package]} and to {slug}")
                owners[package] = slug
    if problems:
        raise PipelineError(f"{path}:\n  " + "\n  ".join(problems))
    return Taxonomy(words)


def _not_sorted(mapping: dict[str, Any], name: str) -> list[str]:
    keys = list(mapping)
    return [f"{name}: {b} stands behind {a}. The list is in alphabetical order" for a, b in zip(keys, keys[1:]) if b < a]


def load_withdrawn(content: Path, taxonomy: Taxonomy) -> list[dict[str, Any]]:
    """The entries of content/withdrawn.yaml, [] when there is no such file."""
    path = Path(content) / WITHDRAWN_FILE
    if not path.is_file():
        return []
    entries = _read_yaml(path, "withdrawn_file")["entries"]
    problems = []
    for entry in entries:
        if entry["reason"] not in taxonomy.reasons:
            problems.append(f"{entry['id']}: the reason {entry['reason']!r} is not in the list of reasons")
        if "row" in entry and entry["takes_back"] != "row":
            problems.append(f"{entry['id']} names a row. That goes with takes_back: row only")
        if entry.get("replaced_by") == entry["id"]:
            problems.append(f"{entry['id']} is replaced by itself")
        try:
            date.fromisoformat(entry["date"])
        except ValueError:
            problems.append(f"{entry['id']}: {entry['date']} is no day")
    keys = [(entry["id"], entry.get("row", "")) for entry in entries]
    problems += [f"{b[0]} stands behind {a[0]}. The entries are in order of id and row" for a, b in zip(keys, keys[1:]) if b < a]
    problems += [f"{b[0]} {b[1]} stands twice".replace("  ", " ") for a, b in zip(keys, keys[1:]) if a == b]
    if problems:
        raise PipelineError(f"{path}:\n  " + "\n  ".join(problems))
    return entries


# --- detections -------------------------------------------------------------------------


@dataclass(frozen=True)
class Detection:
    path: Path
    raw: bytes
    document: dict[str, Any]

    @property
    def id(self) -> str:
        return self.document["id"]

    @cached_property
    def sha256(self) -> str:
        return sha256_hex(self.raw)

    @property
    def cves(self) -> list[str]:
        """Every CVE this detection answers for: its id and the CVE ids among its aliases."""
        return sorted({name for name in [self.id, *self.document.get("aliases", [])] if is_cve_id(name)})

    @property
    def taxonomy(self) -> dict[str, Any] | None:
        return self.document.get("taxonomy")

    @property
    def rows(self) -> list[dict[str, Any]]:
        return self.document["applicability"]["rows"]

    @property
    def has_condition(self) -> bool:
        return bool(self.document.get("exposure") or self.document.get("mitigations"))


@dataclass
class Checked:
    """The result of looking at a content directory."""

    taxonomy: Taxonomy
    detections: list[Detection] = field(default_factory=list)
    withdrawn: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def withdrawn_ids(self) -> set[str]:
        """Ids whose own detection is taken back. A single withdrawn row does not do that."""
        return {entry["id"] for entry in self.withdrawn if entry["takes_back"] != "row"}


def year_of(detection_id: str) -> str | None:
    """The year inside an id, which names its directory. It can never change."""
    match = re.fullmatch(r"CVE-([0-9]{4})-[0-9]+", detection_id) or CHECK_ID_RE.fullmatch(detection_id)
    return match.group(1) if match else None


def place_of(detection_id: str) -> str:
    """Where a detection lies below detections/ once the move of docs/CONTENT_LAYOUT.md section 10 is done."""
    return f"{year_of(detection_id)}/{detection_id}/{detection_id}.json"


def _files(content: Path) -> Iterator[Path]:
    directory = Path(content) / "detections"
    if directory.is_dir():
        yield from sorted(path for path in directory.rglob("*.json") if path.is_file())


def suggest(detection: Detection, taxonomy: Taxonomy) -> str:
    """What the content of a detection says about its own taxonomy."""
    products = sorted({slug for row in detection.rows if (slug := taxonomy.product_of(row["package"]))})
    kind = CONFIGURATION if detection.has_condition else VERSION
    return f"type {kind}, products {', '.join(products) or 'not on the list yet'}"


def check(content: Path) -> Checked:
    """Read a content directory and check places, ids, words and contradictions.

    A detection without a taxonomy is a warning for now, so that work that is
    already under way can still be merged (docs/CONTENT_LAYOUT.md section 10).
    """
    content = Path(content)
    taxonomy = load_taxonomy(content)
    result = Checked(taxonomy, withdrawn=load_withdrawn(content, taxonomy))
    flat: list[str] = []
    seen: dict[str, str] = {}
    for path in _files(content):
        name = path.relative_to(content / "detections").as_posix()
        raw = path.read_bytes()
        try:
            if len(raw) > config.MAX_DETECTION_BYTES:
                raise ValueError(f"{len(raw)} bytes is over the cap of {config.MAX_DETECTION_BYTES}")
            document = parse_json(raw)
        except ValueError as exc:
            result.errors.append(f"{name}: not a detection: {exc}")
            continue
        errors = schemas.schema_errors(schemas.DETECTION_REF, document)
        if errors:
            result.errors.append(f"{name}: fails the detection schema: {errors[0]}")
            continue
        detection = Detection(path, raw, document)
        if year_of(detection.id) is None:
            result.errors.append(f"{name}: the id {detection.id} is neither a CVE id nor of the form CHK-YYYY-NNNN")
            continue
        if name == f"{detection.id}.json":
            flat.append(name)
        elif name != place_of(detection.id):
            result.errors.append(f"{name}: {detection.id} belongs in {place_of(detection.id)}")
        if detection.id in seen:
            result.errors.append(f"{name}: {detection.id} stands in {seen[detection.id]} too")
            continue
        seen[detection.id] = name
        result.detections.append(detection)
        _check_words(detection, name, result)
    if flat and len(flat) < len(seen):
        result.errors += [f"{name}: detections now lie in directories by year, move it to {place_of(name.removesuffix('.json'))}" for name in flat]
    result.detections.sort(key=lambda d: d.id)
    _check_shared_cves(result)
    _check_withdrawn(result)
    return result


def _check_words(detection: Detection, name: str, result: Checked) -> None:
    taxonomy, own = result.taxonomy, detection.taxonomy
    if own is None:
        result.warnings.append(f"{name}: no taxonomy yet. Its rows and conditions suggest: {suggest(detection, taxonomy)}")
        return
    say = lambda message: result.errors.append(f"{name}: {message}")  # noqa: E731
    kind, products = own["type"], own["products"]
    if kind not in taxonomy.types:
        say(f"the type {kind!r} is not on the list ({', '.join(taxonomy.types)})")
    for product in products:
        if product not in taxonomy.products:
            say(f"the product {product!r} is not in content/{TAXONOMY_FILE}")
    for subsystem in own.get("subsystems", []):
        product, _, part = subsystem.partition("/")
        if product not in products:
            say(f"the subsystem {subsystem} belongs to a product that the detection does not name")
        elif product in taxonomy.products and part not in taxonomy.products[product].get("subsystems", {}):
            say(f"the subsystem {subsystem} is not in content/{TAXONOMY_FILE}")
    for tag in own.get("tags", []):
        if tag not in taxonomy.tags:
            say(f"the tag {tag!r} is not on the list ({', '.join(taxonomy.tags)})")

    if kind == VERSION and detection.has_condition:
        say("the type is version, and the detection has a condition. Then it is configuration")
    if kind == CONFIGURATION and not detection.has_condition:
        say("the type is configuration, and the detection has neither an exposure condition nor a mitigation")
    if kind == WEB and not detection.document.get("probes"):
        say("the type is web, and the detection has no probe")
    if kind in (POLICY, END_OF_LIFE) and detection.cves:
        say(f"the type is {kind}, and the detection names {', '.join(detection.cves)}. A check of this type has no CVE")

    # products says what has the flaw. The rows say it too, by package name.
    in_rows = set()
    for package in sorted({row["package"] for row in detection.rows}):
        product = taxonomy.product_of(package)
        in_rows.add(product)
        if product is None:
            say(f"the package {package} belongs to no product. Add it to one in content/{TAXONOMY_FILE}")
        elif product not in products:
            say(f"the package {package} belongs to {product}, which is not among the products of the detection")
    for product in products:
        if product in taxonomy.products and product not in in_rows:
            say(f"the product {product} has no version row. Name only products that have the flaw themselves")
    for distro in sorted({row["distro"] for row in detection.rows if row.get("distro")}):
        if distro not in taxonomy.platforms:
            say(f"the platform {distro} is not in content/{TAXONOMY_FILE}")


def _check_shared_cves(result: Checked) -> None:
    """Two detections may answer for one CVE only when they are about different products."""
    by_cve: dict[str, list[Detection]] = {}
    for detection in result.detections:
        if detection.id not in result.withdrawn_ids:
            for cve in detection.cves:
                by_cve.setdefault(cve, []).append(detection)
    for cve, sharing in sorted(by_cve.items()):
        for number, first in enumerate(sharing):
            for second in sharing[number + 1 :]:
                if first.taxonomy is None or second.taxonomy is None:
                    result.errors.append(f"{first.id} and {second.id} both answer for {cve}. Give both a taxonomy, so that it is clear who speaks for which product")
                elif common := sorted(set(first.taxonomy["products"]) & set(second.taxonomy["products"])):
                    result.errors.append(f"{first.id} and {second.id} both answer for {cve} in {', '.join(common)}. One CVE has one answer per product")


def _check_withdrawn(result: Checked) -> None:
    known = {detection.id for detection in result.detections}
    gone = result.withdrawn_ids
    for entry in result.withdrawn:
        successor = entry.get("replaced_by")
        if successor and (successor not in known or successor in gone):
            result.errors.append(f"{WITHDRAWN_FILE}: {entry['id']} is replaced by {successor}, which is not a detection in use")
