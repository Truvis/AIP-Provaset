"""Red Hat CSAF VEX documents (security.access.redhat.com/data/csaf/v2/vex/<year>/<cve>.json).

One document per CVE. It says more than the Security Data API: the fixed build
of every package in a module stream, and one entry per minor release. The same
functions read a single document and the archive of all of them.

What the fields mean here:

- product_tree gives a CPE per product id. "enterprise_linux" is the main
  line. The others (rhel_eus, rhel_e4s, rhel_aus, rhel_tus, ...) are extended
  support for one minor release.
- product_status.fixed lists builds as <product id>:<name>-<epoch>:<version>-<release>.src,
  followed by "::<module>:<stream>" for a module stream. The product id names
  the minor release: AppStream-9.4.0.Z.EUS, BaseOS-10.2.Z.
- known_affected and known_not_affected name packages without a version. The
  names that end in ".src" are source packages, the others are the binary
  packages built from them.

Two things need care:

Several fixed builds for one major release are the rule. The row for "9" holds
the highest one of the main line, because a lower one may belong to a minor
release whose successors were still open. A host that stays on 9.2 has the
build of 9.2, which is lower. So every minor release that has a build of its
own gets a row of its own, and the scanner looks at that one first.

Some statements name only binary packages: java-1.8.0-ibm in the advisories of
that package, whose sources are not published, and python3-ldap for a flaw
nobody has fixed yet. Nothing in the documents says what they were built from,
so the statement is written about the binary package itself (feeds.BINARY).

An advisory for a module lists every package of the module, also those that
nobody touched: CVE-2019-11043 is a flaw in php and its advisory lists libzip.
packages_of_advisory keeps the ones that can hold the fix.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Iterator

from .. import versions
from . import BINARY, make_row, skip, split_kind, valid_package

SOURCE_NAME = "redhat-csaf-vex"
LICENCE = "CC-BY-4.0, attribution: Red Hat, Inc. (access.redhat.com/security/data)"

# (release, package, module or "") -> (status, fixed version or None). The status
# is one of the row schema or "undetermined": Red Hat is still looking into it.
Statements = dict[tuple[str, str, str], tuple[str, str | None]]

_CPE_RE = re.compile(r"cpe:/[aoh]:redhat:([a-z0-9_]+):([0-9]+)(?:\.[0-9]+)?(?::.*)?")
_MAIN_LINE = "enterprise_linux"
# Extended support for one minor release, as an add-on.
_SUPPORT_LINES = {"enterprise_linux_eus", "rhel_eus", "rhel_eus_long_life", "rhel_e4s", "rhel_aus", "rhel_tus", "rhel_els"}
_MINOR_RE = re.compile(r"[A-Za-z]+-([0-9]+\.[0-9]+)(?:\.[0-9]+)?(?:\..*)?")
_BUILD_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9+._-]*)-([0-9]+:[^-:/\s]+-[^-:/\s]+)\.src")
_BINARY_BUILD_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9+._-]*)-([0-9]+:[^-:/\s]+-[^-:/\s]+)\.(?:x86_64|aarch64|ppc64le|s390x|i686|noarch)")
_MODULE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]{0,63}:[A-Za-z0-9][A-Za-z0-9+._-]{0,63}")
_MODULE_BUILD_RE = re.compile(r"\.module\+el[0-9.z]+\+([0-9]+)\+[0-9a-f]+")
# A module build ends with the hash of its context. Two builds that differ
# only there are the same source for two versions of a language runtime.
_CONTEXT_RE = re.compile(r"(\.module\+el[0-9.z]+\+[0-9]+)\+[0-9a-f]+")

# Module builds are numbered in one row over all modules, three to five
# thousand a year. Packages that were rebuilt for one advisory are close
# together. A package whose number is this much lower was built months before
# the newest one of the advisory and is only listed because the module is
# shipped as a whole.
MODULE_BUILD_DISTANCE = 1000


class NotVex(ValueError):
    """The document is not a VEX document of the known form."""


def cve_of(document: Any) -> str:
    try:
        return str(document["document"]["tracking"]["id"])
    except (TypeError, KeyError):
        raise NotVex("no document.tracking.id") from None


def _products(document: dict[str, Any], majors: tuple[str, ...]) -> dict[str, tuple[str, str | None, bool]]:
    """Product id -> (major release, minor release or None, main line?) for the Enterprise Linux products."""
    out: dict[str, tuple[str, str | None, bool]] = {}
    stack = list((document.get("product_tree") or {}).get("branches") or [])
    while stack:
        branch = stack.pop()
        stack.extend(branch.get("branches") or [])
        product = branch.get("product")
        if not product:
            continue
        match = _CPE_RE.fullmatch(((product.get("product_identification_helper") or {}).get("cpe")) or "")
        if match is None or match.group(2) not in majors or match.group(1) not in _SUPPORT_LINES | {_MAIN_LINE}:
            continue
        major = match.group(2)
        minor = _MINOR_RE.fullmatch(product["product_id"])
        named = minor.group(1) if minor and minor.group(1).split(".")[0] == major else None
        out[product["product_id"]] = (major, named, match.group(1) == _MAIN_LINE)
    return out


def _split(product: str) -> tuple[str, str, str]:
    """(product id, component, module or "") of "<product id>:<component>::<module>:<stream>"."""
    platform, _, component = product.partition(":")
    component, _, module = component.partition("::")
    return platform, component, module


def _no_program(name: str) -> bool:
    """Debug information belongs to a package that is listed as well, and a container is no package."""
    return name.endswith(("-debuginfo", "-debugsource", "-container")) or "-debuginfo-common" in name


def _binaries_alone(flaw: dict[str, Any], products: dict[str, Any]) -> tuple[list[str], dict[str, list[str]]]:
    """The product ids of binary packages that no source package stands next to: (fixed builds, other status -> ids).

    A fixed build is looked at in its advisory: one for java-1.8.0-ibm holds
    only its binary packages, while the CVE is also fixed in the sources of
    other packages. The other lists name packages without a version, one list
    for a release and a module stream. Where a list names sources, its binary
    packages count as built from them.
    """
    status = flaw.get("product_status") or {}
    fixed = [p for p in status.get("fixed") or [] if _split(p)[0] in products]
    groups = [set(r.get("product_ids") or []) & set(fixed) for r in flaw.get("remediations") or [] if r.get("category") == "vendor_fix"]
    rest: dict[str, set[str]] = defaultdict(set)
    for product in set(fixed) - set().union(*groups):
        rest[_split(product)[0]].add(product)
    alone: set[str] = set()
    for group in [*groups, *rest.values()]:
        if not any(_split(p)[1].endswith(".src") for p in group):
            alone |= group
    others = {}
    for key in ("known_affected", "under_investigation"):
        lists: dict[tuple[str, str], list[str]] = defaultdict(list)
        for product in status.get(key) or []:
            platform, component, module = _split(product)
            if platform in products and "/" not in component:
                lists[(products[platform][0], module)].append(product)
        others[key] = sorted(p for listed in lists.values() if not any(_split(p)[1].endswith(".src") for p in listed) for p in listed)
    return sorted(alone), others


def _named_in(title: str) -> set[str]:
    """The components a title names before its last colon: "httpd: mod_md: ..." gives httpd and mod_md."""
    return {word for part in title.split(":")[:-1] for word in part.split()}


def packages_of_advisory(builds: dict[str, set[str]], platform: str, title: str) -> set[str]:
    """Which packages of one advisory for one module stream can hold the fix.

    builds is package -> versions. A package stays when the title of the CVE
    names it or when it was built within MODULE_BUILD_DISTANCE of the newest
    one. Everything stays for the first build of a minor release (".GA"),
    which gathers half a year of work, and when a number is missing.
    """
    found = {name: [_MODULE_BUILD_RE.search(version) for version in listed] for name, listed in builds.items()}
    if len(builds) < 2 or ".Z" not in platform or not all(m for matches in found.values() for m in matches):
        return set(builds)
    numbers = {name: max(int(m.group(1)) for m in matches if m) for name, matches in found.items()}
    newest = max(numbers.values())
    named = _named_in(title)
    return {name for name, number in numbers.items() if name in named or newest - number <= MODULE_BUILD_DISTANCE}


def _choose(builds: set[str]) -> str:
    """The one version that decides when a release has several fixed builds.

    The highest: a lower one may be the first of two fixes. Builds of one
    module source for two runtimes differ only in the hash at the end. They
    are equally fixed, and the one that sorts first is taken so that neither
    is called affected.
    """
    top = versions.highest(versions.RPM, sorted(builds))
    source = _CONTEXT_RE.sub(r"\1", top)
    return versions.lowest(versions.RPM, sorted(b for b in builds if _CONTEXT_RE.sub(r"\1", b) == source))


def statements(document: dict[str, Any], majors: tuple[str, ...], minors: bool = True) -> tuple[Statements, list[tuple[str, str]]]:
    """What one document says about the given major releases, and what it said that could not be used.

    A minor release is listed only where its answer differs from the one of
    its major release.
    """
    vulnerabilities = document.get("vulnerabilities")
    if vulnerabilities is None:
        return {}, []  # some old documents only say that a CVE exists
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) != 1:
        raise NotVex("not exactly one entry in vulnerabilities")
    flaw = vulnerabilities[0]
    status = flaw.get("product_status") or {}
    products = _products(document, majors)
    title = str(flaw.get("title") or "")
    left_out: list[tuple[str, str]] = []
    if not products:
        return {}, left_out

    # Fixed builds, first as (platform, module) -> package -> versions.
    fixed: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    source_of: dict[str, tuple[str, str, str, str]] = {}
    for product in status.get("fixed") or []:
        platform, component, module = _split(product)
        if platform not in products or not component.endswith(".src"):
            continue
        match = _BUILD_RE.fullmatch(component)
        if match is None or not valid_package(match.group(1)) or not versions.usable(versions.RPM, match.group(2)) or (
            module and not _MODULE_RE.fullmatch(module)
        ):
            left_out.append(("fixed build with an unusable name or version", product))
            continue
        if bool(module) != (".module+" in match.group(2)):
            left_out.append(("module build without a stream, or the other way round", product))
            continue
        source_of[product] = (platform, module, match.group(1), match.group(2))
        if not module:
            fixed[(platform, module)][match.group(1)].add(match.group(2))

    # Module builds one advisory at a time: only there can be seen which
    # packages were rebuilt together.
    seen: set[str] = set()
    for remedy in flaw.get("remediations") or []:
        if remedy.get("category") != "vendor_fix":
            continue
        groups: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for product in remedy.get("product_ids") or []:
            if product in source_of and source_of[product][1]:
                platform, module, package, version = source_of[product]
                groups[(platform, module)][package].add(version)
                seen.add(product)
        for (platform, module), builds in groups.items():
            keep = packages_of_advisory(builds, platform, title)
            for package, listed in builds.items():
                if package in keep:
                    fixed[(platform, module)][package] |= listed
                else:
                    left_out.append(("sibling of the flawed package in a module", f"{platform}:{package} ({module})"))
    for product, (platform, module, package, version) in source_of.items():
        if module and product not in seen:
            fixed[(platform, module)][package].add(version)

    alone, others = _binaries_alone(flaw, products)
    for product in alone:
        platform, component, module = _split(product)
        match = _BINARY_BUILD_RE.fullmatch(component)
        if match is None or not valid_package(match.group(1)) or not versions.usable(versions.RPM, match.group(2)):
            left_out.append(("fixed build of a binary package with an unusable name or version", product))
        elif not _no_program(match.group(1)):
            fixed[(platform, module)][BINARY + match.group(1)].add(match.group(2))

    main: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    by_minor: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for (platform, module), packages in fixed.items():
        major, minor, is_main = products[platform]
        for package, builds in packages.items():
            if is_main:
                main[(major, package, module)] |= builds
            if minor is not None:
                by_minor[(minor, package, module)] |= builds

    # An affected module lists all its packages as well. When the title names
    # some of them, the flaw is in those.
    named = _named_in(title)
    affected_in: dict[tuple[str, str], set[str]] = defaultdict(set)
    for product in status.get("known_affected") or []:
        platform, component, module = _split(product)
        if platform in products and module and component.endswith(".src"):
            affected_in[(platform, module)].add(component.removesuffix(".src"))
    for packages_named in affected_in.values():
        if packages_named & named:
            packages_named &= named

    out: Statements = {}
    for key, name in (("known_not_affected", "not_affected"), ("known_affected", "unfixed"), ("under_investigation", "")):
        for product in status.get(key) or []:
            platform, component, module = _split(product)
            if platform not in products or not component.endswith(".src"):
                continue
            package = component.removesuffix(".src")
            if _BUILD_RE.fullmatch(component) and name == "not_affected":
                # One build of an advisory for something else. It says nothing
                # about the other builds of the package.
                left_out.append(("single build that is not affected", product))
            elif "/" in package:
                left_out.append(("package inside a flatpak or a container", product))
            elif not valid_package(package) or (module and not _MODULE_RE.fullmatch(module)):
                left_out.append(("package with an unusable name", product))
            elif module and name == "unfixed" and package not in affected_in[(platform, module)]:
                left_out.append(("sibling of the flawed package in a module", f"{platform}:{package} ({module})"))
            else:
                # Affected comes after not affected and replaces it. "Under
                # investigation" replaces only "not affected".
                target = (products[platform][0], package, module)
                if name:
                    out[target] = (name, None)
                    continue
                left_out.append(("under investigation", product))
                if out.get(target, ("",))[0] != "unfixed":
                    out[target] = ("undetermined", None)
    for key, name in (("known_affected", "unfixed"), ("under_investigation", "undetermined")):
        for product in others[key]:
            platform, component, module = _split(product)
            if component.endswith("-container"):
                left_out.append(("package inside a flatpak or a container", product))
            elif not valid_package(component):
                left_out.append(("package with an unusable name", product))
            elif not _no_program(component):
                out.setdefault((products[platform][0], BINARY + component, module), (name, None))
    for target, builds in main.items():
        if out.get(target, ("",))[0] == "unfixed":
            # Fixed in one place and affected in another. The minor release
            # keeps its fix below, the major release stays affected.
            left_out.append(("called fixed and affected", " ".join(target)))
        else:
            out[target] = ("fixed", _choose(builds))
    if minors:
        for (minor, package, module), builds in by_minor.items():
            statement = ("fixed", _choose(builds))
            if out.get((minor.split(".")[0], package, module)) != statement:
                out[(minor, package, module)] = statement
    return out, left_out


def rows_from(cve_id: str, document: dict[str, Any], source_url: str, majors: tuple[str, ...]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Applicability rows for a single detection."""
    decided, left_out = statements(document, majors)
    rows = []
    for (release, package, module), (status, fixed) in sorted(decided.items()):
        if status == "undetermined":
            continue  # no row, so the scanner answers version_unknown. left_out names it
        name, is_binary = split_kind(package)
        row = make_row(
            ecosystem="rpm", distro="rhel", release=release, package=name, package_kind="binary" if is_binary else "source", introduced=None,
            fixed=fixed, status=status, source_name=SOURCE_NAME, source_url=source_url, licence=LICENCE,
        )
        if module:
            row["module"] = module
        rows.append(row)
    return rows, [skip(SOURCE_NAME, item, reason) for reason, item in left_out]


# --- title and severity ---------------------------------------------------------------

_IMPACT = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def summary(document: dict[str, Any]) -> dict[str, Any] | None:
    """{title, severity, cvss_v3, vector, references} of a document, None when it describes no flaw."""
    vulnerabilities = document.get("vulnerabilities") or []
    if not vulnerabilities:
        return None
    flaw = vulnerabilities[0]
    out: dict[str, Any] = {"title": str(flaw.get("title") or (document.get("document") or {}).get("title") or "")}
    for score in flaw.get("scores") or []:
        block = score.get("cvss_v3") or {}
        value, vector = block.get("baseScore"), block.get("vectorString")
        if isinstance(value, (int, float)) and isinstance(vector, str):
            out.update(cvss_v3=float(value), vector=vector)
            break
    impact = str(((document.get("document") or {}).get("aggregate_severity") or {}).get("text") or "").lower()
    if impact in _IMPACT:
        out["severity"] = _IMPACT[impact]
    out["references"] = list(_references(flaw))
    return out


def _references(flaw: dict[str, Any]) -> Iterator[str]:
    for reference in flaw.get("references") or []:
        if isinstance(reference, dict) and isinstance(reference.get("url"), str):
            yield reference["url"]


# --- excerpts ---------------------------------------------------------------------------


def trim(document: dict[str, Any], majors: tuple[str, ...]) -> dict[str, Any]:
    """A document reduced to what the functions above read about the given releases.

    A document can have 200 MB, most of it the list of containers and binary
    packages. The excerpt keeps the vendor's own words and structure and is
    what the evidence of a CVE and the test fixtures hold.
    """
    products = _products(document, majors)
    listed = document.get("vulnerabilities") or []
    alone: set[str] = set()  # binary packages that a statement is about
    for flaw in listed if isinstance(listed, list) else []:
        builds, others = _binaries_alone(flaw, products)
        alone |= {p for ids in (builds, *others.values()) for p in ids if not _no_program(_split(p)[1])}

    def wanted(product: str) -> bool:
        platform, component, _ = _split(product)
        return platform in products and (component.endswith(".src") or product in alone)

    head = document.get("document") or {}
    out: dict[str, Any] = {"document": {key: head[key] for key in ("aggregate_severity", "category", "csaf_version", "distribution", "notes", "title") if key in head}}
    out["document"]["tracking"] = {key: value for key, value in (head.get("tracking") or {}).items() if key in ("current_release_date", "id", "status")}
    if "vulnerabilities" not in document:
        return out
    flaws, used = [], set()
    for flaw in document["vulnerabilities"]:
        status = {key: [p for p in ids if wanted(p)] for key, ids in (flaw.get("product_status") or {}).items()}
        used |= {_split(p)[0] for ids in status.values() for p in ids}
        fixes = [
            {"category": r["category"], "product_ids": ids, "url": r.get("url", "")}
            for r in flaw.get("remediations") or []
            if r.get("category") == "vendor_fix" and (ids := [p for p in r.get("product_ids") or [] if wanted(p)])
        ]
        kept = {key: flaw[key] for key in ("cve", "references", "title") if key in flaw}
        kept["product_status"] = {key: ids for key, ids in status.items() if ids}
        kept["remediations"] = fixes
        kept["scores"] = [{"cvss_v3": s["cvss_v3"]} for s in (flaw.get("scores") or [])[:1] if "cvss_v3" in s]
        flaws.append(kept)
    branches = []
    stack = list((document.get("product_tree") or {}).get("branches") or [])
    while stack:
        branch = stack.pop()
        stack.extend(branch.get("branches") or [])
        if branch.get("product") and branch["product"]["product_id"] in used:
            branches.append({"category": branch.get("category"), "name": branch.get("name"), "product": branch["product"]})
    branches.sort(key=lambda b: b["product"]["product_id"])
    return {**out, "product_tree": {"branches": branches}, "vulnerabilities": flaws}
