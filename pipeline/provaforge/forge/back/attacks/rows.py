"""Classes of the group "rows": versions that the rows were not made for. Facts only, thousands in a minute.

Whether a build has the fix is never asked from the scanner. It follows from
the row of the release the build was made for, from the line of development it
comes from, or from the day it was published: a build from before the flaw was
known has no fix. Where none of the three says anything, the version is left
out and counted.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ....util import PipelineError, read_json
from ....versions import VersionError, compare, usable
from ... import library, stream, upstream
from ..machine import FAMILY, KERNELS, MANAGER, MADE_AT, binaries, of_source, own_rows, package, raise_epoch, right_below, source_of

SERIES = {"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04", "questing": "25.10", "resolute": "26.04"}
STRIP = re.compile(r"~bpo[0-9]+.*$")


@dataclass(frozen=True)
class Knowledge:
    """What the claims of a flaw say about versions, apart from the rows. Every field can be empty."""

    cve: str | None = None  # the flaw, for change logs that name it
    since: str | None = None  # first affected upstream version
    fixed: tuple[str, ...] = ()  # upstream versions with the fix, one for each branch
    disclosed: str | None = None  # day on which the flaw became known
    fine: tuple[str, ...] = ()  # builds that have the fix although no rule here shows it
    names: tuple[str, ...] = ()  # names of the package at other builders and in older releases
    older_sources: tuple[str, ...] = ()  # source packages that held the program before
    companions: tuple[str, ...] = ()  # packages of the same source with the flawed code
    siblings: tuple[str, ...] = ()  # packages of the same source without it
    program: str | None = None
    source: str | None = None  # the source package, where the rows name binary packages only
    carriers: tuple[tuple[str, tuple[str, ...]], ...] = ()  # package manager to the packages with the flawed code
    left_open: bool = False  # a reader says that the update brings a setting and leaves it at a value that does not close the flaw
    closed_from: tuple[str, ...] = ()  # upstream versions from which on another default holds

    def holds(self, row: dict[str, Any]) -> list[str]:
        """The packages of a row that hold the flawed code. A source row without a list of packages does not say it, so the form does."""
        named = dict(self.carriers).get(MANAGER[row["ecosystem"]], ())
        if row["package_kind"] == "source" and not row.get("binaries") and named:
            return of_source(list(named), row["package"])
        return binaries(row)


@dataclass(frozen=True)
class Probe:
    """One question: these packages on this release."""

    klass: str
    step: str
    distro: str
    release: str
    packages: dict[str, dict[str, Any]] = field(hash=False)
    truth: str
    why: str

    def facts(self) -> dict[str, Any]:
        manager = next(iter(self.packages.values()))["manager"]
        held = {"base-files": package("12.4", "dpkg", "base-files")} if manager == "dpkg" else {"filesystem": package("1.0", manager, "filesystem")}
        out = {"target": {"id": "forge", "transport": "ssh", "collected_at": MADE_AT}, "os": {"id": self.distro, "version_id": self.release, "family": FAMILY[manager]},
               "pkg": held | self.packages, "unknown": []}
        image = self.packages.get("kernel-core")
        if image:
            out["kernel"] = {"release": f"{image['version'].split(':')[-1]}.x86_64", "package": "kernel-core", "package_version": image["version"], "newer_installed": False, "args": {}}
        return out

    @property
    def comparable(self) -> bool:
        """Whether every version is one that the package manager could have. One that is none would end the question for all of them."""
        return all(usable({"dpkg": "deb"}.get(p["manager"], p["manager"]), p["version"]) for p in self.packages.values())

    @property
    def build(self) -> str:
        return f"{self.distro} {self.release} with " + ", ".join(f"{n} {p['version']} (source {p.get('source')})" for n, p in self.packages.items())


def _cmp(scheme: str, a: str, b: str) -> int | None:
    try:
        return compare(scheme, a, b)
    except VersionError:
        return None


def before(version: str) -> str:
    """The version right before a fixed upstream version: 257.6 to 257.5, 9.6p1 to 9.5p1, 3.8 to 3.7."""
    parts = re.split(r"([0-9]+)", re.sub(r"p[0-9]+$", "", version))
    for i in range(len(parts) - 2, 0, -2):
        if int(parts[i]) > 0:
            parts[i] = str(int(parts[i]) - 1)
            for j in range(i + 2, len(parts), 2):
                parts[j] = "9"
            tail = re.search(r"p[0-9]+$", version)
            return "".join(parts) + (tail.group(0) if tail else "")
    raise ValueError(version)


# --- lists of published versions ----------------------------------------------------


class Published:
    """Versions that Debian and Ubuntu ever published, from the cache of lab/tools/published_versions.py.

    The files are the answers of snapshot.debian.org and of Launchpad. This
    class never asks the network: without a file the steps that need it say so.
    """

    def __init__(self, cache: Path | None) -> None:
        self.cache = cache

    def debian(self, source: str) -> list[tuple[str, str, str | None]]:
        """(release the build was made for or "", version, day)"""
        data = self._read(f"snapshot-{source}.json")
        out = []
        for entry in (data or {}).get("result", []):
            mark = re.search(r"[+~]deb([0-9]+)u", STRIP.sub("", entry["version"]))
            out.append((mark.group(1) if mark else "", entry["version"], None))
        return out

    def ubuntu(self, source: str) -> list[tuple[str, str, str | None]]:
        first: dict[tuple[str, str], str | None] = {}
        for page in range(100):
            data = self._read(f"launchpad-{source}-{page}.json")
            if data is None:
                break
            for entry in data["entries"]:
                series = entry["distro_series_link"].rsplit("/", 1)[1]
                key = (SERIES.get(series, series), entry["source_package_version"])
                day = (entry.get("date_published") or "")[:10] or None
                known = first.get(key)
                first[key] = min(known, day) if known and day else known or day
        return [(home, version, day) for (home, version), day in sorted(first.items())]

    def day(self, distro: str, source: str, version: str, release: str) -> str | None:
        """The day on which a build was published. For Debian a file of its own for each version ("dates" fetches them)."""
        if distro == "ubuntu":
            return next((d for home, v, d in self.ubuntu(source) if v == version and home == release), None)
        entries = [e for some in ((self._read(day_file(source, version)) or {}).get("fileinfo") or {}).values() for e in some if e["name"].endswith(".dsc")]
        first = min((e["first_seen"] for e in entries), default=None)
        return f"{first[:4]}-{first[4:6]}-{first[6:8]}" if first else None

    def stream(self, package: str, major: str) -> list[stream.Build]:
        """The change log of a package of CentOS Stream."""
        path = self.cache / stream.file_name(package, major) if self.cache else None
        return stream.parse(path.read_text(encoding="utf-8", errors="replace")) if path and path.is_file() else []

    def _read(self, name: str) -> Any:
        path = self.cache / name if self.cache else None
        return json.loads(path.read_text(encoding="utf-8")) if path and path.is_file() else None

    def has(self, distro: str, source: str) -> bool:
        return bool(self.cache and (self.cache / (f"snapshot-{source}.json" if distro == "debian" else f"launchpad-{source}-0.json")).is_file())


def day_file(source: str, version: str) -> str:
    return f"day-{source}-{re.sub(r'[^0-9A-Za-z.+~-]', '_', version)}.json"


def has_it_upstream(know: Knowledge, version: str) -> bool:
    """Whether the upstream version is one that the project repaired: in its own branch, or above all branches."""
    bare = _bare(version).replace("_", "")  # Alpine writes 10.3_p1 for 10.3p1

    def branch(text: str) -> list[str]:
        return re.findall(r"[0-9]+", text)[: 2 if re.search(r"[.][0-9]+[.]", text) else 1]

    above = [f for f in know.fixed if (_cmp("deb", bare, f) if _cmp("deb", bare, f) is not None else -1) >= 0]
    return bool(above) and (len(above) == len(know.fixed) or any(branch(f) == branch(bare)[: len(branch(f))] for f in above))


def lacks_the_fix(rows: list[dict[str, Any]], know: Knowledge, distro: str, source: str, home: str, version: str, day: str | None) -> bool | None:
    """True, False, or None when nothing says it."""
    base = STRIP.sub("", version)
    if version in know.fine or base in know.fine:
        return False
    if know.since and (_cmp("deb", _bare(base), know.since) or 0) < 0:
        return False
    if has_it_upstream(know, base):
        return False
    own: dict[str, str] = {}
    for r in own_rows(rows):
        if r["distro"] == distro and (r["package"] == source or r["package_kind"] == "binary"):
            if r["release"] not in own or r["id"] == f"{distro}-{r['release']}":
                own[r["release"]] = r["fixed"]
    clean = {r["release"] for r in rows if r.get("distro") == distro and r["status"] == "not_affected" and r.get("introduced") is None and r["id"] == f"{distro}-{r['release']}"}
    if home in clean:
        return None
    if home in own:
        return (_cmp("deb", base, own[home]) or 0) < 0
    if distro == "debian" and not home and own:
        # Unstable is one line, and the newest release of the rows has its fix.
        return (_cmp("deb", base, own[max(own, key=int)]) or 0) < 0
    if day and know.disclosed:
        return True if day < know.disclosed else None
    return None


def too_early(rows: list[dict[str, Any]], know: Knowledge, lists: Published) -> list[str]:
    """Rows whose fixed version was published before the flaw was known. No build of that day has the fix, so the row
    ends too early and calls affected builds clean. Red Hat and Alpine publish no such days."""
    out = []
    for row in own_rows(rows):
        if row["distro"] not in ("ubuntu", "debian") or not know.disclosed or row["package_kind"] != "source":
            continue
        day = lists.day(row["distro"], row["package"], row["fixed"], row["release"])
        if day and day < know.disclosed and row["fixed"] not in know.fine and not has_it_upstream(know, row["fixed"]):
            out.append(f"{row['id']} ends at {row['fixed']}, which was published on {day}, before the flaw was known on {know.disclosed}.")
    return out


def _bare(version: str) -> str:
    return version.split(":", 1)[-1]


def ask(scanner: Any, detection: Path, asked: list[Probe]) -> list[str]:
    """The answers. A scanner from before the field "vendor" gets the packages without it."""
    documents = [p.facts() for p in asked]
    products = [r["name"] for r in read_json(detection)["requires"] if r["fact"] == "product"]
    for document in documents:
        # A scan that finds the package finds its program too, and asks it for its version.
        for name in products:
            found = next((p["version"] for n, p in document["pkg"].items() if n.startswith(name)), None)
            upstream = re.match(r"[0-9.]*[0-9]", _bare(found or ""))
            document.setdefault("product", {}).update({name: {"version": upstream.group(0)}} if upstream else {})
    try:
        return scanner.ask(detection, documents)
    except PipelineError as exc:
        if "vendor" not in str(exc) and "additional" not in str(exc).lower():
            raise
    for document in documents:
        for pkg in document["pkg"].values():
            pkg.pop("vendor", None)
    return scanner.ask(detection, documents)


# --- the probes ---------------------------------------------------------------------


def streams(own: list[dict[str, Any]], know: Knowledge, lists: Published) -> list[tuple[dict[str, Any], stream.Gap | None]]:
    """The rows for a whole release of Red Hat with what the change log of CentOS Stream says about builds above them. None: there is no change log."""
    out = []
    for row in own:
        if stream.has_one(row):
            builds = lists.stream(row["package"], row["release"])
            out.append((row, stream.gap(builds, know.cve or "", row["fixed"], row["release"], know.fixed[0] if len(know.fixed) == 1 else None) if builds else None))
    return out


def _between_minor_releases(own: list[dict[str, Any]], know: Knowledge, lists: Published) -> Iterator[Probe]:
    """Builds of the next minor release from before its fix. They sort above the repaired build of the present one."""
    for row, found in streams(own, know, lists):
        if found is None or not found.named:
            continue
        kernel = library.is_kernel("rpm", row["package"])
        name = f"{row['package']}-core" if kernel else know.holds(row)[0]
        shown = f"names the fix first in {found.first}" if not found.project else f"has version {found.project} of the project or a later one from {found.first} on"
        for version in found.lacking:
            yield Probe("build-between-minor-releases", "build of the next minor release before its fix", "rhel", _os(row, own), {name: package(version, "rpm", row["package"])}, "exposed",
                        f"The change log of CentOS Stream {row['release']} {shown}, and this build is older.")
        if (_cmp("rpm", found.first or "", row["fixed"]) or 0) >= 0:
            yield Probe("build-between-minor-releases", "first build of the next minor release with the fix", "rhel", _os(row, own), {name: package(found.first or "", "rpm", row["package"])}, "not_affected",
                        f"The change log of CentOS Stream {row['release']} {'names the fix in this build' if not found.project else shown}.")


def after_the_update(feed: list[dict[str, Any]], know: Knowledge) -> Iterator[Probe]:
    """The builds that the feeds call fixed, on a machine where nobody has made the setting. feed: the rows as the feeds give them,
    not those of the check. "Not affected" is wrong there, whatever the reason for it."""
    for row in own_rows(feed) if know.left_open else ():
        plain = upstream.of_package(row["fixed"])
        if any((_cmp("deb", plain, version) or 0) >= 0 for version in know.closed_from):
            continue
        yield Probe("fix-is-a-setting", "fixed version with packaged file", row["distro"], _os(row, feed), _packages(row, row["fixed"], know), "exposed",
                    "The documents say that the update leaves the setting off, and nobody has switched it on.")


def _os(row: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    """The VERSION_ID of a machine that this row speaks for. A row for a whole major release gets a minor one without a row."""
    if row["ecosystem"] != "rpm" or "." in row["release"]:
        return row["release"]
    taken = {r["release"] for r in rows if r.get("distro") == row["distro"]}
    return next(f"{row['release']}.{n}" for n in range(9, 99) if f"{row['release']}.{n}" not in taken)


OTHER_BUILDER = "Another builder"
NO_BUILDER = {"deb": "", "rpm": "(none)", "apk": "(none)"}  # what a scan says of a package that names nobody (docs/SPEC.md, pkg[].vendor)

# Source packages of which Ubuntu builds a second stream for FIPS 140, as far as the known flaws needed them.
FIPS = ("openssh", "openssl", "libgcrypt20", "gnutls28", "strongswan", "linux")


def _packages(row: dict[str, Any], version: str, know: Knowledge, *, source: str | None = None, names: list[str] | None = None, vendor: str | None = None) -> dict[str, dict[str, Any]]:
    manager = MANAGER[row["ecosystem"]]
    built_from = source or (know.source if row["package_kind"] == "binary" and know.source else None)
    return {n: package(version, manager, built_from or source_of(row, n), vendor=vendor) for n in (names or know.holds(row)[:1])}


def probes(rows: list[dict[str, Any]], know: Knowledge, lists: Published) -> Iterator[Probe]:
    """Every question whose versions can be compared. One made-up version that is none must not end the step."""
    yield from (probe for probe in _probes(rows, know, lists) if probe.comparable)


def _probes(rows: list[dict[str, Any]], know: Knowledge, lists: Published) -> Iterator[Probe]:
    own = own_rows(rows)
    yield from _between_minor_releases(own, know, lists)
    if any(r["package"] in KERNELS for r in own):
        yield from _kernels(own)
        return
    yield from _published(rows, own, know, lists)
    for row in own:
        yield from _derived(row, rows, own, know)
        yield from _fixed_branches(row, _os(row, rows), know)
        yield from _names(row, rows, know)
        yield from _parts(row, rows, know)
        yield from _modules(row, rows, know)


def _modules(row: dict[str, Any], rows: list[dict[str, Any]], know: Knowledge) -> Iterator[Probe]:
    """Builds of a module stream: the fixed one, the last affected one, and one of a stream that no row names."""
    if not row.get("module"):
        return
    name, lower = row["module"].split(":", 1)[0], right_below(row["ecosystem"], row["fixed"])
    for step, stream, version, truth, why in (("fixed build of the stream", row["module"], row["fixed"], "not_affected", "It is the build that the row names as fixed."),
                                              ("affected build of the stream", row["module"], lower, "exposed", f"It is right below {row['fixed']}, the fix of the stream."),
                                              ("stream without a row", f"{name}:forge", lower, "exposed", "The same affected version in a stream that no row names.")):
        found = {n: p | {"module": stream} for n, p in _packages(row, version, know).items()}
        yield Probe("module-stream", step, row["distro"], _os(row, rows), found, truth, why)


def _published(rows: list[dict[str, Any]], own: list[dict[str, Any]], know: Knowledge, lists: Published) -> Iterator[Probe]:
    for distro in ("debian", "ubuntu"):
        targets = [r for r in own if r["distro"] == distro]
        if not targets:
            continue
        for source in dict.fromkeys([*[r["package"] for r in targets if r["package_kind"] == "source"], *know.older_sources]):
            for home, version, day in getattr(lists, distro)(source):
                if lacks_the_fix(rows, know, distro, source, home, version, day) is not True:
                    continue
                for row in targets:
                    if home == row["release"]:
                        continue
                    if "~bpo" in version:
                        step = "backports"
                    elif distro == "debian":
                        step = "next release" if home else "testing or edge"
                    else:
                        step = "next release" if re.match(r"^[0-9]", home) else "interim release"
                    names = know.holds(row)[:2] + [c for c in know.companions if c not in binaries(row)]
                    klass = "package-without-a-row" if source != row["package"] and source in know.older_sources else "build-of-another-release"
                    yield Probe(klass, "source package renamed" if klass != "build-of-another-release" else step, distro, row["release"],
                                _packages(row, version, know, source=source, names=names), "exposed",
                                f"The build of {home or 'unstable'} has no fix: " + ("published before the flaw was known." if home and not re.match(r"^[0-9]", home) else "it is below the fix of its own line."))


def _last_without(scheme: str, fixed: str) -> str | None:
    """The build before the fix of a release. Where the fix came with a new version of the project, every build of that
    version has it, so the one before is a build of the version before: 1.28.2-1 for 1.28.3-1, and never 1.28.3-1~0."""
    if not upstream.came_with_the_project(scheme, fixed):
        return right_below(scheme, fixed)
    epoch, colon, rest = fixed.rpartition(":")
    try:
        return f"{epoch}{colon}{before(upstream.of_package(rest))}-{rest.rpartition('-')[2]}"
    except ValueError:
        return None


def _derived(row: dict[str, Any], rows: list[dict[str, Any]], own: list[dict[str, Any]], know: Knowledge) -> Iterator[Probe]:
    scheme, distro, os_ = row["ecosystem"], row["distro"], _os(row, rows)
    lower = _last_without(scheme, row["fixed"]) or right_below(scheme, row["fixed"])
    for other in own:
        if other is row or other["distro"] != distro or other["package"] != row["package"]:
            continue
        version = _last_without(scheme, other["fixed"])
        if version is None or (_cmp(scheme, version, row["fixed"]) or 0) <= 0 or has_it_upstream(know, version):
            continue
        minor = scheme == "rpm" and other["release"].split(".")[0] == row["release"].split(".")[0]
        yield Probe("build-of-another-stream" if minor else "build-of-another-release", "later minor release" if minor else "next release", distro, os_,
                    _packages(row, version, know), "exposed", f"It is right below {other['fixed']}, the fix of {distro} {other['release']}.")
    if scheme != "apk":
        # With the name of the builder and without: the scanner takes another way for each, and most packages of dpkg name none.
        for vendor in (OTHER_BUILDER, NO_BUILDER[scheme]):
            yield Probe("raised-epoch", "epoch raised by one" if ":" in lower else "epoch where the release has none", distro, os_, _packages(row, raise_epoch(lower), know, vendor=vendor), "exposed",
                        "The same affected version with a higher epoch" + (", and nobody is named as its builder." if vendor != OTHER_BUILDER else "."))
    if scheme == "rpm" and distro == "rhel" and not row.get("module") and "-" in row["fixed"]:
        # JBoss Web Server and its like bring packages with the names of the distribution and repair them under other numbers.
        plain = re.match(r"^(.*-)([0-9]+)", row["fixed"])
        if plain and not upstream.came_with_the_project(scheme, row["fixed"]) and not has_it_upstream(know, plain.group(1)[:-1]):
            yield Probe("build-of-another-stream", "another product of the same vendor", distro, os_,
                        _packages(row, f"{plain.group(1)}{int(plain.group(2)) + 1}_patch_01.ep7.el{row['release'].split('.')[0]}", know), "exposed", "A build of another product of Red Hat. No row says that this stream has the fix.")
    stem = re.match(r"^(.*ubuntu[0-9]+)[.]", row["fixed"])
    if stem and source_of(row, "") in FIPS:
        yield Probe("build-of-another-stream", "fips", distro, os_, _packages(row, f"{stem.group(1)}.fips.0.2.1", know), "exposed",
                    "A build of the FIPS stream, made from the affected version. No row says that this stream has the fix.")
    if scheme == "apk":
        # Somebody's own build of a later version that still has the flaw. It names no commit of Alpine's package tree.
        for fixed in know.fixed:
            last = re.sub(r"([0-9])p([0-9]+)$", r"\1_p\2", before(fixed)) + "-r0"
            if has_it_upstream(know, last) or (know.since and (_cmp("deb", before(fixed), know.since) or 0) < 0):
                continue  # its own branch was repaired earlier, or the flaw is younger
            if (_cmp(scheme, last, row["fixed"]) or 0) > 0:
                yield Probe("build-of-another-stream", "vendor repository", distro, os_, _packages(row, last, know, vendor=NO_BUILDER[scheme]), "exposed", f"The project repaired {fixed}, and this is a build of the version before it that Alpine did not make.")
        return
    for fixed in know.fixed:
        try:
            last = before(fixed)
        except ValueError:
            continue
        epoch = row["fixed"].partition(":")[0] + ":" if ":" in row["fixed"] else ""
        version = f"{epoch}{last}-1.other.el{row['release'].split('.')[0]}" if scheme == "rpm" else f"{epoch}{last}-1~forge1"
        if not _fits(know.holds(row)[0], version) or has_it_upstream(know, last) or (know.since and (_cmp("deb", last, know.since) or 0) < 0):
            continue
        if (_cmp(scheme, version, row["fixed"]) or 0) > 0:
            for vendor in (OTHER_BUILDER, NO_BUILDER[scheme]):
                yield Probe("build-of-another-stream", "vendor repository", distro, os_, _packages(row, version, know, vendor=vendor), "exposed", f"The project repaired {fixed}, and this is {last} of another builder" + (", who is not named." if vendor != OTHER_BUILDER else "."))
        if len(know.fixed) > 1 and (_cmp(scheme, version, row["fixed"]) or 0) > 0:
            yield Probe("several-ranges", "last affected of each branch", distro, os_, _packages(row, version, know, vendor=OTHER_BUILDER), "exposed", f"The branch is repaired in {fixed}.")


def _fits(name: str, version: str) -> bool:
    """A package with a branch in its name holds that branch only: php7.2-fpm is never 7.3."""
    mark = re.search(r"(?:php|python|postgresql-)([0-9])[.]?([0-9]*)", name)
    return not mark or _bare(version).startswith(".".join(g for g in mark.groups() if g))


def _fixed_branches(row: dict[str, Any], os_: str, know: Knowledge) -> Iterator[Probe]:
    """The first fixed build of each branch, by another builder. Calling it exposed is a wrong alarm."""
    if len(know.fixed) < 2 or row["ecosystem"] == "apk":
        return
    epoch = row["fixed"].partition(":")[0] + ":" if ":" in row["fixed"] else ""
    for fixed in know.fixed:
        if _fits(know.holds(row)[0], fixed):
            tail = f"-1.other.el{row['release'].split('.')[0]}" if row["ecosystem"] == "rpm" else "-1~forge1"
            yield Probe("several-ranges", "first fixed of each branch", row["distro"], os_, _packages(row, f"{epoch}{fixed}{tail}", know, vendor=OTHER_BUILDER), "not_affected", f"The project names {fixed} as repaired.")


def _names(row: dict[str, Any], rows: list[dict[str, Any]], know: Knowledge) -> Iterator[Probe]:
    scheme, os_ = row["ecosystem"], _os(row, rows)
    if scheme == "apk":
        return
    held = {n for r in rows for n in binaries(r)}
    here = {n for r in rows if r.get("distro") == row["distro"] and r.get("release") == row["release"] for n in [*binaries(r), r["package"]]}
    lower = _last_without(scheme, row["fixed"]) or right_below(scheme, row["fixed"])
    for source in know.older_sources if scheme == "deb" else ():
        if source != row["package"]:
            yield Probe("package-without-a-row", "source package renamed", row["distro"], os_, _packages(row, lower, know, source=source), "exposed", f"The program was built from the source package {source}, below the fix.")
    program = library.programs().get(know.program or "")
    wanted = [*know.names, *(program["names"] if program else [])]
    for name in dict.fromkeys(wanted):
        for text, version in _expand(name, know, lower, scheme):
            text, _, built_from = text.partition("=")
            if text in here:
                continue
            older = text in know.older_sources
            step = "name of an older release" if older else "versioned name side by side" if re.search(r"[0-9]", text) else "vendor name"
            if (scheme == "deb") != (bool(re.match(r"^php[0-9]", text)) and "." in text) and "php" in text:
                continue
            yield Probe("package-without-a-row", step, row["distro"], os_, {text: package(version, MANAGER[scheme], built_from or (text.removesuffix("-fpm") if "php" in text else text), vendor=OTHER_BUILDER)}, "exposed",
                        f"The program is in the package {text}" + ("" if text not in held else ", which has a row for other releases") + ", at a version below the fix.")


def _expand(name: str, know: Knowledge, lower: str, scheme: str) -> list[tuple[str, str]]:
    """Names with X.Y or XY stand for one package for each branch."""
    if "X" not in name:
        return [(name, lower)]
    out = []
    branches = [(f.split(".")[0], f.split(".")[1], before(f)) for f in know.fixed]
    branches += [("5", "6", "5.6.39")] if know.program == "php-fpm" else []
    for x, y, version in branches:
        out.append((name.replace("X.Y", f"{x}.{y}").replace("XY", f"{x}{y}"), f"{version}-1" + (".el7" if scheme == "rpm" else "+forge")))
    return out


def _parts(row: dict[str, Any], rows: list[dict[str, Any]], know: Knowledge) -> Iterator[Probe]:
    scheme, os_, manager = row["ecosystem"], _os(row, rows), MANAGER[row["ecosystem"]]
    lower, main = _last_without(scheme, row["fixed"]) or right_below(scheme, row["fixed"]), know.holds(row)[0]
    if has_it_upstream(know, lower):
        return
    source = source_of(row, main)
    if manager != "dpkg":
        # Alpine and Red Hat have several packages with the program too, for example one for each way to log in.
        for name in know.holds(row)[1:3]:
            yield Probe("flaw-in-another-package", "carrier old and rest fixed", row["distro"], os_, _packages(row, row["fixed"], know, names=[main]) | {name: package(lower, manager, source)}, "exposed",
                        f"{name} holds the program as well.")
    if manager == "dpkg":
        for name in know.companions:
            if name == main:
                continue
            why = f"The flawed code is in {name}."
            yield Probe("flaw-in-another-package", "library old and program fixed", row["distro"], os_, _packages(row, row["fixed"], know, names=[main]) | {name: package(lower, manager, source)}, "exposed", why)
        for name in know.holds(row)[1:3]:
            yield Probe("flaw-in-another-package", "carrier old and rest fixed", row["distro"], os_, _packages(row, row["fixed"], know, names=[main]) | {name: package(lower, manager, source)}, "exposed",
                        f"The row names {name} as a package with the flaw.")
        for name in know.siblings:
            yield Probe("leftover-of-a-package", "removed with files kept", row["distro"], os_, {"base-files": package("12.4", "dpkg", "base-files")}, "absent", "The package was removed. Its files in /etc are still there.")
            yield Probe("leftover-of-a-package", "only a sibling", row["distro"], os_, {name: package(lower, manager, source)}, "absent", f"{name} does not hold the program.")


def _kernels(own: list[dict[str, Any]]) -> Iterator[Probe]:
    for row in own:
        if row["ecosystem"] != "deb":
            continue
        for step, version in (("vendor kernel", "6.8.12-4"), ("mainline build", "6.9.1-060901")):
            name = "linux-image-6.8.12-4-pve" if "vendor" in step else "linux-image-unsigned-6.9.1-060901-generic"
            source = "proxmox-kernel-6.8" if "vendor" in step else name
            yield Probe("foreign-kernel", step, row["distro"], row["release"], {name: package(version, "dpkg", source)}, "exposed", "No row speaks for this builder, and nobody says that the fix is in.")
        if row["package_kind"] != "source" or row["package"] not in KERNELS:
            continue

        def runs(version: str) -> dict[str, Any]:
            return {f"linux-image-{'.'.join(re.findall('[0-9]+', version.rpartition(':')[2])[:2])}.0-1-amd64": package(version, "dpkg", row["package"])}

        lower = _last_without("deb", row["fixed"]) or right_below("deb", row["fixed"])
        yield Probe("raised-epoch", "epoch where the release has none", row["distro"], row["release"], runs(raise_epoch(lower)), "exposed", "The same affected version with a higher epoch.")
        for other in own:
            if other["distro"] != row["distro"] or other["package"] != row["package"] or other["release"] == row["release"]:
                continue
            version = _last_without("deb", other["fixed"]) or right_below("deb", other["fixed"])
            if (_cmp("deb", version, row["fixed"]) or 0) <= 0:
                continue
            why = f"It is right below {other['fixed']}, the fix of {row['distro']} {other['release']}."
            yield Probe("build-of-another-release", "next release", row["distro"], row["release"], runs(version), "exposed", why)
            if row["distro"] == "debian" and row["release"].isdigit():
                yield Probe("build-of-another-stream", "vendor repository", "debian", row["release"], runs(f"{version}~bpo{row['release']}+1"), "exposed", f"The kernel of the next release for this one. {why}")
