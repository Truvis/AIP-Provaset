"""Second ranges: rows for builds of other releases that a row would call clean.

A row says "fixed from version F on" for the builds of one release, or that the
release never had the flaw. A machine can hold a build of another release: an
upgrade left it behind, or somebody took it from a newer one. Such a build
mostly sorts above F, with or without the fix, and an older release that never
had the flaw calls it clean.

The scanner answers most of these cases itself (docs/SPEC.md section 5.2). It
cannot where a row says "never affected", because nothing in a version like
1:9.4p1-1 speaks against that. So this module puts every version that the
distribution ever published on every release with a row, asks who lacks the fix,
and adds a range wherever such a build would be called clean:

    introduced   the lowest published version that is concerned
    fixed        the first version from which on every build has the fix: the one
                 of the line that the distribution develops on, or the highest
                 bound of a release. When nobody has one the range stays open

Who lacks the fix is worked out from the rows themselves: a build below the
bound of the release it was made for, and a build of no release (unstable,
experimental) below the bound of the development line. That is a table and no
knowledge about each build. A build of experimental that sorts above the fix and
lacks it is not found (glibc 2.38-1 was one).

The scanner is the judge when there is one. Without it only the rows that say
"never affected" get a range, by the rule alone.

Red Hat publishes no list of old versions. For the builds between two of its
minor releases the change logs of CentOS Stream say where the fix came
(_between_minor_releases). Nothing is known about builds of Alpine.
"""

from __future__ import annotations

import copy
import functools
import json
import re
import tempfile
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ... import versions
from ...feeds.debian import OLDER_NAME
from ...util import write_json
from .. import library, stream, upstream
from .published import Builds, Lists

DISTROS = ("debian", "ubuntu")
CLEAN = ("not_affected", "not_applicable")
MAX_PACKAGES = 6  # rows for each release. A source with more binaries that carry the flaw needs a person

Key = tuple[str, str]  # source package, version


@dataclass
class Found:
    """The new rows, and what a person should know about them."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    asked: int = 0
    called_clean: int = 0
    still_clean: list[str] = field(default_factory=list)


@functools.lru_cache(None)
def _less(a: str, b: str) -> bool:
    return versions.compare(versions.DEB, a, b) < 0


def _lowest(of: list[str]) -> str:
    return versions.lowest(versions.DEB, of)


def _highest(of: list[str]) -> str:
    return versions.highest(versions.DEB, of)


def without_backport(version: str) -> str:
    """A backport is the build of the release it was taken from, with a mark that sorts it below."""
    return re.sub(r"~bpo[0-9]+.*$", "", version)


class _Distro:
    """The rows and the published builds of one distribution."""

    def __init__(self, name: str, rows: list[dict[str, Any]], builds: dict[Key, set[str]], line: str | None, more: list[dict[str, Any]] = ()) -> None:  # type: ignore[assignment]
        self.name, self.builds = name, builds
        self.more = list(more)  # the rows of other source packages with the flaw. Their releases can hold a build of this one too
        self.rows = [r for r in rows if r["ecosystem"] == "deb" and r["distro"] == name]
        self.line = self._line(line)

    def of(self, release: str, source: str, source_of: dict[str, str]) -> list[dict[str, Any]]:
        return [r for r in self.rows if r["release"] == release and source_of.get(r["package"], r["package"]) == source]

    def _line(self, given: str | None) -> str | None:
        """The version from which on every later build has the fix.

        The bound of the development line, but never below that of a release:
        a build between the two is one of a release that still lacked it. A
        bound that is an update of a release (ubuntu0.22.04.1, deb12u3) closes
        nothing for later ones, so it counts only when it is the highest.

        The bounds of Debian 9 to 11 do not count when the line is known. An
        update of an old release takes a newer version of the project with it
        (Apache 2.4.51-1~deb11u1 for a flaw that 2.4.49-1 had repaired), and its
        own builds are judged by its own row.
        """
        bounds = [r["fixed"] for r in self.rows if r["status"] == "fixed" and not (given and (r.get("source") or {}).get("name") == OLDER_NAME)]
        known = [v for v in [given, *bounds] if v]
        return _highest(known) if known else None


def second_ranges(rows: list[dict[str, Any]], published: Lists, *, packages: list[str] | None = None, source_of: dict[str, str] | None = None,
                  sources: dict[str, list[str]] | None = None, line: dict[str, str] | None = None, scanner: Any = None, cve: str | None = None, project: str | None = None) -> Found:
    """Rows to add for one flaw.

    packages    the binary packages that carry the flaw. Without them those of the rows
    source_of   source package of a row that names a binary one
    sources     more source packages by distribution, such as an older name of the same software
    line        by distribution, or by "distribution/source package", the fixed version of the line it develops on
    scanner     has ask(path of a detection, facts documents) -> verdicts
    cve         the flaw, to find its fix in the change logs of CentOS Stream
    project     the version with which the project ended the flaw, for a change log that does not name it (upstream.the_fixed_one)
    """
    out = Found()
    source_of, line = source_of or {}, line or {}
    plain = [copy.deepcopy(r) for r in rows if not is_second(r)]
    for distro in DISTROS:
        mine = [r for r in plain if r["ecosystem"] == "deb" and r["distro"] == distro]
        if not mine:
            continue
        names = list(dict.fromkeys(source_of.get(r["package"], r["package"]) for r in mine))
        if any(library.is_kernel("deb", name) for name in names):
            # The scanner knows the series of every release and asks the rows of the release that has it (docs/SPEC.md section 5).
            out.notes.append(f"{distro}: the flaw is in the kernel. No list of published versions was asked, because the scanner tells builds of other releases by their series.")
            continue
        older = [n for n in (sources or {}).get(distro, []) if n not in names]
        # Each source package is a line of its own: tomcat9 says nothing about tomcat10. Only an older name of the same software joins the first.
        groups = [[*names, *older]] if older or len(names) == 1 else [[name] for name in names]
        for group in groups:
            builds: dict[Key, set[str]] = {}
            for name in group:
                found = published.builds(distro, name)
                if not found:
                    out.notes.append(f"No list of published versions for {name} in {distro}.")
                for home, version in found:
                    if versions.usable(versions.DEB, version):
                        builds.setdefault((name, version), set()).add(home)
            own = [r for r in mine if source_of.get(r["package"], r["package"]) in group]
            known = [v for v in (line.get(f"{distro}/{group[0]}"), line.get(f"debian/{group[0]}")) if v]
            if not known and len(groups) == 1:
                known = [v for v in (line.get(distro), line.get("debian") if distro == "ubuntu" else None) if v]
            if builds:
                _for_distro(_Distro(distro, own, builds, known[0] if known else None, more=[r for r in mine if r not in own]), plain,
                            upstream.of_source(packages, group[0]) if packages and len(groups) > 1 else packages, source_of, scanner, out)
    if cve and hasattr(published, "stream"):
        _between_minor_releases(plain, published, cve, out, project)
    return out


def widen(detection: dict[str, Any], published: Any) -> tuple[dict[str, Any], list[str]]:
    """A check that exists, with the rows for builds between two minor releases of Red Hat and a test for the ends of each range.
    Rows that were made here before are replaced. Everything else stays as it is."""
    out, found = copy.deepcopy(detection), Found()
    rows = out["applicability"]["rows"]
    kept = [r for r in rows if not (is_second(r) and r["source"]["name"] == STREAM)]
    _between_minor_releases(kept, published, detection["id"], found)
    out["applicability"]["rows"] = _placed(kept, found.rows)
    pattern = next(t["facts"] for t in out["tests"] if t["expect"]["verdict"] == "exposed")
    out["tests"] = [t for t in out["tests"] if not t["name"].startswith("between two minor releases")]
    ends: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in found.rows:
        ends.setdefault((row["package"], row["release"]), []).append(row)
    for row in [r for some in ends.values() for r in {some[0]["id"]: some[0], some[-1]["id"]: some[-1]}.values()]:
        name = (row.get("binaries") or [row["package"]])[0]
        for version in (row["introduced"],):
            facts = copy.deepcopy(pattern) | {"os": {"id": "rhel", "version_id": row["release"], "family": "rhel"}, "product": {}}
            facts["pkg"] = {name: {"version": version if ":" in version else f"0:{version}", "manager": "rpm", "arch": "x86_64", "source": row["package"], "vendor": "Red Hat, Inc."}}
            if len(out["tests"]) >= 64:
                found.notes.append(f"The check has 64 tests already, so {version} has none.")
                continue
            out["tests"].append({"name": f"between two minor releases, {version}", "facts": facts, "expect": {"verdict": "exposed"}})
    return out, found.notes


def inserted(raw: str, old: dict[str, Any], new: dict[str, Any]) -> str:
    """The text of a check with the new rows and tests, and every other line as it was. The files are written by several hands
    and in more than one style."""
    def block(entries: list[dict[str, Any]]) -> str:
        return "".join(",\n" + textwrap.indent(json.dumps(entry, indent=2, ensure_ascii=False), "      " if "ecosystem" in entry else "    ") for entry in entries)

    known, out = {r["id"] for r in old["applicability"]["rows"]}, raw
    rows = new["applicability"]["rows"]
    anchor = None
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if row["id"] in known:
            anchor = row["id"]
        else:
            groups.setdefault(anchor or "", []).append(row)
    for name, added in groups.items():
        start = out.index(f'"id": "{name}"', out.index('"rows"'))
        end = out.index("\n      }", start) + len("\n      }")
        out = out[:end] + block(added) + out[end:]
    more = new["tests"][len(old["tests"]):]
    if more:
        end = out.rindex("\n    }", 0, out.rindex("\n  ]")) + len("\n    }")
        out = out[:end] + block(more) + out[end:]
    return out if json.loads(out) == new else json.dumps(new, indent=2, ensure_ascii=False) + "\n"


STREAM = "centos-stream"
MAX_BUILDS = 150  # rows for single builds of one package on one release. For more of them a person has to choose


def _between_minor_releases(rows: list[dict[str, Any]], published: Any, cve: str, out: Found, project: str | None = None) -> None:
    """Rows for the builds of CentOS Stream that sort above the repaired build of a release of Red Hat and lack the fix.

    Each build gets a row of its own, from itself to right behind it, and never
    one range over all of them: the repaired builds of the next minor release are
    made from one of them (2.34-83.el9_3.7 from 2.34-83.el9) and sort below the
    last one (2.34-83.5.el9). One range called every repaired RHEL 9.3 open.
    """
    for row in [r for r in rows if stream.has_one(r)]:
        major, package = row["release"], row["package"]
        builds = published.stream(package, major)
        if not builds:
            out.notes.append(f"rhel {major}: CentOS Stream has no change log of {package}, so builds between two minor releases were not looked at.")
            continue
        found = stream.gap(builds, cve, row["fixed"], major, project)
        if not found.named:
            epoch = row["fixed"].partition(":")[0] + ":" if ":" in row["fixed"] else ""
            above = [b.version for b in builds if versions.usable(versions.RPM, f"{epoch}{b.version}.el{major}") and versions.compare(versions.RPM, f"{epoch}{b.version}.el{major}", row["fixed"]) > 0]
            if above:
                out.notes.append(f"rhel {major}: the change log of CentOS Stream does not name the flaw. {len(above)} builds of {package} sort above {row['fixed']}, from {above[-1]} on. Whether each has the fix is a question for a person.")
            continue
        if not found.lacking:
            continue
        if len(found.lacking) > MAX_BUILDS:
            out.notes.append(f"rhel {major}: {len(found.lacking)} builds of {package} sort above {row['fixed']} and lack the fix, from {found.lacking[0]} to {found.lacking[-1]}. That is more than a check can name one by one, so it has no row for them.")
            continue
        spans = [(v, stream.behind(v)) for v in found.lacking]
        taken = {r["id"] for r in [*rows, *out.rows]}
        for start, end in spans:
            free = next(name for n in range(1, 999) if (name := f"{row['id']}"[:49] + "-other-build" + (f"-{n}" if n > 1 else "")) not in taken)
            taken.add(free)
            out.rows.append(row | {"id": free, "introduced": start, "fixed": end,
                                   "source": {"name": STREAM, "url": stream.address(package, major), "licence": "unstated"}})
        out.notes.append(f"rhel {major}: {len(found.lacking)} builds of {package} sort above {row['fixed']} and lack the fix, from {found.lacking[0]} to {found.lacking[-1]}. "
                         f"CentOS Stream has it from {found.first} on" + (f", the first build of version {found.project} of the project or a later one." if found.project else "."))


MARK = re.compile(r"-other-build(-[0-9]+)?$")
MAX_RANGES = 5  # for one package on one release. More of them, and one range from the first to the last is used


def is_second(row: dict[str, Any]) -> bool:
    """Whether a row was made here."""
    return bool(MARK.search(row["id"]))


# The fixed version is an update of a release that was out, not a version of the line that later ones come from.
UPDATE = re.compile(r"[+~]deb[0-9]+u[0-9]|ubuntu[0-9]+\.[0-9]")


def lacks_the_fix(d: _Distro, source: str, version: str, homes: set[str], source_of: dict[str, str], never_had: str | None) -> bool | None:
    """Whether a published build has the flaw. None when no row and no bound says so."""
    base = without_backport(version)
    seen = False
    for home in homes - {""}:
        for row in d.of(home, source, source_of):
            seen = True
            if row["status"] == "not_affected" or row["introduced"] and _less(base, row["introduced"]) or row["fixed"] and not _less(base, row["fixed"]):
                return False
    if seen:
        return True
    if never_had and not _less(never_had, base):
        return False  # as old as what the releases had that never got the flaw
    return None if d.line is None else _less(base, d.line)


def _never_had(d: _Distro, source: str, source_of: dict[str, str]) -> str | None:
    """The highest build of the releases that never had the flaw and are older than all that have it."""
    own: dict[str, list[str]] = {}
    for (name, version), homes in d.builds.items():
        if name == source:
            for home in homes:
                own.setdefault(home, []).append(version)
    clean, affected = [], []
    for home, of in own.items():
        rows = d.of(home, source, source_of)
        if rows:
            (clean if all(r["status"] == "not_affected" for r in rows) else affected).append((_lowest(of), _highest(of)))
    first = _lowest([low for low, _ in affected]) if affected else None
    older = [high for low, high in clean if first is None or _less(low, first)]
    return _highest(older) if older and first else None


def _for_distro(d: _Distro, rows: list[dict[str, Any]], packages: list[str] | None, source_of: dict[str, str], scanner: Any, out: Found) -> None:
    sources = list(dict.fromkeys(name for name, _ in d.builds))
    before = {source: _never_had(d, source, source_of) for source in sources}
    lacking = {key: homes for key, homes in d.builds.items() if lacks_the_fix(d, key[0], key[1], homes, source_of, before[key[0]])}
    releases = list(dict.fromkeys(r["release"] for r in [*d.rows, *d.more]))
    carriers = _carriers(d, packages)
    pairs = [(release, key) for release in releases for key, homes in lacking.items() if release not in homes]
    wrong = _called_clean(d, rows, pairs, carriers, source_of, scanner)
    out.asked += len(pairs)
    out.called_clean += len(wrong)
    added = []
    for release in releases:
        here = [key for r, key in wrong if r == release]
        if here:
            added += _range(d, release, here, before, carriers, source_of, out)
    if d.line and UPDATE.search(d.line):
        # An update of one release says nothing about the versions that the next ones came out with.
        beyond = sorted({v for (name, v), homes in d.builds.items() if not _less(v, d.line) and not any(d.of(h, name, source_of) for h in homes)})
        if beyond:
            out.notes.append(f"{d.name}: nobody says from which version on every new build has the fix. These are above the last known one: "
                             f"{', '.join(beyond[:4])}{f' and {len(beyond) - 4} more' if len(beyond) > 4 else ''}. A person has to look them up.")
    if added and scanner is not None:
        left = _called_clean(d, _placed(rows, added), wrong, carriers, source_of, scanner)
        out.still_clean += [f"{d.name} {release}: {source} {version}" for release, (source, version) in left]
    out.rows += added


def _carriers(d: _Distro, packages: list[str] | None) -> list[str]:
    """The binary packages that a machine of the test has and that get a row."""
    named = list(dict.fromkeys(b for r in d.rows for b in (r.get("binaries") or ([r["package"]] if r["package_kind"] == "binary" else []))))
    if packages:
        return [p for p in packages if p in named] or packages if named else packages
    return named or list(dict.fromkeys(r["package"] for r in d.rows))


def _called_clean(d: _Distro, rows: list[dict[str, Any]], pairs: list[tuple[str, Key]], carriers: list[str], source_of: dict[str, str], scanner: Any) -> list[tuple[str, Key]]:
    """The builds without the fix that a release calls clean, by the scanner or by the plain reading of a "never affected" row."""
    if scanner is None:
        return [(release, key) for release, key in pairs
                if any(r["status"] == "not_affected" for r in d.of(release, key[0], source_of))]
    if not pairs:
        return []
    documents = [facts(d.name, release, key, carriers) for release, key in pairs]
    with tempfile.TemporaryDirectory(prefix="provaforge-rows-") as directory:
        path = Path(directory) / "CVE-2099-0001.json"
        write_json(path, _version_only(rows))
        answers = scanner.ask(path, documents)
    return [pair for pair, answer in zip(pairs, answers) if answer in CLEAN]


def facts(distro: str, release: str, key: Key, carriers: list[str]) -> dict[str, Any]:
    source, version = key
    return {"os": {"id": distro, "version_id": release, "family": "debian"}, "product": {}, "unknown": [],
            "pkg": {name: {"version": version, "source": source, "manager": "dpkg", "arch": "amd64"} for name in carriers}}


def _version_only(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """A check that has nothing but these rows, for asking the scanner about versions."""
    link = "https://example.org/"
    products = sorted({r["package"] for r in rows if r["ecosystem"] == "product"})
    return {
        "schema_version": "1.0", "id": "CVE-2099-0001", "aliases": [], "title": "Rows only", "summary": "Rows only.", "severity": {"label": "none"},
        "references": [{"url": link, "kind": "vendor"}], "applicability": {"rows": rows}, "requires": [{"fact": "product", "name": p} for p in products],
        "exposure": None, "mitigations": [], "validation": {"tier": "T2", "may_lower": False}, "provenance": {"authored_by": "pipeline", "sources": []},
        "tests": [{"name": "nothing there", "facts": {"pkg": {}}, "expect": {"verdict": "not_applicable"}}],
    }


def _range(d: _Distro, release: str, wrong: list[Key], before: dict[str, str | None], carriers: list[str], source_of: dict[str, str], out: Found) -> list[dict[str, Any]]:
    """The rows for one release: from the lowest build that is called clean to the version from which on all are fixed."""
    low = _lowest([without_backport(version) for _, version in wrong])
    top = _highest([without_backport(version) for _, version in wrong])
    main = next((r for r in d.rows if r["release"] == release), d.rows[0])
    for source in {source for source, _ in wrong}:
        # Whatever came after the last build of the releases that never had the flaw may have it, also when no list shows it.
        if before[source]:
            later = [v for (name, v), _ in d.builds.items() if name == source and _less(before[source], v)]  # type: ignore[arg-type]
            if later and _less(_lowest(later), low) and any(r["status"] == "not_affected" for r in d.of(release, source, source_of)):
                low = without_backport(_lowest(later))
    high = d.line if d.line and _less(top, d.line) else None
    own = sorted({v for (source, v), homes in d.builds.items() if release in homes and source in {s for s, _ in wrong}}, key=functools.cmp_to_key(lambda a, b: versions.compare(versions.DEB, a, b)))
    inside = [v for v in own if not _less(v, low) and (high is None or _less(v, high))]
    same_names = [r for r in d.of(release, wrong[0][0], source_of) if r["status"] != "not_affected"]
    if inside and not same_names:
        out.notes.append(f"{d.name} {release}: no range was added, because {inside[0]} was made for this release and lies in it. A person has to write it.")
        return []
    if inside and high and same_names:
        # The release has the flaw itself. Its own builds from the fix on are clean, so the range begins behind them.
        clean = [v for v in inside if same_names[0]["fixed"] and not _less(v, same_names[0]["fixed"])]
        if clean:
            behind = [without_backport(v) for _, v in wrong if _less(clean[-1], v)]
            if not behind:
                out.notes.append(f"{d.name} {release}: {', '.join(v for _, v in wrong[:3])} lack the fix and sort between builds of this release. No range can hold them.")
                return []
            low = _lowest(behind)
    parts = _parts(d, release, low, high, before, source_of)
    if len(carriers) > MAX_PACKAGES:
        out.notes.append(f"{d.name} {release}: {len(carriers)} packages carry the flaw and only the first {MAX_PACKAGES} got a range.")
    rows = []
    for package in carriers[:MAX_PACKAGES]:
        for number, (start, end) in enumerate(parts, start=1):
            until = next((r for r in d.rows if r["fixed"] == end), None) or main
            rows.append({
                "id": _id(d.name, release, package, len(carriers) + len(d.more), number), "ecosystem": "deb", "distro": d.name, "release": release, "package": package,
                "package_kind": "binary", "introduced": start, "fixed": end, "status": "fixed" if end else "unfixed", "source": copy.deepcopy(until["source"]),
            })
    out.notes.append(f"{d.name} {release}: {len(wrong)} published builds without the fix were called clean, from {_lowest([v for _, v in wrong])} to {_highest([v for _, v in wrong])}. "
                     f"{'New range' if len(parts) == 1 else f'{len(parts)} new ranges'}: {_words(parts)}.")
    return rows


def _words(parts: list[tuple[str, str | None]]) -> str:
    return ", ".join(f"{start} to {end or 'no end'}" for start, end in parts)


def _parts(d: _Distro, release: str, low: str, high: str | None, before: dict[str, str | None], source_of: dict[str, str]) -> list[tuple[str, str | None]]:
    """One range, without the repaired builds of the other releases that lie in it.

    The builds of a newer release from its fix on are left out, up to the next
    version that anybody published. When a build without the fix sorts between
    them, the gap ends there: a repaired build that is called affected is seen
    and checked, a flawed one that is called clean is not.
    """
    published = {without_backport(version): (source, homes) for (source, version), homes in d.builds.items()}
    gaps = []
    for row in d.rows:
        bound = row["fixed"]
        if row["release"] == release or row["status"] != "fixed" or not _less(low, bound) or high is not None and not _less(bound, high):
            continue
        own = [v for v, (_, homes) in published.items() if row["release"] in homes and not _less(v, bound)]
        last = _highest([*own, bound])
        behind = [v for v in published if _less(last, v)]
        flawed = [v for v, (source, homes) in published.items() if not _less(v, bound) and _less(v, last) and lacks_the_fix(d, source, v, homes, source_of, before.get(source))]
        gaps.append((bound, _lowest(flawed) if flawed else _lowest(behind) if behind else None))
    gaps.sort(key=functools.cmp_to_key(lambda a, b: versions.compare(versions.DEB, a[0], b[0])))
    parts: list[tuple[str, str | None]] = []
    start: str | None = low
    for bound, after in gaps:
        if start is None:
            break
        if _less(start, bound):
            parts.append((start, bound))
            start = after
        elif after is None or _less(start, after):
            start = after
    if start is not None and (high is None or _less(start, high)):
        parts.append((start, high))

    def holds_one(part: tuple[str, str | None]) -> bool:
        return any(not _less(v, part[0]) and (part[1] is None or _less(v, part[1])) and lacks_the_fix(d, source, v, homes, source_of, before.get(source))
                   for v, (source, homes) in published.items())

    parts = [part for part in parts if holds_one(part)]
    return parts if 0 < len(parts) <= MAX_RANGES else [(low, high)]


def _id(distro: str, release: str, package: str, count: int, number: int) -> str:
    tail = f"-{package}" if count > 1 else ""
    return f"{distro}-{release}{tail}"[:49] + "-other-build" + (f"-{number}" if number > 1 else "")


def _placed(rows: list[dict[str, Any]], added: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The new rows behind the last one of their release. Among rows for one package the first match decides, so the old ones keep their place."""
    out = list(rows)
    for row in added:
        at = max((i for i, r in enumerate(out) if r["distro"] == row["distro"] and r["release"] == row["release"]), default=len(out) - 1)
        out.insert(at + 1, row)
    return out


def add(rows: list[dict[str, Any]], found: Found) -> list[dict[str, Any]]:
    """The rows of a flaw with its second ranges. Ranges that were made before are replaced."""
    return _placed([r for r in rows if not is_second(r)], found.rows)
