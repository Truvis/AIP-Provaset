"""The states about packages on a machine: the fix is installed, the program is gone, a sibling is left, an old process
runs after the update.

A fixed build is a real one wherever a fixture has it (recipes.yaml, "fixed").
Where none has, the entry in the package database is changed by hand, and the
result says so: the scanner and the vendor both go by that entry. An rpm
database cannot be changed by hand, so there a state without a fixture stays
unproven. An old process is the program of the affected image, started from the
place of the fixed one. What counts as fixed is read from the rows, never from
the scanner.
"""

from __future__ import annotations

import shlex
from dataclasses import replace
from typing import Any

from ...versions import VersionError, compare
from .attacks import Case
from .kits import Kit
from .machine import own_rows

STATES = ("fixed-package", "package-removed", "sibling-package-only", "old-process-of-a-listed-server", "fixed-package-old-process")

# Shell that prints "name<TAB>version<TAB>source package" for everything that is installed.
LIST = {
    "dpkg": r"""dpkg-query -W -f '${Status}\t${Package}\t${Version}\t${source:Package}\n' 2>/dev/null | sed -n 's/^install ok installed\t//p'""",
    "rpm": r"""rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n' | sed -E 's/-[^-]+-[^-]+\.src\.rpm$//'""",
    "apk": r"""awk -F: 'function out() { if (p != "") print p "\t" v "\t" o; p = "" } /^P:/ { p = $2 } /^V:/ { v = $2 } /^o:/ { o = $2 } /^$/ { out() } END { out() }' /lib/apk/db/installed""",
}
REMOVE = {
    "dpkg": "for p in $gone; do rm -f /var/lib/dpkg/info/$p.prerm /var/lib/dpkg/info/$p.postrm; done; dpkg --purge --force-all $gone",
    "rpm": "rpm -e --nodeps --noscripts $gone",
    "apk": "apk del --no-network -r $gone",
}
DATABASE = {"dpkg": ("/var/lib/dpkg/status", "Package: ", "Version: ", "Source: "), "apk": ("/lib/apk/db/installed", "P:", "V:", "o:")}


def of_branch(rows: list[dict[str, Any]], release: str, version: str) -> list[dict[str, Any]]:
    """The rows as a machine with this build sees them. A maker with several branches has one range for each, 7.0 to 7.0.28
    and 8.0 to 8.0.17, and only the range of the own branch says which build is the next one with the fix."""
    distro, number = release.split(" ")
    out = []
    for row in rows:
        if row["distro"] != distro or row["release"] != number or row["status"] != "fixed" or row["introduced"] is None or row["id"] == f"{distro}-{number}":
            out.append(row)
        elif compare(row["ecosystem"], version, row["introduced"]) >= 0 and compare(row["ecosystem"], version, row["fixed"]) < 0:
            out.append(row | {"introduced": None})
    return out


def names_of(kit: Kit, rows: list[dict[str, Any]], carriers: list[str]) -> tuple[str, ...]:
    """The packages that hold the flawed code on this release, by the form and by the rows."""
    named = [n for row in rows_of(kit, rows) for n in (row.get("binaries") or ([row["package"]] if row["package_kind"] == "binary" else []))]
    return tuple(dict.fromkeys([*carriers, *named]))


def rows_of(kit: Kit, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    distro, release = kit.release.split(" ")
    return [r for r in own_rows(rows) if r["ecosystem"] == kit.scheme and r["distro"] == distro and (release == r["release"] or release.startswith(f"{r['release']}."))]


def versions(kit: Kit, rows: list[dict[str, Any]], carriers: list[str]) -> dict[str, str]:
    """What the machines with two builds have to know: the fixed version of this release, the packages and their source."""
    own = rows_of(kit, rows)
    if not own:
        return {}
    source = next((r["package"] for r in own if r["package_kind"] == "source"), "")
    return {"fixed": own[0]["fixed"], "names": " ".join(names_of(kit, rows, carriers)), "source": source or own[0]["package"]}


def parse(shown: str) -> dict[str, tuple[str, str]]:
    return {p[0]: (p[1], p[2]) for line in shown.splitlines() if len(p := line.strip().split("\t")) == 3}


def not_fixed(kit: Kit, rows: list[dict[str, Any]], names: tuple[str, ...], shown: str, version: str) -> str | None:
    """Why this machine does not have the fix, by the row of its release, else by the rows of the project. None: it has it."""
    installed, decided = parse(shown), False
    for name, (built, source) in installed.items():
        for row in rows_of(kit, rows):
            if row["package"] != (source if row["package_kind"] == "source" else name) or name not in (row.get("binaries") or names):
                continue
            decided = True
            if compare(kit.scheme, built, row["fixed"]) < 0:
                return f"{name} {built} is older than {row['fixed']}"
    if decided:
        return None
    projects = [r for r in rows if r["ecosystem"] == "product" and r["status"] == "fixed"]
    if not projects or version == "0":
        return "no row says which build of the installed packages has the fix"
    for row in projects:
        try:
            if (row["introduced"] is None or compare(kit.scheme, version, row["introduced"]) >= 0) and compare(kit.scheme, version, row["fixed"]) < 0:
                return f"{kit.program} {version} is older than {row['fixed']}"
        except VersionError:
            return f"{version} cannot be compared"
    return None


def affected(kit: Kit, rows: list[dict[str, Any]], names: tuple[str, ...], shown: str, version: str) -> bool:
    """Whether the rows call the build of this image affected. Only then an attack on it says anything about the check."""
    installed, decided = parse(shown), False
    for name, (built, source) in installed.items():
        for row in rows_of(kit, rows):
            if row["package"] == (source if row["package_kind"] == "source" else name) and name in (row.get("binaries") or names):
                decided = True
                if compare(kit.scheme, built, row["fixed"]) < 0 and (row["introduced"] is None or compare(kit.scheme, built, row["introduced"]) >= 0):
                    return True
    for row in [r for r in rows if r["ecosystem"] == "product" and r["status"] == "fixed" and version != "0" and not decided]:
        if (row["introduced"] is None or compare(kit.scheme, version, row["introduced"]) >= 0) and compare(kit.scheme, version, row["fixed"]) < 0:
            return True
    return False


def still(kit: Kit, image: str) -> Kit:
    """The kit on an image where nothing runs."""
    return replace(kit, image=image, init="none", start="true", stop="true", docker=["--entrypoint", "sleep"])


def _entry(kit: Kit, names: tuple[str, ...], source: str, version: str) -> str:
    """Changes the version of these packages in the database, and nothing else."""
    path, name, wanted, origin = DATABASE[kit.manager]
    return (f"awk -v v={shlex.quote(version)} -v names={shlex.quote(' ' + ' '.join(names) + ' ')} -v src={shlex.quote(source)} 'BEGIN {{ RS = \"\"; ORS = \"\\n\\n\" }}\n"
            f"{{ n = split($0, l, \"\\n\"); hit = 0; for (i = 1; i <= n; i++) {{ if (index(l[i], \"{name}\") == 1 && index(names, \" \" substr(l[i], {len(name) + 1}) \" \")) hit = 1\n"
            f"    if (index(l[i], \"{origin}\") == 1) {{ split(substr(l[i], {len(origin) + 1}), s, \" \"); if (s[1] == src) hit = 1 }} }}\n"
            f"  t = \"\"; for (i = 1; i <= n; i++) {{ if (hit && index(l[i], \"{wanted}\") == 1) l[i] = \"{wanted}\" v; t = t (i > 1 ? \"\\n\" : \"\") l[i] }}; print t }}' {path} > /tmp/forge-db && cat /tmp/forge-db > {path}\n")


def _sibling(kit: Kit, source: str) -> str:
    """An entry for a package of the same source without the program, written by hand."""
    path = DATABASE[kit.manager][0]
    if kit.manager == "dpkg":
        return f"printf '\\nPackage: {source}-doc\\nStatus: install ok installed\\nMaintainer: lab\\nArchitecture: all\\nSource: {source}\\nVersion: %s\\nDescription: written by hand\\n' \"$was\" >> {path}\n"
    return f"printf 'P:{source}-doc\\nV:%s\\nA:x86_64\\nT:written by hand\\no:{source}\\n\\n' \"$was\" >> {path}\n"


def machines(kit: Kit, state: str, rows: list[dict[str, Any]], carriers: list[str]) -> list[tuple[Kit, str, Case]]:
    """(kit, what is not the real thing, case) for every way to build the state, the most real one first."""
    names, own = names_of(kit, rows, carriers), rows_of(kit, rows)
    listed, mine = LIST[kit.manager], " " + " ".join(names) + " "
    source = next((r["package"] for r in own if r["package_kind"] == "source"), names[0] if names else "")
    opened = kit.write(kit.main, kit.open_text())
    of_source = f"{listed} | awk -F'\\t' -v names={shlex.quote(mine)} -v src=\"$src\" 'index(names, \" \" $1 \" \") || index(src, \" \" $3 \" \")'"
    sources = f"src=\" $({listed} | awk -F'\\t' -v names={shlex.quote(mine)} 'index(names, \" \" $1 \" \") {{ print $3 }}' | sort -u | tr '\\n' ' ') {source} \"\n"
    out: list[tuple[Kit, str, Case]] = []

    def fixed(shown: str, version: str) -> str | None:
        return not_fixed(kit, rows, names, shown, version)

    if state == "fixed-package":
        said = {"truth": "not_affected", "truth_by": "The version that the package manager shows, against the row of this release."}
        for image in kit.fixed:
            out.append((still(kit, image), "", Case("state", state, f"{image} has a fixed build and the open settings", opened + kit.fixed_prepare + "\n", sources + of_source, holds=fixed, **said)))
        if kit.manager in DATABASE and own:
            edit = _entry(kit, names, source, own[0]["fixed"])
            out.append((still(kit, kit.image), "The entry of the package names the fixed version, and the program is still the old one.",
                        Case("state", state, f"The entry of the package names {own[0]['fixed']}, and the settings are open", opened + edit, sources + of_source, holds=fixed, **said)))
    elif state in ("package-removed", "sibling-package-only"):
        alone = state == "sibling-package-only"
        gone = f"gone=$({listed} | awk -F'\\t' -v names={shlex.quote(mine)} 'index(names, \" \" $1 \" \") {{ print $1 }}')\n" if alone else f"gone=$({of_source} | cut -f1)\n"
        was = f"was=$({listed} | awk -F'\\t' -v names={shlex.quote(mine)} 'index(names, \" \" $1 \" \") {{ print $2; exit }}')\n"

        def left(shown: str, _: str) -> str | None:
            installed = parse(shown)
            bad = sorted(set(installed) & set(names))
            if bad:
                return f"{', '.join(bad)} could not be removed"
            return None if bool(installed) == alone else "no other package of the source is left" if alone else f"{', '.join(sorted(installed))} is left"

        look = f"src=' {source} '\n" + of_source
        for hand in (False, True) if alone and kit.manager in DATABASE else (False,):
            make = sources + was + gone + REMOVE[kit.manager] + "\n" + (_sibling(kit, source) if hand else "")
            out.append((still(kit, kit.image), "The entry of the other package is written by hand." if hand else "", Case(
                "state", state, "The packages with the program are removed" + (", another one of the source stays" if alone else ""), make, look, f"! test -e {kit.binary}", holds=left, truth="absent",
                truth_by="The package manager and the missing program file.")))
    elif kit.runs:
        swapped = f"cat {{0}} > {kit.binary}.forge && chmod 755 {kit.binary}.forge && mv {kit.binary}.forge {kit.binary}\n"
        started = kit.by_hand + "\nsleep 1\ntouch /tmp/forge-started\nsleep 3.5\n"
        # More than the two seconds that the scanner lets pass between a start and a change (a known limit of its own).
        # The start is older than the program file: so says the kernel, or for a script the time of the change.
        old = f"ls -l /proc/[0-9]*/exe 2>/dev/null | grep -q '{kit.binary} (deleted)' || {{ pgrep -f '{kit.process}' >/dev/null && find {kit.binary} -newercm /tmp/forge-started 2>/dev/null | grep -q .; }}"
        said = {"truth": "exposed", "truth_by": "The process started before the program file was replaced, so the old code runs.", "views": ("live_root", "live_user"), "holds": fixed, "up": old}
        if kit.by_hand:
            for image in kit.fixed:
                make = opened + kit.fixed_prepare + f"\ncat {kit.binary} > /tmp/forge-good\n" + swapped.format("/lab-scan/other-program") + started + swapped.format("/tmp/forge-good")
                out.append((still(kit, image), "The program of the affected build was started from the place of the fixed one, which was then put back.", Case(
                    "state", state, f"The fixed package of {image} is installed, and {kit.program} runs from before the update", make, sources + of_source, program_of=kit.image, **said)))
        if kit.manager in DATABASE and own:
            make = opened + kit.go("running") + "sleep 1\ntouch /tmp/forge-started\nsleep 3.5\n" + f"cp {kit.binary} /tmp/forge-good\n" + swapped.format("/tmp/forge-good") + _entry(kit, names, source, own[0]["fixed"])
            out.append((kit, "The entry of the package names the fixed version, and the program file is a copy of the old one.", Case(
                "state", state, f"{kit.program} runs from before the update to {own[0]['fixed']}", make, sources + of_source, **said)))
    return out
