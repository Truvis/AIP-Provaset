"""Answers about builds that Ubuntu gives to everybody, where its records name a fix for subscribers only.

The scanner holds a fix for subscribers for nothing on a machine without a
subscription (SPEC section 5.2). Two kinds of rows need more than the records say.

  - Everybody got a newer version of the software after the fix for subscribers:
    containerd 2.2.1 on 22.04 after 1.7.28 with a patch. The records say nothing
    about it, and Ubuntu's VEX document of the CVE names the versions that are in
    the archive and whether they have the flaw. The lowest one without it becomes
    the fixed version for everybody.
  - The build for everybody never had the flaw, and only Ubuntu's own tracker says
    so. It has no bulk file with a stable address, so data/ubuntu_corrections.json
    holds these, looked up by hand. One counts while the record names a fix for
    subscribers only, so that it ends when Ubuntu corrects the record.

The version for subscribers stays in the row next to the one for everybody.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .. import config, versions
from ..feeds import ubuntu_vex
from ..feeds.osv import ESM
from ..util import parse_json
from .model import FIXED, NOT_AFFECTED, SUBSCRIPTION, Notes, ReleaseRows

TABLE = Path(__file__).resolve().parents[1] / "data" / "ubuntu_corrections.json"

# CVE id without "CVE-" -> its VEX document, None when there is none to be had.
Lookup = Callable[[str], "dict[str, Any] | None"]


def table(path: Path = TABLE) -> list[dict[str, str]]:
    return parse_json(path.read_bytes())["corrections"]


def _software(version: str) -> str:
    """A version without the revision of the package."""
    return version.rpartition("-")[0] or version


def later_for_everybody(rows: ReleaseRows, package: str, bound: str) -> list[str]:
    """The versions for everybody that have newer software than a fix for subscribers."""
    return [
        v for v in rows.published.get(package, ())
        if not ESM.search(v) and _software(v) != _software(bound) and versions.compare(versions.DEB, v, bound) > 0
    ]


def apply(rows: ReleaseRows, notes: Notes, *, vex: Lookup | None, before: ReleaseRows | None = None, by_hand: list[dict[str, str]] | None = None) -> None:
    """Change the statements of one release of Ubuntu.

    before are the rows in use. A document names the versions of its day, so without them the fixed version of a CVE
    would go up with every update.

    After the end of the support for everybody, subscribers get builds without a mark too: the kernels, OpenJDK, the
    drivers of NVIDIA. Then a version without one says nothing about who has it. 320 repairs of OpenJDK and of these
    drivers would have been called ones for everybody on Ubuntu 20.04, where nobody without a subscription gets them.
    """
    ended = (rows.distro, rows.release) in config.ROWS_AFTER_THE_END
    known = {(e["package"], e["cve"]): e for e in (table() if by_hand is None else by_hand) if e["release"] == rows.release}
    for (package, _module), cves in rows.packages.items():
        for cve, (status, bound) in cves.items():
            if status != SUBSCRIPTION:
                continue
            what = f"{package} CVE-{cve} Ubuntu {rows.release}"
            if known.pop((package, cve), None):
                cves[cve] = (NOT_AFFECTED, "")
                notes.add("the record names a fix for subscribers only, and Ubuntu's tracker calls the build for everybody not affected (data/ubuntu_corrections.json)", what)
                continue
            later = later_for_everybody(rows, package, bound) if not ended or ESM.search(bound) else []
            if not later or vex is None:
                continue
            document = vex(cve)
            clean = sorted(set(later) & ubuntu_vex.without_the_flaw(document, rows.release, package, everybody=ended)) if document else []
            if not clean:
                notes.add("everybody has a newer version than the fix for subscribers, and no VEX document says whether it has the flaw", what)
                continue
            version = versions.lowest(versions.DEB, clean)
            old = before.packages.get((package, ""), {}).get(cve) if before else None
            if old and old[0] == FIXED and old[1] in later and versions.compare(versions.DEB, old[1], version) < 0:
                version = old[1]
            cves[cve] = (FIXED, version)
            rows.subscribers.setdefault(package, {})[cve] = bound
            notes.add("everybody has a newer version than the fix for subscribers, and Ubuntu's VEX document says that it does not have the flaw", f"{what} {version}")
    for package, cve in sorted(known):
        notes.add("the record says something else now, so the entry in data/ubuntu_corrections.json can go", f"{package} CVE-{cve} Ubuntu {rows.release}")
