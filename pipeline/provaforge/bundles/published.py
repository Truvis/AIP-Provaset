"""Versions that a release has published and that its feed does not name.

The scanner believes "not affected" about a build only when it can come from the
release (SPEC section 5.2), and what a feed names has gaps in two places.

  - Debian's security tracker names the versions that a release has now. The one
    that it started with is Debian's own as well, and a machine that nobody has
    updated still has it. Once an update has brought another version of the
    software, nothing tells it from a build of somebody else.
  - Ubuntu's records name the versions that they call affected. An update for
    another reason, which no record is about, is missing.

data/published_versions.json holds what is missing: for Debian the first version
of every package with rows, for Ubuntu every version of the few packages with a
gap. lab/tools/release_versions.py makes it from public lists of the two
distributions. What a release has published stays true, so an old table is never
wrong. It only knows less.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .. import versions
from ..util import parse_json
from .model import ALL, ReleaseRows

TABLE = Path(__file__).resolve().parents[1] / "data" / "published_versions.json"

_UPDATE = re.compile(r"(.+-(?!0\+)[^-]*)\+deb[0-9]+u[0-9.]+")

Table = dict[str, dict[str, list[str]]]  # release -> source package -> versions


def load(distro: str, path: Path = TABLE) -> Table:
    return {release: {package: listed.split() for package, listed in entry["versions"].items()} for release, entry in parse_json(path.read_bytes())[distro].items()}


def carried_on(version: str) -> str:
    """What an update of Debian carries on from: 1.2-3 for 1.2-3+deb12u1. Any other version stands for itself.

    2.0-0+deb12u1 and 2.0-1~deb12u1 brought a new version of the software and do not show the one before.
    """
    match = _UPDATE.fullmatch(version)
    return match.group(1) if match else version


def add(rows: ReleaseRows, known: dict[str, list[str]]) -> int:
    """Put the known versions into the lists that do not show them. Returns how many.

    A list that says that it is complete gets every one. In one that names what the archive has now, a version that its
    newest one carries on from is left out: the scanner sees that itself.
    """
    added = 0
    for package, listed in rows.published.items():
        shown = {*listed} if rows.how == ALL else {*listed, carried_on(versions.highest(versions.DEB, listed))}
        if missing := {version for version in known.get(package, ()) if version not in shown}:
            rows.published[package] = sorted({*listed, *missing})
            added += len(missing)
    return added


def dump(table: dict[str, Any]) -> str:
    """The file with one package per line, so that a change can be read."""
    distros = []
    for distro in sorted(table):
        parts = []
        for release in sorted(table[distro], key=lambda r: [int(n) for n in r.split(".")]):
            entry = table[distro][release]
            lines = ",\n".join(f"{json.dumps(p)}:{json.dumps(v)}" for p, v in sorted(entry["versions"].items()))
            parts.append(f'"{release}":{{"until":{json.dumps(entry["until"])},"versions":{{\n{lines}\n}}}}')
        distros.append(f'"{distro}":{{\n' + ",\n".join(parts) + "\n}")
    return "{" + ",\n".join(distros) + "}\n"
