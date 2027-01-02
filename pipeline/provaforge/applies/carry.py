"""A new build of a package: which flaws keep what was read about them.

What a flaw takes was read for the versions in its line. The next build can move code, change a default or add another
way in, so its flaws count as not read until somebody reads them again, or until code shows that nothing moved: every
file that the repair of the flaw changes is the same, byte for byte, in the sources of both versions.

Where nobody knows the files of a flaw, all files of the package have to be the same, but for the folder debian/.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from ..util import PipelineError


def _digest(path: Path) -> str | None:
    """None for a file that is not there. A link counts as what it says and is never followed."""
    if path.is_symlink():
        return "link " + str(path.readlink())
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def same_files(old: Path, new: Path, names: Iterable[str]) -> bool:
    """Every one of the files is in both sources and is the same. False without any name."""
    some = False
    for name in names:
        if name.startswith("/") or ".." in Path(name).parts:
            raise PipelineError(f"{name!r} is no file of a source")
        some = True
        digest = _digest(old / name)
        if digest is None or digest != _digest(new / name):
            return False
    return some


def same_trees(old: Path, new: Path) -> bool:
    """Both sources have the same files with the same bytes, but for debian/."""
    def files(top: Path) -> set[str]:
        return {str(p.relative_to(top)) for p in top.rglob("*") if (p.is_symlink() or p.is_file()) and p.relative_to(top).parts[0] != "debian"}

    here = files(old)
    return bool(here) and here == files(new) and same_files(old, new, here)


def carry(lines: list[dict[str, Any]], package: str, before: str, version: str, holds: Callable[[str], bool]) -> tuple[list[dict[str, Any]], list[str]]:
    """(the lines with the new version, the flaws that have to be read again). A flaw in both versions is left as it is."""
    n = lines[0]["conditions"]
    out, again = lines[: 1 + n], []
    for line in lines[1 + n :]:
        if line["package"] != package or before not in line["versions"] or version in line["versions"]:
            out.append(line)
            continue
        kept = [cve for cve in line["ids"] if holds("CVE-" + cve)]
        rest = [cve for cve in line["ids"] if cve not in set(kept)]
        again += ["CVE-" + cve for cve in rest]
        if kept:
            out.append({**line, "versions": [*line["versions"], version], "ids": kept})
        if rest:
            out.append({**line, "ids": rest})
    return out, again
