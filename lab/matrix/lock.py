"""Writes files.lock.yaml: the SHA-256 of the packages of every row, from the index of the archive on that day.

It is made once when a row is new and then read by people and compared at each
installation. An archive that hands out another file under the same name is
noticed, also when it has signed it.
"""

from __future__ import annotations

import gzip
import lzma
import re
from pathlib import Path
from xml.etree import ElementTree

import yaml

import table
from archive import Archive, ArchiveError

LOCK = table.HERE / "files.lock.yaml"
HEAD = """# SHA-256 of the packages under test, by row. Written by "python3 lab/matrix lock", compared at each installation.
# A new line belongs to a new row. A changed line means that an archive hands out another file than before: ask why.
"""


def read() -> dict[str, dict[str, str]]:
    return (yaml.safe_load(LOCK.read_text(encoding="utf-8")) or {}) if LOCK.is_file() else {}


def write(entries: dict[str, dict[str, str]]) -> None:
    LOCK.write_text(HEAD + yaml.safe_dump(entries, width=200), encoding="utf-8")


def of(build: table.Build, archive: Archive) -> dict[str, str]:
    if build.row.get("url"):
        file = archive.fetch(build.row["url"])
        return {Path(build.row["url"]).name: file.sha256}
    found = _debian(build, archive) if build.family == "debian" else _redhat(build, archive)
    missing = [p for p in build.packages if p not in found]
    if missing:
        raise ArchiveError(f"{build.id}: the archive of this day has no {', '.join(missing)} in version {build.version}")
    return {name: sha for name, sha in found.values()}


def _debian(build: table.Build, archive: Archive) -> dict[str, tuple[str, str]]:
    make, out = build.base["make"], {}
    places = [(make["archive"], make["suite"])]
    if build.row.get("suite"):
        places = [(make["archive"], build.row["suite"])]
    elif "ubuntu" in make["archive"]:
        places += [(make["archive"], f"{make['suite']}-{pocket}") for pocket in ("updates", "security")]
    else:
        places.append((make["security"], make.get("security_suite", make["suite"] + "-security")))
    for address, suite in places:
        for part in make.get("parts", "main").split():
            try:
                index = archive.fetch(f"{address}/{build.row['day']}/dists/{suite}/{part}/binary-amd64/Packages.xz")
            except FileNotFoundError:
                continue
            for entry in lzma.decompress(index.path.read_bytes()).decode(errors="replace").split("\n\n"):
                fields = dict(re.findall(r"^(Package|Version|Filename|SHA256): (.*)$", entry, re.MULTILINE))
                if fields.get("Package") in build.packages and fields.get("Version") in build.versions:
                    out[fields["Package"]] = (fields["Filename"].rsplit("/", 1)[-1], fields["SHA256"])
    return out


def _redhat(build: table.Build, archive: Archive) -> dict[str, tuple[str, str]]:
    out = {}
    for part in ("BaseOS", "AppStream"):
        root = f"{build.base['make']['archive']}/{part}/x86_64/os"
        listing = archive.fetch(f"{root}/repodata/repomd.xml").path.read_text(encoding="utf-8")
        where = re.search(r'<data type="primary">.*?<location href="([^"]+)"', listing, re.DOTALL)
        if not where:
            raise ArchiveError(f"{root} has no list of packages")
        space = "{http://linux.duke.edu/metadata/common}"
        with gzip.open(archive.fetch(f"{root}/{where.group(1)}").path) as source:
            for _, entry in ElementTree.iterparse(source):
                if entry.tag != f"{space}package":
                    continue
                version = entry.find(f"{space}version")
                name = entry.findtext(f"{space}name") or ""
                if name in build.packages and entry.findtext(f"{space}arch") in ("x86_64", "noarch") and version is not None and f"{version.get('ver')}-{version.get('rel')}" in build.versions:
                    location, checksum = entry.find(f"{space}location"), entry.find(f"{space}checksum")
                    if location is not None and checksum is not None and checksum.get("type") == "sha256":
                        out[name] = (str(location.get("href")).rsplit("/", 1)[-1], str(checksum.text))
                entry.clear()
    return out
