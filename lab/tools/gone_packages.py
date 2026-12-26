#!/usr/bin/env python3
"""The programs that a release of a distribution does not have and an older one had.

A machine that was upgraded keeps what the new release does not have: python2.7 and
php7.4 of Debian 11 on Debian 12. No file of the version data names them for the new
release, so the scanner has nothing to compare and would say nothing. This tool
writes the list by which it says so, internal/rows/gone.txt: the source packages
that had a known flaw in some release and that a later one with version data does not
have, with the releases that have them. A program can be missing in one release and be
back in the next: zabbix is in Ubuntu 22.04 and 26.04 and not in 24.04.

A program that both have can be from the older one too. The version that a release came
out with tells, so the list has it where the version data does not: for the programs of
Ubuntu that this data does not name, and for all of Alpine, which names the newest
version alone.

    lab/tools/gone_packages.py --bundles DIR --ubuntu FILE --cache DIR

DIR of --bundles is the output of "provaforge bundle", and FILE the archive of
Ubuntu's records that it downloaded (osv-all.tar.xz). The flaws of Debian 10 and 11
come from osv.dev and those of Alpine from secdb.alpinelinux.org. What the releases
with version data have is in the indexes of their archives: Ubuntu and Alpine name a
program only for releases in which it had a flaw. What a release of Alpine came out
with is in its package tree of that day, on GitHub. Every download is kept in the
cache. Run it when the releases with version data change (docs/RUNBOOK.md 3.5), and
add one that left to the lists below. A list that is too old is never wrong. It only
says nothing about the programs that went since.

Exit status: 0 done, 2 usage or an error.
"""

from __future__ import annotations

import argparse
import io
import json
import lzma
import re
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "internal" / "rows" / "gone.txt"
sys.path.insert(0, str(ROOT / "pipeline"))
from provaforge import versions  # noqa: E402
from provaforge.bundles.files import read_rows  # noqa: E402

# The releases whose own distribution has stopped to look at them, the older one first. The content can have rows about
# some of them all the same (Extended LTS for Debian, 20.04 of Ubuntu). They are no releases that an upgrade leads to, their
# indexes are gone from the archives, and the scanner sees by itself whether rows are there.
DEBIAN = ("10", "11")
UBUNTU = ("14.04", "16.04", "18.04", "20.04", "22.10", "23.04", "23.10", "24.10", "25.04", "25.10")
ALPINE = tuple(f"3.{n}" for n in range(12, 22))
DISTROS = ("alpine", "debian", "ubuntu")
CODENAMES = {"12": "bookworm", "13": "trixie", "22.04": "jammy", "24.04": "noble", "26.04": "resolute", "26.10": "stonking"}
AGENT = "provaset-build/1.0"
MOST = 200 << 20

HEAD = """# Source packages with a known flaw in some release, and which releases have them, where the
# version data does not tell. The releases with version data stand behind a "*". Behind a
# package stand those of them that have it, and the last release before each one that does
# not. "22.04=3.66": 22.04 came out with 3.66. That stands with the programs of Alpine, and
# with those of Ubuntu of which the version data of this release names no flaw.
# Made by lab/tools/gone_packages.py.
"""


def get(cache: Path, url: str, name: str) -> bytes:
    kept = cache / name
    if not kept.exists():
        cache.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": AGENT}), timeout=300) as reply:
            kept.write_bytes(reply.read(MOST))
    return kept.read_bytes()


def debian(raw: bytes, release: str) -> set[str]:
    """The source packages that OSV names for a release of Debian."""
    out = set()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for name in archive.namelist():
            for entry in json.loads(archive.read(name)).get("affected", ()):
                package = entry.get("package", {})
                if package.get("ecosystem") == f"Debian:{release}":
                    out.add(package["name"])
    return out


def ubuntu(path: Path) -> dict[str, set[str]]:
    """The source packages that Ubuntu's records name, by release, those for subscribers too."""
    out: dict[str, set[str]] = {release: set() for release in UBUNTU}
    with tarfile.open(path) as archive:
        for member in archive:
            if not member.isfile() or "/cve/" not in member.name:
                continue
            for entry in json.load(archive.extractfile(member)).get("affected", ()):
                package = entry.get("package", {})
                for part in package.get("ecosystem", "").split(":"):
                    if part in out:
                        out[part].add(package["name"])
    return out


def alpine(*files: bytes) -> set[str]:
    return {item["pkg"]["name"] for raw in files for item in json.loads(raw)["packages"]}


def entries(text: str, name: str, version: str, scheme: str) -> dict[str, str]:
    """The packages in an index with the lowest version of each. name and version are the keys of its lines."""
    out: dict[str, str] = {}
    for block in text.split("\n\n"):
        found = dict(re.findall(rf"^({name}|{version}): ?(\S+)$", block, re.M))
        if name in found and version in found:
            package, value = found[name], found[version]
            if package not in out or versions.compare(scheme, value, out[package]) < 0:
                out[package] = value
    return out


def sources(raw: bytes) -> dict[str, str]:
    """The source packages in an index of an archive of Debian or Ubuntu (Sources.xz), with their versions."""
    return entries(lzma.decompress(raw).decode(), "Package", "Version", versions.DEB)


def origins(raw: bytes) -> dict[str, str]:
    """The packages of Alpine that the ones in an index were built from (APKINDEX.tar.gz). Their versions are not those of the first day."""
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        return dict.fromkeys(re.findall(r"^o:(\S+)$", archive.extractfile("APKINDEX").read().decode(), re.M), "")


def tree(raw: bytes) -> dict[str, str]:
    """The packages in the package tree of Alpine with their versions. One whose version is worked out in its file is left out."""
    out: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if len(parts) == 4 and parts[1] in ("main", "community") and parts[3] == "APKBUILD" and member.isfile():
                text = archive.extractfile(member).read().decode("utf-8", "replace")
                version = re.search(r"^pkgver=[\"']?([0-9][0-9a-z._]*)[\"']?\s*(?:#.*)?$", text, re.M)
                revision = re.search(r"^pkgrel=([0-9]+)", text, re.M)
                if version and revision:
                    out[parts[2]] = f"{version[1]}-r{revision[1]}"
    return out


def alive(cache: Path, distro: str, release: str) -> dict[str, str]:
    """What a release has, whether it had a flaw or not, for Ubuntu and Alpine with the version that it came out with."""
    out: dict[str, str] = {}

    def add(found: dict[str, str]) -> None:
        for package, version in found.items():
            out.setdefault(package, version)

    if distro == "alpine":
        add(tree(get(cache, f"https://codeload.github.com/alpinelinux/aports/tar.gz/refs/tags/v{release}.0", f"aports-{release}.tar.gz")))
        for repo in ("main", "community"):
            add(origins(get(cache, f"https://dl-cdn.alpinelinux.org/alpine/v{release}/{repo}/x86_64/APKINDEX.tar.gz", f"index-{release}-{repo}.tar.gz")))
    elif distro == "debian":
        for part in ("main", "contrib", "non-free", "non-free-firmware"):
            add(sources(get(cache, f"https://deb.debian.org/debian/dists/{CODENAMES[release]}/{part}/source/Sources.xz", f"sources-{release}-{part}.xz")))
    else:
        for pocket in ("", "-updates"):
            for part in ("main", "restricted", "universe", "multiverse"):
                add(sources(get(cache, f"https://archive.ubuntu.com/ubuntu/dists/{CODENAMES[release]}{pocket}/{part}/source/Sources.xz", f"sources-{release}{pocket}-{part}.xz")))
    return out


def listing(old: dict[tuple[str, str], set[str]], living: dict[tuple[str, str], dict[str, str]], named: dict[tuple[str, str], set[str]]) -> str:
    """The file: "ubuntu zabbix 22.04 26.04", for each program with a known flaw that a later release does not have or names no flaw of.

    All three are by (distribution, release): what had a flaw in a release without version data,
    what a release with version data has, with its version, and what its data names.
    """
    out = HEAD
    for distro in sorted({d for d, _ in living}):
        releases = sorted({r for source in (old, living) for d, r in source if d == distro}, key=order)
        out += f"{distro} * {' '.join(r for r in releases if (distro, r) in living)}\n"
        known = {name for source in (old, named) for (d, _), names in source.items() if d == distro for name in names}
        for name in sorted(known):
            has = [r for r in releases if name in living.get((distro, r), old.get((distro, r), ()))]
            # The last one before each release that does not have it.
            before = {max(older, key=order) for r in releases if (distro, r) in living and r not in has if (older := [h for h in has if order(h) < order(r)])}
            shown = []
            silent = False
            for r in has:
                version = living.get((distro, r), {}).get(name, "")
                # The data of Ubuntu has every version of the programs that it names, and that of Debian the first.
                if version and (distro == "alpine" or distro == "ubuntu" and name not in named[distro, r]):
                    shown.append(f"{r}={version}")
                    silent = silent or r != has[0]
                elif (distro, r) in living or r in before:
                    shown.append(r)
            if before or silent:
                out += f"{distro} {name} {' '.join(shown)}\n"
    return out


def order(release: str) -> list[int]:
    return [int(n) for n in release.split(".")]


def of_bundles(bundles: Path, cache: Path) -> tuple[dict[tuple[str, str], dict[str, str]], dict[tuple[str, str], set[str]]]:
    """What the releases with version data have, and what their files name."""
    living: dict[tuple[str, str], dict[str, str]] = {}
    named: dict[tuple[str, str], set[str]] = {}
    for entry in json.loads((bundles / "manifest.json").read_bytes())["bundles"]:
        distro = entry.get("distro")
        if entry["kind"] == "rows" and distro in DISTROS and (distro == "alpine" or entry["release"] in CODENAMES or not entry["release"][0].isdigit()):
            names = {package for package, _module in read_rows(bundles, entry).packages}
            named[distro, entry["release"]] = names
            if entry["release"][0].isdigit():
                living[distro, entry["release"]] = dict.fromkeys(names, "") | alive(cache, distro, entry["release"])
    return living, named


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundles", type=Path, required=True)
    parser.add_argument("--ubuntu", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    args = parser.parse_args(argv)
    old: dict[tuple[str, str], set[str]] = {}
    for release in DEBIAN:
        old["debian", release] = debian(get(args.cache, f"https://osv-vulnerabilities.storage.googleapis.com/Debian:{release}/all.zip", f"debian-{release}.zip"), release)
    old.update({("ubuntu", release): names for release, names in ubuntu(args.ubuntu).items()})
    for release in ALPINE:
        old["alpine", release] = alpine(*(get(args.cache, f"https://secdb.alpinelinux.org/v{release}/{repo}.json", f"alpine-{release}-{repo}.json") for repo in ("main", "community")))
    text = listing(old, *of_bundles(args.bundles, args.cache))
    OUT.write_text(text, encoding="utf-8")
    print(f"{OUT}: {text.count(chr(10)) - HEAD.count(chr(10)) - len(DISTROS)} programs")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as exc:
        print(f"gone_packages: {exc}", file=sys.stderr)
        sys.exit(2)
