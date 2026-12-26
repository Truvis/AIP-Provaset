#!/usr/bin/env python3
"""The programs that a later release of a distribution does not have any more.

A machine that was upgraded keeps what the new release does not have: python2.7 and
php7.4 of Debian 11 on Debian 12. No file of the version data names them for the new
release, so the scanner has nothing to compare and would say nothing. This tool
writes the list by which it says so, internal/rows/gone.txt: the source packages
that had a known flaw in some release and that the newest one does not have, with the
last release that had them.

    lab/tools/gone_packages.py --bundles DIR --ubuntu FILE --cache DIR

DIR of --bundles is the output of "provaforge bundle", and FILE the archive of
Ubuntu's records that it downloaded (osv-all.tar.xz). The flaws of Debian 10 and 11
come from osv.dev and those of Alpine from secdb.alpinelinux.org. What the releases
with version data have is in the indexes of their archives: Ubuntu and Alpine name a
program only for releases in which it had a flaw. Every download is kept in the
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
from provaforge.bundles.files import read_rows  # noqa: E402

# The releases without version data, the older one first.
DEBIAN = ("10", "11")
UBUNTU = ("14.04", "16.04", "18.04", "20.04", "22.10", "23.04", "23.10", "24.10", "25.04", "25.10")
ALPINE = tuple(f"3.{n}" for n in range(12, 22))
CODENAMES = {"12": "bookworm", "13": "trixie", "22.04": "jammy", "24.04": "noble", "26.04": "resolute", "26.10": "stonking"}
AGENT = "provaset-build/1.0"
MOST = 200 << 20

HEAD = """# Source packages that had a known flaw in some release and that the newest one does not
# have. The release is the last one that had the package.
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


def sources(raw: bytes) -> set[str]:
    """The source packages in an index of an archive of Debian or Ubuntu (Sources.xz)."""
    return set(re.findall(r"^Package: (\S+)$", lzma.decompress(raw).decode(), re.M))


def origins(raw: bytes) -> set[str]:
    """The packages of Alpine that the ones in an index were built from (APKINDEX.tar.gz)."""
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        return set(re.findall(r"^o:(\S+)$", archive.extractfile("APKINDEX").read().decode(), re.M))


def alive(cache: Path, distro: str, release: str) -> set[str]:
    """What a release has, whether it had a flaw or not."""
    out: set[str] = set()
    if distro == "alpine":
        for repo in ("main", "community"):
            out |= origins(get(cache, f"https://dl-cdn.alpinelinux.org/alpine/v{release}/{repo}/x86_64/APKINDEX.tar.gz", f"index-{release}-{repo}.tar.gz"))
    elif distro == "debian":
        for part in ("main", "contrib", "non-free", "non-free-firmware"):
            out |= sources(get(cache, f"https://deb.debian.org/debian/dists/{CODENAMES[release]}/{part}/source/Sources.xz", f"sources-{release}-{part}.xz"))
    else:
        for pocket in ("", "-updates"):
            for part in ("main", "restricted", "universe", "multiverse"):
                out |= sources(get(cache, f"https://archive.ubuntu.com/ubuntu/dists/{CODENAMES[release]}{pocket}/{part}/source/Sources.xz", f"sources-{release}{pocket}-{part}.xz"))
    return out


def listing(old: dict[tuple[str, str], set[str]], living: dict[tuple[str, str], set[str]], named: dict[str, set[str]]) -> str:
    """The file: "debian 11 python2.7", for each program with a known flaw that the newest release does not have.

    old and living are by (distribution, release), the older release first: what had a flaw in a release without version
    data, and what a release with version data has. named is what the version data names, by distribution.
    """
    known = {distro: set(names) for distro, names in named.items()}
    for (distro, _release), names in old.items():
        known[distro] |= names
    last: dict[tuple[str, str], str] = {}
    newest: dict[str, str] = {}
    for (distro, release), names in {**old, **living}.items():
        last.update({(distro, name): release for name in names & known[distro]})
        newest[distro] = release
    return HEAD + "".join(f"{distro} {release} {name}\n" for (distro, name), release in sorted(last.items()) if release != newest[distro])


def of_bundles(bundles: Path, cache: Path) -> tuple[dict[tuple[str, str], set[str]], dict[str, set[str]]]:
    """What the releases with version data have, and what their files name."""
    living: dict[tuple[str, str], set[str]] = {}
    named: dict[str, set[str]] = {"debian": set(), "ubuntu": set(), "alpine": set()}
    for entry in json.loads((bundles / "manifest.json").read_bytes())["bundles"]:
        distro = entry.get("distro")
        if entry["kind"] == "rows" and distro in named:
            names = {package for package, _module in read_rows(bundles, entry).packages}
            named[distro] |= names
            if entry["release"][0].isdigit():
                living[distro, entry["release"]] = alive(cache, distro, entry["release"]) | names
    return dict(sorted(living.items(), key=lambda item: [int(n) for n in item[0][1].split(".")])), named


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
    print(f"{OUT}: {text.count(chr(10)) - HEAD.count(chr(10))} programs")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as exc:
        print(f"gone_packages: {exc}", file=sys.stderr)
        sys.exit(2)
