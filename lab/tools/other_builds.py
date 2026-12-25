#!/usr/bin/env python3
"""Rows for builds of another release, made from published versions.

A row says "fixed from version F on" for one release. A package from a newer
release, from a FIPS stream or from the later minor release of RHEL sorts above
F, with or without the fix, and the row alone calls it "not affected". The break
step found that for eight detections (docs/research/batch-1.md).

The way out with the present engine: rows of another package_kind are decided
apart, and the worst answer counts. So each release gets a second row that calls
a build affected from the first published version of another origin up to the
version that every later build has the fix in:

  fixed        copied from a row of the same detection, or from the project's
               statement that the detection already uses. Never typed here
  introduced   the lowest published version above the fix of the release that
               was not made for that release. Debian: snapshot.debian.org.
               Ubuntu: Launchpad, and the FIPS streams in the OSV record of the
               CVE. RHEL and Alpine have no such list. There the lower end is the
               next release number after the build of the row, or the next
               OpenSSH release (https://www.openssh.org/releasenotes.html), and
               no page prints it. A reviewer has to accept those by name

    lab/tools/other_builds.py                  # show what would change
    lab/tools/other_builds.py --write          # change content/detections
    lab/tools/other_builds.py CVE-2023-48795

usage: other_builds.py [--write] [--cache DIR] [CVE...]

Existing rows for other builds keep their upper end. Their lower end is only
ever lowered. Reads three public servers and nothing else. Exit status: 0
nothing to change or written, 1 something would change.
"""

from __future__ import annotations

import argparse
import functools
import json
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERIES = {"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04", "questing": "25.10", "resolute": "26.04"}

# For each detection: the source package, the packages that get a row, and the
# row whose "fixed" is the version from which on every later build is fixed.
# "until" names that row, for all releases or per distribution.
DEB = {
    "CVE-2023-48795": {"source": "openssh", "packages": ["openssh-server", "openssh-client"], "until": {"debian": "debian-13", "ubuntu": "ubuntu-24.04"}},
    # "since": the first affected version, for releases that are not affected
    # themselves. OpenSSH says 8.5p1 to 9.7p1.
    "CVE-2024-6387": {"source": "openssh", "packages": ["openssh-server"], "until": {"debian": "debian-13", "ubuntu": "debian-13"}, "since": "1:8.5p1-1"},
    "CVE-2025-26465": {"source": "openssh", "packages": ["openssh-client"], "until": {"debian": "debian-13", "ubuntu": "debian-13"}},
    "CVE-2026-24061": {"source": "inetutils", "packages": ["inetutils-telnetd"], "until": {"debian": "debian-14", "ubuntu": "debian-14"}},
    "CVE-2024-48990": {"source": "needrestart", "packages": ["needrestart"], "until": {"debian": "debian-13", "ubuntu": "debian-13"}},
    # Ubuntu calls 16.04 and 18.04 not affected and every build of 20.04 below the
    # fix affected. 245.4-4ubuntu3 is the build that 20.04 came out with.
    "CVE-2025-4598": {"source": "systemd", "packages": ["systemd-coredump"], "until": {"debian": "debian-13", "ubuntu": "debian-13"}, "since": "245.4-4ubuntu3"},
    "CVE-2021-23017": {"source": "nginx", "packages": ["nginx-common"], "kind": "source", "until": {"debian": "debian-13", "ubuntu": "ubuntu-22.04"}},
    "CVE-2022-41741": {"source": "nginx", "packages": ["nginx-common"], "kind": "source", "until": {"debian": "debian-13", "ubuntu": "debian-13"}},
    # These have rows for other builds. Only the lower end is looked at.
    "CVE-2026-42945": {"source": "nginx", "packages": ["nginx-common"]},
    "CVE-2026-9256": {"source": "nginx", "packages": ["nginx-common"]},
    # The change log of 6.13-1ubuntu5 names the CVE.
    "CVE-2025-62168": {"source": "squid", "older": ["squid3"], "packages": ["squid", "squid-openssl"], "has_fix": ["6.13-1ubuntu5"]},
    "CVE-2020-1472": {"source": "samba", "packages": ["samba"]},
    "CVE-2025-10230": {"source": "samba", "packages": ["samba"]},
}

# Ranges that do not follow from the table above. The lower end has to be a
# published version, "above" names the version it is the next one of. "fixed" is
# a row of the same detection.
#
# CVE-2025-4598: Debian's backports are fixed on two branches, 252 and 254, and
# one row holds one range. The package systemd is always installed next to
# systemd-coredump, and up to Debian 12 has the same version. A machine with
# systemd 253 to 257.5 and without systemd-coredump is called affected too.
# CVE-2025-10230: from 4.21 on the program samba is in samba-ad-dc.
# CVE-2025-62168: Squid 3 was built from the source package squid3. The project
# calls all of 3.x vulnerable.
EXTRA = {
    "CVE-2025-4598": [
        {"id": "debian-11-systemd", "package": "systemd", "above": "252.39-1~deb12u2", "until": "debian-13"},
        {"id": "debian-12-systemd", "package": "systemd", "above": "254.26-1~bpo12+1", "until": "debian-13"},
    ],
    "CVE-2025-10230": [{"id": "debian-12-newer-series", "after": "debian-12", "package": "samba-ad-dc", "above": "2:4.22.99", "until": "debian-14"}],
    "CVE-2025-62168": [
        {"id": f"{r}-squid3", "after": r, "package": "squid3", "binaries": ["squid"], "until": f"{r}-other-build", "fixed": "7.2"}
        for r in ("debian-11", "debian-12", "debian-13", "ubuntu-20.04", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-25.10")
    ],
}

# RHEL: a row for a minor release, the row of the major release, and the
# packages. The lower end is the next release number after the fixed build of the
# minor release, or the tag of the next minor release when both rows have the
# same number.
RHEL = {
    "CVE-2023-48795": ({"9.2": "rhel-9", "8.6": "rhel-8", "8.8": "rhel-8"}, ["openssh-server", "openssh-clients"]),
    "CVE-2024-6387": ({"9.0": "rhel-9", "9.2": "rhel-9"}, ["openssh-server"]),
    "CVE-2025-26465": ({"9.4": "rhel-9"}, ["openssh-clients"]),
}

# Alpine keeps one OpenSSH release per branch, so the next release is of another
# branch. From https://www.openssh.org/releasenotes.html
NEXT_OPENSSH = {"9.0": "9.1", "9.1": "9.2", "9.3": "9.4", "9.6": "9.7", "9.7": "9.8", "9.9": "10.0", "10.0": "10.1", "10.2": "10.3", "10.3": "10.4"}
SERVERS = ["openssh-server", "openssh-server-pam", "openssh-server-krb5"]
ALPINE = {
    "CVE-2026-123158": ("alpine-3.25", SERVERS),
    "CVE-2023-48795": ("alpine-3.25", [*SERVERS, "openssh-client-default", "openssh-client-krb5"]),
    "CVE-2024-6387": ("alpine-3.21", SERVERS),
}
SECDB_VERSION = re.compile(r"^([0-9]+\.[0-9]+)_p[0-9]+-r[0-9]+$")


@functools.lru_cache(None)
def below(a: str, b: str) -> bool:
    return subprocess.run(["dpkg", "--compare-versions", a, "lt", b], check=False).returncode == 0


def lowest(versions: list[str]) -> str:
    return functools.reduce(lambda a, b: b if below(b, a) else a, versions)


class Lists:
    """Published versions, kept in a directory between two runs when there is one."""

    def __init__(self, cache: Path | None):
        self.cache = cache

    def get(self, url: str, name: str):
        f = self.cache / name if self.cache else None
        if f and f.exists():
            return json.loads(f.read_text())
        with urllib.request.urlopen(url, timeout=90) as r:
            data = json.load(r)
        time.sleep(0.5)
        if f:
            f.write_text(json.dumps(data))
        return data

    def debian(self, source: str) -> list[tuple[str, str]]:
        """(release the build was made for or "", version)"""
        out = []
        for r in self.get(f"https://snapshot.debian.org/mr/package/{source}/", f"snapshot-{source}.json")["result"]:
            m = re.search(r"[+~]deb([0-9]+)u", r["version"])
            out.append((m.group(1) if m else "", r["version"]))
        return out

    def ubuntu(self, source: str) -> list[tuple[str, str]]:
        out = []
        url = ("https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources"
               f"&source_name={source}&exact_match=true&ws.size=300")
        page = 0
        while url:
            data = self.get(url, f"launchpad-{source}-{page}.json")
            for e in data["entries"]:
                series = e["distro_series_link"].rsplit("/", 1)[1]
                out.append((SERIES.get(series, series), e["source_package_version"]))
            url, page = data.get("next_collection_link"), page + 1
        return sorted(set(out))

    def fips(self) -> list[tuple[str, str]]:
        """(release, version) of OpenSSH in the FIPS streams, as far as Ubuntu's records name them.

        A build that ends in +Fips1 is the normal build made again and sorts
        right next to it. It counts as one of the release.
        """
        out = []
        for cve in ("CVE-2023-48795", "CVE-2024-6387", "CVE-2025-26465"):
            for a in self.get(f"https://api.osv.dev/v1/vulns/UBUNTU-{cve}", f"osv-{cve}.json")["affected"]:
                m = re.match(r"^Ubuntu:Pro:FIPS[^:]*:([0-9.]+):LTS$", a["package"]["ecosystem"])
                if m and a["package"]["name"] == "openssh":
                    out += [(m.group(1), v) for v in a.get("versions", []) if "+Fips" not in v]
        return sorted(set(out))


def first_of_other_origin(row: dict, cfg: dict, lists: Lists) -> tuple[str | None, list[str]]:
    """The lowest published version above the row's fix that was not made for its release, and those that were."""
    release, fixed = row["release"], row["fixed"]
    versions, own = [], set()
    for name in [cfg["source"], *cfg.get("older", [])]:
        published = lists.debian(name) if row["distro"] == "debian" else lists.ubuntu(name)
        mine = {v for home, v in published if home == release}
        own |= mine
        versions += [v for home, v in published if home != release and v not in mine and v not in cfg.get("has_fix", [])]
    if row["distro"] == "ubuntu" and cfg["source"] == "openssh":
        versions += [v for home, v in lists.fips() if home == release]
    versions = [re.sub(r"~bpo[0-9]+.*$", "", v) for v in versions]
    above = [v for v in versions if below(fixed, v)]
    return (lowest(above) if above else None), sorted(own)


def keep_clear(cve: str, row: dict, own: list[str], low: str, high: str) -> None:
    """No build of the release itself may fall into the range for builds of another origin."""
    for v in own:
        if not below(v, low) and below(v, high):
            raise SystemExit(f"{cve} {row['id']}: {v} was made for this release and lies in [{low}, {high})")


def deb_rows(cve: str, detection: dict, lists: Lists, log) -> None:
    cfg = DEB[cve]
    rows = detection["applicability"]["rows"]
    by_id = {r["id"]: r for r in rows}
    kind = cfg.get("kind", "binary")
    main_kind = "source" if kind == "binary" else "binary"
    for row in [r for r in rows if r["ecosystem"] == "deb" and r["package_kind"] == main_kind and r["id"] == f"{r['distro']}-{r['release']}"]:
        if row["status"] == "not_affected" and "since" in cfg:
            until = by_id[cfg["until"][row["distro"]]]
            low = cfg["since"]
            keep_clear(cve, row, first_of_other_origin({**row, "fixed": low}, cfg, lists)[1], low, until["fixed"])
            for package in cfg["packages"]:
                add(cve, rows, row, other_build(cfg, row, package, low, until), log)
            continue
        if row["status"] != "fixed" or row["introduced"]:
            continue
        if row["distro"] == "debian" and row["release"] == "14":
            continue  # testing: every later version of the archive is its own
        low, own = first_of_other_origin(row, cfg, lists)
        until = by_id.get(cfg.get("until", {}).get(row["distro"], ""))
        updated = re.search(r"[+~]deb[0-9]+u", row["fixed"])
        if until and row["fixed"] == until["fixed"] or not updated and own and all(not below(v, row["fixed"]) for v in own):
            continue  # the release came out with the fix, so every later build has it
        others = [r for r in rows if r["id"].startswith(row["id"] + "-") and r["introduced"] and r["package_kind"] == kind and r["package"] in cfg["packages"]]
        if others:
            for r in others:
                if low and below(low, r["introduced"]):
                    keep_clear(cve, row, own, low, r["fixed"])
                    log(f"{cve} {r['id']}: introduced {r['introduced']} -> {low}")
                    r["introduced"] = low
            continue
        if not until or not low or not below(low, until["fixed"]):
            continue
        keep_clear(cve, row, own, low, until["fixed"])
        for package in cfg["packages"]:
            add(cve, rows, row, other_build(cfg, row, package, low, until), log)
    for extra in EXTRA.get(cve, []):
        until, low = by_id.get(extra["until"]) or next(r for r in rows if r["id"] == extra["until"]), None
        if "above" in extra:
            published = [re.sub(r"~bpo[0-9]+.*$", "", v) for _, v in lists.debian(cfg["source"])]
            low = lowest([v for v in published if below(extra["above"], v)])
        after = by_id[extra.get("after", extra["id"])]
        if extra.get("fixed", until["fixed"]) != until["fixed"] and not any(r["fixed"] == extra["fixed"] for r in rows):
            raise SystemExit(f"{cve} {extra['id']}: no row has {extra['fixed']}")
        source = next(r["source"] for r in rows if r["fixed"] == extra.get("fixed", until["fixed"]))
        new = {
            "id": extra["id"], "ecosystem": "deb", "distro": after["distro"], "release": after["release"],
            "package": extra["package"], "package_kind": "source" if "binaries" in extra else "binary",
            "introduced": low, "fixed": extra.get("fixed", until["fixed"]), "status": "fixed", "source": dict(source),
        }
        if "binaries" in extra:
            new["binaries"] = extra["binaries"]
        add(cve, rows, after, new, log)


def other_build(cfg: dict, row: dict, package: str, low: str, until: dict) -> dict:
    kind = cfg.get("kind", "binary")
    new = {
        "id": f"{row['id']}-other-build" + (f"-{package.rsplit('-', 1)[1]}" if len(cfg["packages"]) > 1 else ""),
        "ecosystem": "deb", "distro": row["distro"], "release": row["release"],
        "package": package if kind == "binary" else cfg["source"], "package_kind": kind,
        "introduced": low, "fixed": until["fixed"], "status": "fixed", "source": dict(until["source"]),
    }
    if kind == "source":
        new["binaries"] = [package]
    return new


def rhel_rows(cve: str, detection: dict, log) -> None:
    minors, packages = RHEL[cve]
    rows = detection["applicability"]["rows"]
    by_id = {r["id"]: r for r in rows}
    build = re.compile(r"^((?:[0-9]+:)?[^-]+)-([0-9]+)(?:\.[0-9]+)*\.el([0-9]+)(?:_([0-9]+))?")
    for minor, major in minors.items():
        row, until = by_id[f"rhel-{minor}"], by_id[major]
        version, number, el, _ = build.match(row["fixed"]).groups()
        same = build.match(until["fixed"]).groups()[:2] == (version, number)
        low = f"{version}-{number}.el{el}_{int(minor.split('.')[1]) + 1}" if same else f"{version}-{int(number) + 1}"
        for package in packages:
            add(cve, rows, row, {
                "id": f"{row['id']}-later-build" + (f"-{package.rsplit('-', 1)[1]}" if len(packages) > 1 else ""),
                "ecosystem": "rpm", "distro": "rhel", "release": minor, "package": package, "package_kind": "binary",
                "introduced": low, "fixed": until["fixed"], "status": "fixed", "source": dict(until["source"]),
            }, log)


def alpine_rows(cve: str, detection: dict, log) -> None:
    last, packages = ALPINE[cve]
    rows = detection["applicability"]["rows"]
    until = next(r for r in rows if r["id"] == last)
    for row in [r for r in rows if r["ecosystem"] == "apk" and r["package_kind"] == "source" and r["fixed"] != until["fixed"]]:
        low = NEXT_OPENSSH[SECDB_VERSION.match(row["fixed"]).group(1)] + "_p1-r0"
        if low == until["fixed"]:
            continue  # nothing lies between the two branches
        for package in packages:
            add(cve, rows, row, {
                "id": f"{row['id']}-other-build" + package.removeprefix("openssh").removesuffix("-default"),
                "ecosystem": "apk", "distro": "alpine", "release": row["release"], "package": package, "package_kind": "binary",
                "introduced": low, "fixed": until["fixed"], "status": "fixed", "source": dict(until["source"]),
            }, log)


def add(cve: str, rows: list[dict], after: dict, new: dict, log) -> None:
    old = next((r for r in rows if r["id"] == new["id"]), None)
    if old == new:
        return
    if old:
        log(f"{cve} {new['id']}: [{old['introduced']}, {old['fixed']}) -> [{new['introduced']}, {new['fixed']})")
        rows[rows.index(old)] = new
        return
    log(f"{cve} {new['id']}: new, {new['package']} [{new['introduced']}, {new['fixed']})")
    at = max(i for i, r in enumerate(rows) if r["id"] == after["id"] or r["id"].startswith(after["id"] + "-"))
    rows.insert(at + 1, new)


def rewrite(path: Path, detection: dict) -> None:
    """Replace the rows that changed and keep every other line of the file."""
    text = path.read_text()
    head, tail = re.split(r'(?m)(?<=^    "rows": \[\n)', text, maxsplit=1)
    end = tail.index("\n    ]")
    blocks = re.findall(r"(?ms)^      \{\n.*?^      \}", tail[:end])
    old = {json.loads(b)["id"]: b for b in blocks}
    out = []
    for row in detection["applicability"]["rows"]:
        block = old.get(row["id"])
        out.append(block if block and json.loads(block) == row else "      " + json.dumps(row, indent=2, ensure_ascii=False).replace("\n", "\n      "))
    path.write_text(head + ",\n".join(out) + tail[end:])
    assert json.loads(path.read_text()) == detection, path


def main() -> int:
    parser = argparse.ArgumentParser(description="Rows for builds of another release, made from published versions.")
    parser.add_argument("--write", action="store_true", help="change the detections")
    parser.add_argument("--cache", type=Path, help="directory that keeps the lists between two runs")
    parser.add_argument("cve", nargs="*")
    args = parser.parse_args()
    if args.cache:
        args.cache.mkdir(parents=True, exist_ok=True)
    lists, changes = Lists(args.cache), []

    def log(line: str) -> None:
        changes.append(line)
        print(line)

    for cve in args.cve or sorted({*DEB, *RHEL, *ALPINE}):
        path = ROOT / "content" / "detections" / f"{cve}.json"
        detection = json.loads(path.read_text())
        before = len(changes)
        if cve in DEB:
            deb_rows(cve, detection, lists, log)
        if cve in RHEL:
            rhel_rows(cve, detection, log)
        if cve in ALPINE:
            alpine_rows(cve, detection, log)
        if args.write and len(changes) > before:
            rewrite(path, detection)
    print(f"{len(changes)} rows {'changed' if args.write else 'would change'}")
    return 1 if changes and not args.write else 0


if __name__ == "__main__":
    sys.exit(main())
