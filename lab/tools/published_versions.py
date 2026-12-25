#!/usr/bin/env python3
"""Every published version against the rows (docs/research/coverage.md, D5, "Rows").

Takes all versions that Debian and Ubuntu ever published of a source package
(snapshot.debian.org and the Launchpad API), puts each one on each release that
the detection has a row for, and prints those that get "not affected" without a
reason that this script knows. It knows two: the version is at or above the fix
of the release it was published for, or its upstream version is at or above the
one that the project calls fixed. What remains is for a person to judge.

    make build
    lab/tools/published_versions.py CVE-2025-62168 7.2 squid squid squid3
    lab/tools/published_versions.py CVE-2026-42945 1.30.1 nginx-common nginx

usage: published_versions.py <CVE> <fixed upstream version> <binary package> <source package>...

Reads two public servers and nothing else. Exit status: 0 nothing to look at,
1 at least one version to look at, 2 usage.
"""

from __future__ import annotations

import concurrent.futures
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SERIES = {"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04", "questing": "25.10", "resolute": "26.04"}


def fetch(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=60) as r:
        time.sleep(0.5)
        return json.load(r)


def published(source: str) -> list[tuple[str, str, str]]:
    """(distribution, release or series, version). Debian's release is read from the version."""
    out = []
    for r in fetch(f"https://snapshot.debian.org/mr/package/{source}/")["result"]:
        v = r["version"]
        out.append(("debian", v.split("+deb")[1].split("u")[0] if "+deb" in v else "", v))
    url = f"https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name={source}&exact_match=true&ws.size=300"
    while url:
        page = fetch(url)
        for e in page["entries"]:
            series = e["distro_series_link"].rsplit("/", 1)[1]
            out.append(("ubuntu", SERIES.get(series, series), e["source_package_version"]))
        url = page.get("next_collection_link")
    return sorted(set(out))


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__.split("\n\n")[3], file=sys.stderr)
        return 2
    cve, upstream, binary, sources = argv[0], argv[1], argv[2], argv[3:]
    path = ROOT / "content" / "detections" / f"{cve}.json"
    rows = [r for r in json.loads(path.read_text())["applicability"]["rows"] if r["ecosystem"] == "deb"]
    fixes = {(r["distro"], r["release"]): r["fixed"] for r in rows if r["package_kind"] == "source" and binary in r.get("binaries", [binary])}
    todo = []
    for source in sources:
        for distro, home, version in published(source):
            for (row_distro, release), _ in fixes.items():
                if row_distro == distro:
                    todo.append((release, source, home, distro, version))

    def answer(item):
        release, source, _, distro, version = item
        facts = {"os": {"id": distro, "version_id": release, "family": "debian"}, "product": {}, "unknown": [],
                 "pkg": {binary: {"version": version, "source": source, "manager": "dpkg", "arch": "amd64"}}}
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(facts, f)
            f.flush()
            p = subprocess.run([ROOT / "bin" / "provaset", "eval", "--detection", path, "--facts", f.name], capture_output=True, text=True)
        return item, json.loads(p.stdout)["verdict"]

    def at_least(version: str, bound: str) -> bool:
        return subprocess.run(["dpkg", "--compare-versions", version, "ge", bound]).returncode == 0

    def has_fix(item) -> bool:
        _, _, home, distro, version = item
        fix = fixes.get((distro, home))
        return at_least(version, upstream) or bool(fix) and at_least(version, fix)

    found: dict[tuple[str, str, str], list[str]] = {}
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for item, verdict in pool.map(answer, todo):
            if verdict == "not_affected" and not has_fix(item):
                found.setdefault((item[3], item[1], item[4]), []).append(item[0])
    for (distro, source, version), releases in found.items():
        print(f"{distro} {', '.join(releases)}: {binary} {version} (source {source})")
    print(f"{len(todo)} pairs of version and release, {sum(map(len, found.values()))} to look at")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
