#!/usr/bin/env python3
"""Every published version against the rows (docs/research/coverage.md, D5, "Rows").

Takes all versions that Debian and Ubuntu ever published of a source package
(snapshot.debian.org and the Launchpad API), puts each one on each release that
the detection has a row for, asks the scanner, and prints

  - every version that gets "not affected" and lacks the fix, as far as this
    script can tell. It knows that a version has the fix when it is at or above
    the fix of the release it was made for, at or above the version from which
    every later build has it, or named in the table with the reason;
  - every version that a release published for itself with the fix and that is
    called affected all the same.

Both lists have to be empty. A fixed build of another release that is called
affected is only counted: that is the known limit of the second rows
(lab/tools/other_builds.py).

    lab/tools/published_versions.py                      # all in the table
    lab/tools/published_versions.py CVE-2025-62168

usage: published_versions.py [--cache DIR] [CVE...]

Reads two public servers and nothing else. Exit status: 0 nothing to look at,
1 at least one version to look at, 2 usage or a broken scanner.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from other_builds import ROOT, Lists, below  # noqa: E402

# Per detection: the source packages, the packages of the machine, the version
# from which on every build has the fix, the first affected version, and the
# versions that are fine for another reason. "fixed" is one version, or one for
# each distribution or source package that is numbered on its own.
TABLE = {
    # Debian: security-tracker.debian.org. Upstream names 1.8.2 as the first one.
    "CVE-2021-3156": {"sources": ["sudo"], "packages": ["sudo"], "fixed": "1.9.5p1-1.1", "since": "1.8.2"},
    # Debian fixed unstable in 2.37-12 (3 October 2023). The builds 2.38-1 to -3
    # were in experimental without the fix, and 2.38-4 took the stable branch
    # again. Debian brought the flaw to 2.31 with 2.31-12, upstream to 2.34.
    # Ubuntu names 2.38-1ubuntu6, and its 2.37-0ubuntu2.1 is a fix for 23.04.
    "CVE-2023-4911": {"sources": ["glibc"], "packages": ["libc6", "libc-bin"], "fixed": {"debian": "2.38-4", "ubuntu": "2.38-1ubuntu6"},
                      "since": "2.31-12", "ubuntu_since": "2.34", "fine": [f"2.37-{n}" for n in range(12, 20)] + ["2.37-15.1", "2.37-0ubuntu2.1", "2.37-0ubuntu2.2"]},
    # From 2.0 on cups-browsed is a source package of its own in Ubuntu, and
    # cups-filters no longer has the daemon.
    "CVE-2024-47176": {"sources": ["cups-filters", "cups-browsed"], "packages": ["cups-browsed"],
                       "fixed": {"cups-filters": "1.28.17-5", "cups-browsed": "2.0.1-0ubuntu2.1"}, "ubuntu_only": ["cups-browsed"]},
    "CVE-2023-48795": {"sources": ["openssh"], "packages": ["openssh-server", "openssh-client"], "fixed": "1:9.6p1-1"},
    "CVE-2024-6387": {"sources": ["openssh"], "packages": ["openssh-server", "openssh-client"], "fixed": "1:9.7p1-7", "since": "1:8.5p1"},
    "CVE-2025-26465": {"sources": ["openssh"], "packages": ["openssh-server", "openssh-client"], "fixed": "1:9.9p2-1"},
    "CVE-2026-24061": {"sources": ["inetutils"], "packages": ["inetutils-telnetd"], "fixed": "2:2.7-2"},
    "CVE-2024-48990": {"sources": ["needrestart"], "packages": ["needrestart"], "fixed": "3.7-3.1"},
    # The project does not list Squid 2. The change log of 6.13-1ubuntu5 names the CVE.
    "CVE-2025-62168": {"sources": ["squid", "squid3"], "packages": ["squid", "squid-common"], "fixed": "7.2", "since": "3.0", "fine": ["6.13-1ubuntu5"]},
    "CVE-2026-42945": {"sources": ["nginx"], "packages": ["nginx", "nginx-common"], "fixed": "1.30.0-3"},
    "CVE-2026-9256": {"sources": ["nginx"], "packages": ["nginx", "nginx-common"], "fixed": "1.30.1-3"},
    # Ubuntu fixed this one while 21.10 was made, on another line than Debian.
    "CVE-2021-23017": {"sources": ["nginx"], "packages": ["nginx", "nginx-common"], "fixed": "1.18.0-6.1",
                       "fine": ["1.18.0-6ubuntu9", "1.18.0-6ubuntu10", "1.18.0-6ubuntu11.1"]},
    "CVE-2022-41741": {"sources": ["nginx"], "packages": ["nginx", "nginx-common"], "fixed": "1.22.1-1", "since": "1.1.3"},
    "CVE-2020-1472": {"sources": ["samba"], "packages": ["samba", "samba-libs"], "fixed": "2:4.13.2+dfsg-2"},
    "CVE-2025-10230": {"sources": ["samba"], "packages": ["samba", "samba-ad-dc", "samba-libs"], "fixed": "2:4.23.2+dfsg-1"},
    # Ubuntu calls 16.04 and 18.04 not affected. The change log of the backport
    # 254.26 names the CVE.
    "CVE-2025-4598": {"sources": ["systemd"], "packages": ["systemd", "systemd-coredump"], "fixed": "257.6-1", "ubuntu_since": "245.4-4ubuntu3",
                      "fine": ["254.26-1~bpo12+1"]},
}


def bound(cfg: dict, distro: str, source: str) -> str:
    fixed = cfg["fixed"]
    return fixed if isinstance(fixed, str) else fixed.get(source) or fixed[distro]


def affected(cfg: dict, fixes: dict, clean: set, distro: str, homes: set[str], source: str, version: str) -> bool | None:
    """Whether a build lacks the fix. None when the release it was made for has no row."""
    base = re.sub(r"~bpo[0-9]+.*$", "", version)
    since = cfg.get("ubuntu_since") if distro == "ubuntu" and "ubuntu_since" in cfg else cfg.get("since")
    if version in cfg.get("fine", []) or since and below(base, since) or not below(base, bound(cfg, distro, source)):
        return False
    if any((distro, home) in clean for home in homes):
        return False
    if any((distro, home) in fixes and not below(base, fixes[distro, home]) for home in homes):
        return False
    return None if distro == "debian" and homes - {""} and not any((distro, home) in fixes for home in homes) else True


def check(cve: str, lists: Lists, evaluator: str) -> int:
    cfg = TABLE[cve]
    path = ROOT / "content" / "detections" / f"{cve}.json"
    rows = [r for r in json.loads(path.read_text())["applicability"]["rows"] if r["ecosystem"] == "deb"]
    own = [r for r in rows if r["id"] == f"{r['distro']}-{r['release']}"]
    fixes = {(r["distro"], r["release"]): r["fixed"] for r in own if r["status"] == "fixed"}
    clean = {(r["distro"], r["release"]) for r in own if r["status"] == "not_affected"}
    todo = []
    for source in cfg["sources"]:
        for distro in ("debian", "ubuntu"):
            if distro == "debian" and source in cfg.get("ubuntu_only", []):
                continue
            published = lists.debian(source) if distro == "debian" else lists.ubuntu(source)
            homes: dict[str, set[str]] = {}
            for home, version in published:
                homes.setdefault(version, set()).add(home)
            releases = sorted({r["release"] for r in rows if r["distro"] == distro})
            todo += [(distro, release, source, version, homes[version]) for version in homes for release in releases]

    questions = "".join(json.dumps({
        "detection": str(path),
        "facts": {"os": {"id": distro, "version_id": release, "family": "debian"}, "product": {}, "unknown": [],
                  "pkg": {p: {"version": version, "source": source, "manager": "dpkg", "arch": "amd64"} for p in cfg["packages"]}},
    }) + "\n" for distro, release, source, version, _ in todo)
    p = subprocess.run([evaluator], input=questions, capture_output=True, text=True, check=False)
    answers = [json.loads(line)["verdict"] for line in p.stdout.splitlines()]
    if p.returncode != 0 or len(answers) != len(todo):
        raise RuntimeError(p.stderr.strip()[:300] or f"{len(answers)} answers to {len(todo)} questions")

    missed: dict[tuple, list[str]] = {}
    refused: dict[tuple, list[str]] = {}
    elsewhere = 0
    for (distro, release, source, version, homes), verdict in zip(todo, answers):
        lacks = affected(cfg, fixes, clean, distro, homes, source, version)
        if lacks and verdict in ("not_affected", "not_applicable"):
            missed.setdefault((distro, version, source), []).append(release)
        elif lacks is False and verdict not in ("not_affected", "version_unknown"):
            if release in homes and not below(version, fixes.get((distro, release), version)):
                refused.setdefault((distro, version, source), []).append(release)
            else:
                elsewhere += 1
    for title, found in (("lacks the fix and is called clean", missed), ("has the fix of its release and is called affected", refused)):
        for (distro, version, source), releases in found.items():
            print(f"  {title}: {distro} {', '.join(releases)}: {version} (source {source})")
    print(f"{cve}: {len(todo)} pairs of version and release, {len(missed)} versions wrongly clean, {len(refused)} wrongly affected on "
          f"their own release, {answers.count('version_unknown')} pairs version unknown, "
          f"{elsewhere} pairs with a build that is fixed for another release or older than the flaw and counts as affected")
    return len(missed) + len(refused)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare the rows with every version that Debian and Ubuntu published.")
    parser.add_argument("--cache", type=Path, help="directory that keeps the lists between two runs")
    parser.add_argument("cve", nargs="*")
    args = parser.parse_args()
    unknown = [c for c in args.cve if c not in TABLE]
    if unknown:
        parser.error(f"no entry in the table for {', '.join(unknown)}")
    if args.cache:
        args.cache.mkdir(parents=True, exist_ok=True)
    lists = Lists(args.cache)
    try:
        with tempfile.TemporaryDirectory(prefix="provaset-published-") as tmp:
            evaluator = f"{tmp}/evalmany"
            subprocess.run(["go", "build", "-o", evaluator, "./lab/tools/evalmany"], cwd=ROOT, check=True)
            found = [check(cve, lists, evaluator) for cve in args.cve or TABLE]
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as err:
        print(f"published_versions: {err}", file=sys.stderr)
        return 2
    return 1 if any(found) else 0


if __name__ == "__main__":
    sys.exit(main())
