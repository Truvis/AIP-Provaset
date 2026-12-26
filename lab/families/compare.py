#!/usr/bin/env python3
"""Our list of flaws against the one of the package manager, on the official images.

    python3 lab/families/compare.py --scanner bin/provaset --content dist/content almalinux:9.2 opensuse/leap:16.0

For every image a container is started, the package manager loads its own data,
and both are asked: the package manager which CVEs an update would repair, and
the scanner which CVEs the machine has. Then all updates are installed and both
are asked again. The container is called provaset-plf-compare, or what PLF_NAME
says when two runs share a machine, and is removed at once.

Some repositories have no advisories: those of the SUSE images, of Tumbleweed and
of Azure Linux. There the change logs of the packages answer. A CVE that is in the
log after the update and was not in it before is one that the update has repaired.

What the two may disagree about, and what the script does with it:

    missed      the package manager offers an update for a CVE and the scanner does
                not call the machine affected. This is the mistake that must not
                happen. The script ends with 1 when there is one
    unsure      the same, and the scanner says that it does not know
    denied      the change log names a CVE, and the feed says that this package never had it
                on this release. The update has then brought a newer version of the
                software, with repairs for flaws that the old one did not have. A person
                has to look at each of them: the script prints them all
    silent      the change log names a CVE, and no row of this release does. A feed that names
                only updates (SUSE) cannot say "never had it", so what would be "denied" with
                another feed is silence here. The scanner says nothing about these, and must
                not say "not affected" (internal/rows/fixesonly_test.go). A person has to
                look at each of them: the script prints them all
    fixed       the package manager offers an update for a CVE that the installed build
                has fixed already, by the rows of Red Hat (--redhat). Rocky Linux
                lists old advisories with the newest build of a package
    more        the scanner knows a flaw without an update, or an update that is not
                in the repositories of the image

It needs Docker and the network, so it is no part of the ordinary tests. A proxy
in HTTPS_PROXY and a bundle of certificates in PLF_CA are given to the containers.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
NAME = os.environ.get("PLF_NAME", "provaset-plf-compare")

# What each package manager is asked. "load" brings its data, "list" prints lines
# with a CVE id and the package, "update" installs everything.
MANAGERS = {
    "dnf": {
        # The scanner lists directories with find, which the image of Amazon Linux 2023 lacks and every machine has.
        "setup": "grep -q sslcacert /etc/dnf/dnf.conf || echo sslcacert=/ca.crt >> /etc/dnf/dnf.conf; command -v find >/dev/null || dnf -q -y install findutils",
        "load": "dnf -q -y makecache",
        # Fedora has dnf 5 and names the CVEs in the titles of bugs.
        "list": "if dnf --version | grep -q '^dnf5'; then dnf -q advisory info --security; else dnf -q updateinfo list --security --with-cve; fi",
        # Old images do not have the keys that newer packages are signed with. Nothing of a container is used afterwards.
        "update": "dnf -q -y --nobest --nogpgcheck update",
    },
    "yum": {
        "setup": "grep -q sslcacert /etc/yum.conf || echo sslcacert=/ca.crt >> /etc/yum.conf",
        "load": "yum -q -y makecache",
        "list": "yum -q updateinfo list cves",
        "update": "yum -q -y --nogpgcheck update",
    },
    "zypper": {
        "setup": "cp /ca.crt /etc/pki/trust/anchors/plf.pem 2>/dev/null; update-ca-certificates >/dev/null 2>&1; true",
        "load": "zypper -q --non-interactive --gpg-auto-import-keys refresh",
        "list": "zypper -q --non-interactive list-patches --cve",
        "all": "zypper -q --non-interactive list-patches --all --cve",
        "update": "zypper -q --non-interactive patch --with-update --no-recommends --auto-agree-with-licenses; rc=$?; "
                  "if [ $rc = 103 ]; then zypper -q --non-interactive patch --with-update --no-recommends --auto-agree-with-licenses; fi; true",
    },
    "tdnf": {
        # tdnf asks each repository for its certificates and does not look at its own file.
        "setup": r"cat /ca.crt >> /etc/pki/tls/certs/ca-bundle.crt 2>/dev/null; sed -i 's|^enabled=1.*|&\nsslcacert=/ca.crt|' /etc/yum.repos.d/*.repo",
        "load": "tdnf -q -y makecache",
        "list": "tdnf -q updateinfo list 2>/dev/null; true",
        "all": "tdnf -q updateinfo list 2>/dev/null; true",
        "update": "tdnf -q -y --nogpgcheck update",
    },
}


def sh(*argv: str, check: bool = True, timeout: int = 1500) -> str:
    done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)[:160]}: {done.returncode}: {(done.stderr or done.stdout).strip()[-400:]}")
    return done.stdout


def inside(command: str, check: bool = True) -> str:
    return sh("docker", "exec", NAME, "sh", "-c", command, check=check)


def start(image: str) -> None:
    argv = ["docker", "run", "-d", "--rm", "--name", NAME, "--network", "host", "--entrypoint", "sleep"]
    if proxy := os.environ.get("HTTPS_PROXY"):
        argv += ["-e", f"HTTPS_PROXY={proxy}", "-e", f"https_proxy={proxy}"]
    argv += ["-v", f"{os.environ.get('PLF_CA', '/etc/ssl/certs/ca-certificates.crt')}:/ca.crt:ro", image, "7200"]
    sh(*argv)


LOGS = r"""for p in $(rpm -qa --qf '%{NAME}\n' | sort -u); do rpm -q --changelog "$p" | grep -oE 'CVE-[0-9]{4}-[0-9]{4,}' | sort -u | sed "s/^/$p /"; done"""


def logged() -> dict[str, set[str]]:
    """CVE -> the installed packages whose change log names it."""
    out: dict[str, set[str]] = defaultdict(set)
    for line in inside(LOGS).splitlines():
        name, _, cve = line.partition(" ")
        out[cve].add(name)
    return out


def scan(scanner: str, content: str, into: Path, offline: bool = False) -> dict:
    target = f"docker:{NAME}"
    if offline:
        # Only what a scan of a mounted disk needs: the release and the list of packages.
        root = into.with_suffix(".root")
        (root / "etc").mkdir(parents=True)
        (root / "etc/os-release").write_text(inside("cat /etc/os-release"))
        for path in ("var/lib/rpm", "usr/lib/sysimage/rpm"):
            if inside(f"if [ -d /{path} ] && [ ! -L /{path} ]; then echo yes; fi").strip():
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                sh("docker", "cp", f"{NAME}:/{path}", str(root / path))
        target = f"rootfs:{root}"
    done = subprocess.run([scanner, "scan", "--target", target, "--content", content, "--output", str(into)], capture_output=True, text=True)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"scan: {done.stderr[-400:]}")
    return json.loads(into.read_text())["targets"][0]


def offered(text: str) -> dict[str, set[str]]:
    """CVE -> the rest of the lines that name it."""
    out: dict[str, set[str]] = defaultdict(set)
    for line in text.splitlines():
        for cve in CVE.findall(line):
            out[cve].add(" ".join(line.replace("|", " ").split()))
    return out


class RedHat:
    """What the rows of Red Hat say about the builds of a rebuild. Only to explain differences."""

    def __init__(self, directory: Path | None) -> None:
        self.directory = directory

    def has_fixed(self, cves: list[str], theirs: dict[str, set[str]]) -> set[str]:
        """The CVEs whose fixed version is in every installed build that an offered update would replace."""
        release = inside(". /etc/os-release; echo $ID $VERSION_ID").split()
        if self.directory is None or not cves or release[0] not in ("rocky", "almalinux"):
            return set()
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pipeline"))
        from provaforge import versions

        fixed: dict[tuple[str, str], str] = {}
        with gzip.open(self.directory / f"rhel-{release[1].split('.')[0]}.jsonl.gz", "rt", encoding="utf-8") as handle:
            next(handle)
            for text in handle:
                line = json.loads(text)
                if "module" not in line and "package_kind" not in line:
                    fixed.update(((line["package"], i), v) for v, ids in line.get("fixed", {}).items() for i in ids)
        installed = {}
        for text in inside(r'rpm -qa --qf "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n"').splitlines():
            name, version, source = text.split("\t")
            installed[name] = (re.sub(r"-[^-]+-[^-]+\.src\.rpm$", "", source), version.removeprefix("(none):"))
        out = set()
        for cve in cves:
            names = {re.sub(r"-(?:[0-9]+:)?[^-]+-[^-]+$", "", word) for line in theirs[cve] for word in line.split()[2:3]} & installed.keys()
            bounds = [(installed[n][1], fixed.get((installed[n][0], cve[4:]))) for n in names]
            if bounds and all(b is not None and versions.compare(versions.RPM, v, b) >= 0 for v, b in bounds):
                out.add(cve)
        return out


def denied(content: str, target: dict, cves: list[str], theirs: dict[str, set[str]]) -> tuple[set[str], set[str]]:
    """The CVEs that the rows of the release call "not affected" for every package whose log names them, and
    those that a feed of updates does not name for any of them."""
    out: set[str] = set()
    files = [Path(content) / f for f in (target.get("row_data") or {}).get("files", []) if (Path(content) / f).is_file()]
    never: dict[str, set[str]] = defaultdict(set)
    named: dict[str, set[str]] = defaultdict(set)
    updates_only = False
    for file in files:
        with gzip.open(file, "rt", encoding="utf-8") as handle:
            updates_only = json.loads(next(handle))["feed"] == "suse-osv" or updates_only
            for text in handle:
                line = json.loads(text)
                for cve in line.get("not_affected", []):
                    never[f"CVE-{cve}"].add(line["package"])
                for status in ("fixed", "fixed_subscription"):
                    for ids in line.get(status, {}).values():
                        for cve in ids:
                            named[f"CVE-{cve}"].add(line["package"])
    silent: set[str] = set()
    for cve in cves:
        names = {line.rpartition(" ")[2] for line in theirs[cve] if " log of " in line}
        if names and names <= never[cve]:
            out.add(cve)
        elif names and updates_only and not names & named[cve]:
            silent.add(cve)
    return out, silent


def compare(label: str, target: dict, theirs: dict[str, set[str]], show: int, redhat: RedHat, content: str) -> dict:
    ours: dict[str, str] = {}
    for f in target["findings"]:
        for name in [f["id"], *(f.get("aliases") or [])]:
            if CVE.fullmatch(name):
                ours[name] = f["verdict"]
    affected = {c for c, verdict in ours.items() if verdict in ("exposed", "potential", "affected_exposure_unknown", "affected_not_exposed")}
    unsure = {c for c, verdict in ours.items() if verdict == "version_unknown"}
    missed = sorted(set(theirs) - affected - unsure)
    fixed = redhat.has_fixed(missed, theirs)
    never, silent = denied(content, target, missed, theirs)
    silent -= {c for c, verdict in ours.items() if verdict == "not_affected"}  # that would be a word where there must be none
    missed = [c for c in missed if c not in fixed | never | silent]
    row = {
        "image": label, "theirs": len(theirs), "ours": len(affected), "both": len(set(theirs) & affected), "missed": len(missed), "denied": len(never), "silent": len(silent), "fixed": len(fixed),
        "unsure": len(set(theirs) & unsure), "more": len(affected - set(theirs)), "unknown": len(unsure - set(theirs)),
    }
    print("  " + "  ".join(f"{k} {v}" for k, v in row.items()), flush=True)
    for cve in missed[:show]:
        print(f"    MISSED {cve}: {'; '.join(sorted(theirs[cve])[:3])[:200]}")
    for word, group in (("denied", never), ("silent", silent)):
        for cve in sorted(group):
            print(f"    {word} {cve}: {'; '.join(sorted(theirs[cve]))[:200]}")
    more = sorted(affected - set(theirs))
    by_id = {f["id"]: f for f in target["findings"]}
    for cve in more[:show]:
        f = by_id.get(cve, {})
        print(f"    more {cve}: {f.get('package')} {f.get('installed_version')}, fixed in {f.get('fixed_version') or 'nothing yet'}")
    for reason in target.get("incomplete") or []:
        print(f"    note: {reason[:200]}")
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("images", nargs="+")
    parser.add_argument("--scanner", default="bin/provaset")
    parser.add_argument("--content", default="dist/content")
    parser.add_argument("--show", type=int, default=5, help="how many differences of each kind to print")
    parser.add_argument("--before", default="", metavar="COMMAND", help="run this in the container first, for example: echo latest > /etc/dnf/vars/releasever")
    parser.add_argument("--newer", default="", metavar="IMAGE", help="for an image without repositories: a newer image of the same release, whose change logs answer in place of an update")
    parser.add_argument("--offline", action="store_true", help="scan a copy of the package list. Then an installed kernel counts, which does not run in a container")
    parser.add_argument("--no-update", action="store_true", help="do not install the updates and ask a second time")
    parser.add_argument("--out", type=Path, help="write the counts to this file as JSON")
    parser.add_argument("--redhat", type=Path, help="directory with rows/rhel-*.jsonl.gz, to explain what Rocky Linux offers")
    args = parser.parse_args()
    redhat = RedHat(args.redhat)
    rows = []
    with tempfile.TemporaryDirectory(prefix="provaset-plf-") as tmp:
        for image in args.images:
            print(image, flush=True)
            try:
                newer: dict[str, set[str]] = {}
                if args.newer:
                    start(args.newer)
                    newer = logged()
                    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
                start(image)
                if args.newer:
                    logs, had = logged(), set(inside(r"rpm -qa --qf '%{NAME}\n'").split())
                    new = {cve: {f"{cve} log of {n}" for n in fresh} for cve, names in newer.items() if (fresh := (names & had) - logs.get(cve, set()))}
                    rows.append(compare(f"{image}, by the change logs of {args.newer}", scan(args.scanner, args.content, Path(tmp) / "a.json", args.offline), new, args.show, redhat, args.content))
                    continue
                manager = next(m for m in ("zypper", "tdnf", "dnf", "yum") if subprocess.run(["docker", "exec", NAME, "sh", "-c", f"command -v {m}"], capture_output=True).returncode == 0)
                do = MANAGERS[manager]
                if args.before:
                    inside(args.before)
                inside(do["setup"])
                inside(do["load"])
                first = scan(args.scanner, args.content, Path(tmp) / "a.json", args.offline)
                by_log = manager in ("zypper", "tdnf") and not CVE.search(inside(do["all"], check=False))
                if by_log and args.no_update:
                    raise RuntimeError("the repositories have no advisories, and the change logs need the update")
                if not by_log:
                    rows.append(compare(f"{image} as it is", first, offered(inside(do["list"])), args.show, redhat, args.content))
                if not args.no_update:
                    before, logs = inside("rpm -qa | sort"), logged() if by_log else {}
                    had = set(inside(r"rpm -qa --qf '%{NAME}\n'").split())  # a package that came with the update had no flaw to repair
                    inside(do["update"])
                    changed = inside("rpm -qa | sort") != before
                    if by_log and not changed:
                        raise RuntimeError("the update has changed no package, so the change logs show nothing")
                    if by_log:
                        new = {cve: {f"{cve} log of {n}" for n in fresh} for cve, names in logged().items() if (fresh := (names & had) - logs.get(cve, set()))}
                        rows.append(compare(f"{image} as it is, by change logs", first, new, args.show, redhat, args.content))
                    elif rows[-1]["theirs"] and not changed:
                        raise RuntimeError("the update has changed no package")
                    shutil.rmtree(Path(tmp) / "a.root", ignore_errors=True)
                    rows.append(compare(f"{image} updated", scan(args.scanner, args.content, Path(tmp) / "b.json", args.offline), {} if by_log else offered(inside(do["list"])), args.show, redhat, args.content))
            except (RuntimeError, StopIteration, subprocess.TimeoutExpired) as exc:
                print(f"  not compared: {type(exc).__name__}: {exc}")
                rows.append({"image": image, "error": str(exc)[:300]})
            finally:
                subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
                for rest in Path(tmp).glob("*.root"):
                    shutil.rmtree(rest, ignore_errors=True)
    if args.out:
        args.out.write_text(json.dumps(rows, indent=1) + "\n")
    return 1 if any(r.get("missed") for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
