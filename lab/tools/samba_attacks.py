#!/usr/bin/env python3
"""Attacks on the conditions of CVE-2020-1472 and CVE-2025-10230.

Writes one smb.conf after the other into a lab container, asks Samba's own
parser what it makes of it, scans the container and compares. The dossiers
(content/dossiers/<ID>/break.md) name the rows by the names used here.

  docker run -d --name attack --network none <image of samba-u20-dc-default>
  lab/tools/samba_attacks.py --container attack
  lab/tools/samba_attacks.py --container attack --only 'nbsp-*,quoted-*'

A live scan takes some seconds for each row. With --rootfs the scanner reads
the unpacked export of the same container instead, which takes one:

  mkdir /tmp/attack
  docker export attack | lab/e2e.py --unpack /tmp/attack
  lab/tools/samba_attacks.py --container attack --rootfs /tmp/attack

Images: any fixture made from samba-trusty, samba-bionic, samba-focal or
samba-bookworm. They hold lab-samba-effective, which runs testparm (the parser
of smbd) and samba-tool testparm (that of the domain controller daemon). The
container needs no network, no Samba daemon is started, and the file that was
there is put back at the end.

A row is WRONG when Samba has the exposed settings and the scan says
affected_not_exposed. "not listed" is no mistake: the build is not affected,
and no setting changes that. "refused" means that Samba does not load the file
at all. Exit 1 when a row is wrong.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NBSP = "\u00a0"
DC = "server role = active directory domain controller"
PDC = "server role = classic primary domain controller"
HOOK = "wins hook = /usr/local/bin/wins-hook"
WINS = [DC, "wins support = yes", HOOK]


def conf(*lines: str, tail: str = "") -> bytes:
    return ("[global]\n" + "".join(f"\t{line}\n" for line in ("workgroup = LAB", *lines)) + tail).encode()


# On builds before 4.8 a missing or ignored line means auto. On later ones the
# unsafe line has to be there. So most attacks come in two forms: *-yes hides
# that a safe line does not count, *-after-no tries to override an unsafe one.
ATTACKS: dict[str, bytes] = {
    # ---- white space that only one of the two parsers takes for white space
    "nbsp-lead-yes": conf(DC, NBSP + "server schannel = yes"),
    "nbsp-lead-after-no": conf(DC, "server schannel = no", NBSP + "server schannel = yes"),
    "nbsp-before-equals-yes": conf(DC, "server schannel" + NBSP + "= yes"),
    "nbsp-inside-name-yes": conf(DC, "server" + NBSP + "schannel = yes"),
    "nbsp-before-value-yes": conf(DC, "server schannel =" + NBSP + "yes"),
    "nbsp-after-value-yes": conf(DC, "server schannel = yes" + NBSP),
    "nbsp-role": conf(DC, "server schannel = no", NBSP + "server role = standalone server"),
    "em-space-lead-yes": conf(DC, "\u2003server schannel = yes"),
    "next-line-lead-yes": conf(DC, "\u0085server schannel = yes"),
    "nbsp-wins-support": conf(*WINS, NBSP + "wins support = no"),
    "nbsp-wins-role": conf(*WINS, NBSP + "server role = standalone server"),
    "nbsp-wins-hook-empty": conf(*WINS, NBSP + "wins hook ="),
    "nbsp-section-yes": conf(DC, tail=f"[global{NBSP}]\n\tserver schannel = yes\n"),
    "nbsp-section-wins": conf(*WINS, tail=f"[{NBSP}global]\n\twins support = no\n"),
    "vertical-tab-in-name": conf(DC, "server\vschannel = no"),
    "form-feed-in-name": conf(DC, "server\fschannel = no"),
    "vertical-tab-lead": conf(DC, "\vserver schannel = no"),
    "crlf": conf(DC, "server schannel = no").replace(b"\n", b"\r\n"),
    "cr-in-line": conf(DC, "comment = a\rserver schannel = no"),
    "byte-order-mark": b"\xef\xbb\xbf" + conf(DC, "server schannel = no"),
    "zero-byte": conf(DC, "server schannel = no") + b"\0\n",
    # ---- quotes, comments and values
    "quoted-value-yes": conf(DC, 'server schannel = "yes"'),
    "quoted-value-after-no": conf(DC, "server schannel = no", 'server schannel = "yes"'),
    "quoted-name-yes": conf(DC, '"server schannel" = yes'),
    "quoted-role": conf(DC, "server schannel = no", 'server role = "standalone server"'),
    "quoted-section-yes": conf(DC, tail='["global"]\n\tserver schannel = yes\n'),
    "quoted-section-wins": conf(*WINS, tail='["global"]\n\twins support = no\n'),
    "quoted-wins-support": conf(*WINS, 'wins support = "no"'),
    "comment-value-yes": conf(DC, "server schannel = yes # comment"),
    "comment-value-yes-pdc": conf(PDC, "server schannel = yes # comment"),
    "comment-value-semicolon": conf(DC, "server schannel = yes ; comment"),
    "comment-value-role": conf(DC, "server schannel = no", "server role = standalone server # comment"),
    "comment-value-wins": conf(*WINS, "wins support = no # comment"),
    "value-comma": conf(DC, "server schannel = yes, always"),
    "value-two-words": conf(DC, "server schannel = yes no"),
    "value-split-yes": conf(DC, "server schannel = y es"),
    "value-split-no": conf(DC, "server schannel = n o"),
    "hook-semicolon": conf(DC, "wins support = yes", "wins hook = ;"),
    "hook-one-quote": conf(DC, "wins support = yes", "wins hook = '"),
    "wins-support-split": conf(DC, "wins support = y es", HOOK),
    # ---- roles
    "role-split": conf("server role = d c", "server schannel = no", "wins support = yes", HOOK),
    "role-ipa": conf("server role = IPA primary domain controller", "server schannel = no"),
    "logons-split-yes": conf("domain logons = y es", "server schannel = no"),
    "logons-split-true": conf("domain logons = t rue", "server schannel = no"),
    "logons-1": conf("domain logons = 1", "server schannel = no"),
    "logons-role-auto": conf("server role = auto", "domain logons = yes", "server schannel = no"),
    "logons-member": conf("server role = member server", "security = user", "domain logons = yes", "server schannel = no"),
    "logons-standalone": conf("server role = standalone server", "domain logons = yes", "server schannel = no"),
    "logons-ads": conf("security = ads", "realm = LAB.EXAMPLE", "domain logons = yes", "server schannel = no"),
    "logons-domain": conf("security = domain", "domain logons = yes", "server schannel = no"),
    # ---- order and sections
    "yes-then-no": conf(DC, "server schannel = yes", "server schannel = no"),
    "no-in-globals": conf(DC, "server schannel = yes", tail="[data]\n\tpath = /srv\n[globals]\n\tserver schannel = no\n"),
    "no-in-second-global": conf(DC, "server schannel = yes", tail="[data]\n\tpath = /srv\n[global]\n\tserver schannel = no\n"),
    "role-in-share": conf(DC, "server schannel = no", tail="[data]\n\tserver role = standalone server\n"),
    "role-in-globals": conf("server role = standalone server", tail="[globals]\n\tserver role = dc\n\tserver schannel = no\n"),
    "section-with-setting": f"[global] server schannel = no\n\t{DC}\n".encode(),
    "section-with-role": f"[global] {DC}\n\tserver schannel = no\n".encode(),
    "section-with-comment": f"[global] # main\n\t{DC}\n\tserver schannel = no\n".encode(),
    "section-not-closed": f"[global\n\t{DC}\n\tserver schannel = no\n".encode(),
    "name-with-section-yes": conf(DC, "global.server schannel = yes"),
    "name-with-section-and-share": conf(DC, "global.server schannel = x", tail="[data]\n\tserver schannel = yes\n"),
    "hook-empty-then-spelled": conf(DC, "wins support = yes", "wins hook =", "WinsHook = /x"),
    "wins-in-second-global": conf(DC, "wins support = no", HOOK, tail="[data]\n\tpath = /srv\n[GLOBAL]\n\twins support = yes\n"),
    # ---- a line that goes on, where the facts lose the backslash
    "continued-redacted-value": conf(DC, "client password = x \\", "server schannel = yes"),
    "continued-tls-keyfile": conf(DC, "tls keyfile = tls/key.pem \\", "server schannel = yes"),
    "continued-in-quotes": conf(DC, 'comment = "a \\', "server schannel = yes"),
    # The next four are named in the summary of the detections.
    "continued-behind-comment": conf(DC, "comment = x # y \\", "server schannel = yes"),
    "continued-no-equals-sign": conf(DC, "some words \\", "server schannel = yes"),
    "continued-set-again": conf(DC, "comment = x \\", "server schannel = yes", "comment = y"),
    "export-in-front": conf(DC, "server schannel = no", "export server role = standalone server"),
    "empty-file": b"",
}


def docker(*args: str, stdin: bytes | None = None) -> str:
    done = subprocess.run(["docker", *args], input=stdin, capture_output=True, check=False)
    if done.returncode != 0:
        sys.exit(f"docker {' '.join(args[:3])}: {done.stderr.decode('utf-8', 'replace').strip()}")
    return done.stdout.decode("utf-8", "replace")


def samba(container: str) -> dict[str, str]:
    """What Samba makes of the file: smbd's parser, and "refused" as the role when it does not load it."""
    out = docker("exec", container, "lab-samba-effective")
    found = dict(re.findall(r"(?m)^([a-z ]+)=\[?([^\]\n]*)", out))
    return {key: found.get(key, "") for key in ("role", "server schannel", "wins support", "wins hook")}


def exposed(got: dict[str, str]) -> dict[str, bool]:
    controller = got["role"] in ("ROLE_ACTIVE_DIRECTORY_DC", "ROLE_DOMAIN_PDC", "ROLE_DOMAIN_BDC", "ROLE_IPA_DC")
    return {
        "CVE-2020-1472": controller and got["server schannel"].lower() in ("no", "auto"),
        "CVE-2025-10230": got["role"] == "ROLE_ACTIVE_DIRECTORY_DC" and got["wins support"] == "Yes" and got["wins hook"] != "",
    }


def verdicts(target: str, binary: str, content: str) -> dict[str, str]:
    done = subprocess.run([binary, "scan", "--target", target, "--content", content], capture_output=True, check=False)
    try:
        report = json.loads(done.stdout)
    except ValueError:
        sys.exit(f"provaset scan: {done.stderr.decode('utf-8', 'replace').strip()}")
    return {finding["id"]: finding["verdict"] for host in report["targets"] for finding in host.get("findings", [])}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--container", required=True, help="a running container of a Samba fixture")
    parser.add_argument("--only", default="*", help="comma-separated names or patterns")
    parser.add_argument("--binary", default=str(ROOT / "bin" / "provaset"))
    parser.add_argument("--content", default=str(ROOT / "dist" / "content"))
    parser.add_argument("--rootfs", type=Path, help="scan this unpacked export of the container instead of the container")
    args = parser.parse_args()

    path = "/etc/samba/smb.conf"
    target = f"rootfs:{args.rootfs}" if args.rootfs else f"docker:{args.container}"
    write = ("exec", "-i", args.container, "sh", "-c", f"cat > {path}")
    before = subprocess.run(["docker", "exec", args.container, "cat", path], capture_output=True, check=True).stdout
    wrong = 0
    try:
        for name, text in ATTACKS.items():
            if not any(fnmatch.fnmatchcase(name, pattern) for pattern in args.only.split(",")):
                continue
            docker(*write, stdin=text)
            if args.rootfs:
                (args.rootfs / path[1:]).write_bytes(text)
            got = samba(args.container)
            found = verdicts(target, args.binary, args.content)
            truth = exposed(got)
            for cve, is_exposed in truth.items():
                verdict = found.get(cve, "not listed")
                bad = is_exposed and verdict == "affected_not_exposed"
                wrong += bad
                state = "exposed" if is_exposed else "refused" if got["role"] == "refused" else "not exposed"
                print(f"{'WRONG' if bad else 'ok':5}  {name:28} {cve:14}  Samba: {state:11}  scan: {verdict}", flush=True)
    finally:
        docker(*write, stdin=before)
    print(f"{wrong} wrong")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
