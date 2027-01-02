#!/usr/bin/env python3
"""The ways into devices against real programs: vcsim, the simulator of VMware, snmpd of Net-SNMP, MiniDLNA, and the shell of VyOS.

    lab/devices/real.py --provaset bin/provaset [--ca FILE]

Every container is started by this script with the prefix provaset-wd-, listens on this computer only, and is removed at
the end. snmpd answers with the numbers and the texts of a maker (snmpd "override"), and with its own code for the login,
the checksum, the encryption and the clock. So this shows that the client speaks SNMPv3 as a program that somebody else
wrote. It shows nothing about a FortiGate.

VyOS is the image that its makers published at Docker Hub. It runs without any extra right and without its services: only
its own command line is asked, over an SSH server in the same container.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREFIX = "provaset-wd-"
MARK = "PVS-MARKER-7431"
IMAGE = PREFIX + "snmpd"
M = "1.3.6.1.4.1."
FORTIGATE = {"id": M + "12356.101.1.9001", "descr": "head office", "own": {M + "12356.101.4.1.1.0": "v7.4.13,build2933,260929 (GA.M)", "1.3.6.1.2.1.47.1.1.1.1.13.1": "FGT_900G"}}
SNMP = (  # (name, algorithm of the checksum, what the device says, what is expected)
    ("fortigate-sha256", "SHA-256", FORTIGATE, ("fortios", "7.4.13")),
    ("fortigate-sha1", "SHA", FORTIGATE, ("fortios", "7.4.13")),
    ("fortigate-sha224", "SHA-224", FORTIGATE, ("fortios", "7.4.13")),
    ("fortigate-sha384", "SHA-384", FORTIGATE, ("fortios", "7.4.13")),
    ("fortigate-sha512", "SHA-512", FORTIGATE, ("fortios", "7.4.13")),
    ("synology", "SHA", {"id": M + "8072.3.2.10", "descr": f"Linux {MARK} 4.4.302+", "own": {M + "6574.1.5.1.0": "DS920+", M + "6574.1.5.3.0": "DSM 7.2-69057"}}, ("dsm", "7.2-69057")),
    ("ios", "SHA-256", {"id": M + "9.1.1208", "descr": "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E0a, RELEASE SOFTWARE (fc1)", "own": {}}, ("ios", "15.2(7)E0a")),
    ("nobody-knows", "SHA-256", {"id": M + "99999.1", "descr": MARK, "own": {}}, None),
)


def docker(*words: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *words], capture_output=True, text=True, timeout=300, check=False)
    if check and done.returncode:
        raise SystemExit(f"docker {' '.join(words[:3])}: {done.stderr.strip()[-600:]}")
    return done.stdout.strip()


def port(name: str, inside: str) -> int:
    return int(docker("port", name, inside).splitlines()[0].rpartition(":")[2])


class Lab:
    def __init__(self, scanner: Path, directory: Path) -> None:
        self.scanner, self.directory, self.names, self.bad = scanner, directory, [], 0

    def start(self, name: str, *words: str) -> str:
        name = PREFIX + name
        docker("rm", "-f", name, check=False)
        self.names.append(name)
        docker("run", "-d", "--name", name, "--memory", "256m", *words)
        return name

    def end(self) -> None:
        for name in self.names:
            docker("rm", "-f", name, check=False)

    def facts(self, target: str, devices: str = "") -> tuple[dict, str]:
        """The document and the messages. An error gives an empty document."""
        file = self.directory / "devices.yaml"
        file.write_text("version: 1\ndevices:\n" + (f"  - target: {target}\n{devices}" if devices else "  []\n"))
        done = subprocess.run([str(self.scanner), "facts", "--target", target, "--devices", str(file)], capture_output=True, text=True, timeout=120, check=False)
        if MARK in done.stdout + done.stderr:
            self.say("a marked text came out", False)
        return (json.loads(done.stdout) if done.returncode == 0 else {}), done.stderr

    def say(self, text: str, good: bool) -> None:
        self.bad += not good
        print(("ok    " if good else "WRONG ") + text)


def known(facts: dict) -> object:
    """Whether a person has named the certificate, the key or the engine of the device."""
    return facts.get("device", {}).get("approved")


def vmware(lab: Lab) -> None:
    for name, more, system in (("vcsim-vcenter", (), "vcenter"), ("vcsim-esxi", ("-esx",), "esxi")):
        container = lab.start(name, "-p", "127.0.0.1::8989", "vmware/vcsim:latest", "-l", "0.0.0.0:8989", *more)
        time.sleep(2)
        target = f"api+vsphere://127.0.0.1:{port(container, '8989/tcp')}"
        facts, said = lab.facts(target)
        pin = re.search(r"sha256/[A-Za-z0-9+/=]{44}", said)
        lab.say(f"{name}, nobody has named its certificate: {facts.get('os', {}).get('version_id')}", bool(pin) and facts["os"]["id"] == system and known(facts) is False)
        facts, _ = lab.facts(target, f"    certificate: {pin.group(0) if pin else ''}\n")
        lab.say(f"{name}, its certificate is named", known(facts) is True)
        facts, said = lab.facts(target, "    certificate: sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
        lab.say(f"{name}, another certificate than the named one", not facts and "another identity" in said)


def snmp(lab: Lab, ca: Path | None) -> None:
    with tempfile.TemporaryDirectory() as context:
        shutil.copyfile(HERE / "snmpd" / "Dockerfile", Path(context) / "Dockerfile")
        if ca:
            shutil.copyfile(ca, Path(context) / "ca.crt")
        proxy = os.environ.get("HTTPS_PROXY", "")
        docker("build", "-q", "--network", "host", "--build-arg", f"HTTPS_PROXY={proxy}", "--build-arg", f"HTTP_PROXY={proxy}", "-t", IMAGE, context)
    first, second = MARK + secrets.token_hex(12), MARK + secrets.token_hex(12)
    for name, algorithm, device, expected in SNMP:
        conf = lab.directory / f"{name}.conf"
        lines = [f"createUser provaset {algorithm} {first} AES {second}", "rouser provaset authPriv .1", f"sysdescr {device['descr']}", f"sysobjectid {device['id']}"]
        lines += [f'override {oid} octet_str "{text}"' for oid, text in device["own"].items()]
        if "1.3.6.1.2.1.47.1.1.1.1.13.1" in device["own"]:
            lines.append("override 1.3.6.1.2.1.47.1.1.1.1.5.1 integer 3")
        conf.write_text("\n".join(lines) + "\n")
        container = lab.start("snmpd-" + name, "-p", "127.0.0.1::161/udp", "-v", f"{conf}:/etc/snmp/snmpd.conf:ro", IMAGE, "snmpd", "-f", "-Lo", "-C", "-c", "/etc/snmp/snmpd.conf", "udp:161")
        time.sleep(1)
        target = f"snmp://provaset@127.0.0.1:{port(container, '161/udp')}"
        (lab.directory / "auth").write_text(first + "\n")
        (lab.directory / "privacy").write_text(second + "\n")
        for secret in ("auth", "privacy"):
            (lab.directory / secret).chmod(0o600)
        kind = {"SHA": "sha1"}.get(algorithm, algorithm.lower().replace("-", ""))
        user = f"    auth: {kind}\n    auth_secret_file: auth\n    privacy_secret_file: privacy\n"
        facts, said = lab.facts(target, user)
        engine = re.search(r"engine id is ([0-9a-f]{10,64})", said)
        lab.say(f"snmpd {name}, nobody has named its engine", not facts and bool(engine))
        user = f"    engine_id: {engine.group(1) if engine else '00' * 5}\n" + user
        facts, said = lab.facts(target, user)
        if expected is None:
            lab.say(f"snmpd {name}: {said.strip()[-120:]}", not facts and "does not know its kind" in said)
            continue
        got = (facts.get("os", {}).get("id"), facts.get("os", {}).get("version_id"))
        lab.say(f"snmpd {name}: {got[0]} {got[1]}, model {facts.get('device', {}).get('model')}{'' if facts else ' ' + said.strip()[-200:]}", got == expected and bool(known(facts)))
        if name == "fortigate-sha256":
            facts, said = lab.facts(target, user.replace("auth: sha256", "auth: sha512"))
            lab.say(f"snmpd {name} with another checksum: {said.strip()[-100:]}", not facts and "refused" in said)
            (lab.directory / "auth").write_text(MARK + "-another-secret\n")
            facts, said = lab.facts(target, user)
            lab.say(f"snmpd {name} with a wrong secret: {said.strip()[-100:]}", not facts and "refused" in said)


def upnp(lab: Lab) -> None:
    """MiniDLNA under the name of a router: a real program that answers the search and serves its description."""
    conf = lab.directory / "minidlna.conf"
    for name, model in (("dir-820l", "DIR-820L"), ("nas", "DIR-820L rev B")):
        conf.write_text(f"port=8200\nmedia_dir=/media\nfriendly_name={MARK}\nserial={MARK}\nmodel_name={model}\ndb_dir=/tmp\nlog_dir=/tmp\n")
        conf.chmod(0o644)
        container = lab.start(f"upnp-{name}", "-v", f"{conf}:/etc/minidlna.conf:ro", IMAGE, "minidlnad", "-S", "-P", "/tmp/pid")
        time.sleep(3)
        address = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
        facts, said = lab.facts(f"upnp://{address}:8200/rootDesc.xml")
        device = facts.get("device", {})
        lab.say(f"MiniDLNA as {model}: {device.get('model') or said.strip()[-200:]}", device.get("model") == model and known(facts) is False and not facts["os"].get("version_id"))


START = """#!/bin/bash
useradd -m -s /bin/vbash -g users -G "$1" provaset
mkdir -p /home/provaset/.ssh /run/sshd
cp /key.pub /home/provaset/.ssh/authorized_keys
chown -R provaset /home/provaset/.ssh
usermod -p '*' provaset
ssh-keygen -A > /dev/null
sleep 1
touch /before
exec /usr/sbin/sshd -D -e -f /dev/null -o HostKey=/etc/ssh/ssh_host_ed25519_key -o StrictModes=no
"""


def vyos(lab: Lab) -> None:
    key, start = lab.directory / "key", lab.directory / "start.sh"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)], check=True)
    start.write_text(START)
    start.chmod(0o755)
    for name, groups in (("vyos", "adm,sudo,users,vyattacfg"), ("vyos-operator", "operator")):
        container = lab.start(name, "-p", "127.0.0.1::22", "-v", f"{key}.pub:/key.pub:ro", "-v", f"{start}:/start.sh:ro", "--entrypoint", "/start.sh", "vyos/image:1.3", groups)
        time.sleep(4)
        target = f"ssh+vyos://provaset@127.0.0.1:{port(container, '22/tcp')}"
        user = "    key_file: key\n"
        facts, said = lab.facts(target, user)
        shown = re.search(r"SHA256:[A-Za-z0-9+/]{43}", said)
        lab.say(f"{name}, nobody has named its key", not facts and bool(shown))
        facts, said = lab.facts(target, f"    host_key: {shown.group(0) if shown else ''}\n" + user)
        if groups == "operator":
            # This account needs a password for the command, and nobody gives one. So the version is unknown.
            why = [u["reason"] for u in facts.get("unknown", []) if u["path"] == "device.version"]
            lab.say(f"{name}: {why}", bool(why) and not facts["os"].get("version_id"))
        else:
            lab.say(f"{name}: {facts.get('os', {}).get('version_id')} {'' if facts else said.strip()[-200:]}", facts.get("os", {}).get("version_id") == "1.3.0-epa3")
        changed = docker("exec", container, "find", "/home", "/etc", "/config", "/tmp", "/opt", "/var/lib", "-newer", "/before", "-type", "f", check=False)
        lab.say(f"{name}, files that are newer than the start: {changed or 'none'}", not changed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--provaset", type=Path, required=True)
    parser.add_argument("--ca", type=Path, help="certificate of a proxy, for the build of the image")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix=PREFIX) as directory:
        os.chmod(directory, 0o755)
        lab = Lab(args.provaset.resolve(), Path(directory))
        try:
            vmware(lab)
            snmp(lab, args.ca)
            upnp(lab)
            vyos(lab)
        finally:
            lab.end()
    print(f"{lab.bad} wrong")
    return 1 if lab.bad else 0


if __name__ == "__main__":
    sys.exit(main())
