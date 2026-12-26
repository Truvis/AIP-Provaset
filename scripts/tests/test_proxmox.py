#!/usr/bin/env python3
"""Tests of scripts/proxmox/ without a Proxmox VE server, without root and without a network.

    python3 scripts/tests/test_proxmox.py        (or: make check-scripts)

The scripts run on a terminal of their own against stand-ins for qm, pvesh,
pvesm and the other commands of the server. The stand-in for qm knows the
options that the scripts use, with the values that the manual pages of Proxmox
VE 8.3 allow (qm.1, pvesm.1, pvesh.1), and refuses everything else. It keeps
the machines in files, like the server does. So the tests show what the scripts
do and what they refuse. docs/PROXMOX_LAB.md says what was tried with the real
programs.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts/proxmox"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDd9mUzLsxL7NqFXisIy3qCHmHfGgZbtXvyl5Hm8ridj"
HOST_KEY = "SHA256:" + "k" * 43
GB = 1048576  # in KiB, the unit of pvesm
NAMES = ["provaset-lab", "provaset-old-debian", "provaset-rocky"]
# What the stand-in for curl gives, in the place of the three systems.
IMAGES = [b"ubuntu", b"debian", b"rocky"]

FAKE = r'''#!@PYTHON@ -ES
import fcntl, json, os, pathlib, re, shutil, sys
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
fake, top = pathlib.Path(os.environ["FAKE"]), pathlib.Path(os.environ["PROVASET_LAB_TOP"])
lock = open(fake / "lock", "w"); fcntl.flock(lock, fcntl.LOCK_EX)
with open(fake / "calls", "a") as log: log.write(json.dumps([name, *args]) + "\n")
state = json.loads((fake / "state.json").read_text())
# What somebody else does on the server while the script works: a file that appears with a certain command.
for event in [e for e in state["meanwhile"] if e[0] in " ".join([name, *args])]:
    state["meanwhile"].remove(event); (top / event[1]).parent.mkdir(parents=True, exist_ok=True); (top / event[1]).write_text(event[2])
if name == "qm" and args[0] == "start" and os.path.exists("/proc/self/fd/9"): state.setdefault("got_lock", []).append(args[1])
conf_dir = top / "etc/pve/qemu-server"

def save():
    # In one step: the scripts end the stand-in for socat when they have heard enough.
    (fake / f"new.{os.getpid()}").write_text(json.dumps(state)); os.replace(fake / f"new.{os.getpid()}", fake / "state.json")
def die(text, code=255): save(); print(text, file=sys.stderr); sys.exit(code)
def done(text=""):
    save()
    if text: print(text)
    sys.exit(0)
def need(condition, text):
    if not condition: die("400 Parameter verification failed.\n" + text + ": " + " ".join(args))

BOOL = r"[01]"
NUMBER = r"\d+"
OPTIONS = {
    "create": {"name": r"[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?", "tags": r"[a-z0-9_][a-z0-9_+.-]*(;[a-z0-9_][a-z0-9_+.-]*)*",
               "description": r"[ -~]{1,8192}", "ostype": "other|wxp|w2k|w2k3|w2k8|wvista|win7|win8|win10|win11|l24|l26|solaris",
               "cpu": "kvm64|host|max|x86-64-v2|x86-64-v2-AES|x86-64-v3|x86-64-v4", "cores": r"[1-9]\d*", "cpuunits": r"[1-9]\d*", "memory": r"[1-9]\d+",
               "balloon": NUMBER, "onboot": BOOL, "scsihw": "lsi|lsi53c810|virtio-scsi-pci|virtio-scsi-single|megasas|pvscsi", "serial0": "/dev/.+|socket",
               "net0": "card", "net1": "card"},
    "set": {"scsi0": "disk", "scsi1": "disk", "boot": r"order=(scsi|net)\d+(;(scsi|net)\d+)*"},
    "destroy": {"purge": BOOL, "destroy-unreferenced-disks": BOOL},
    "snapshot": {"description": r".+", "vmstate": BOOL},
    "start": {}, "stop": {}, "status": {}, "config": {}, "list": {}, "listsnapshot": {}, "resize": {},
}

def card(value):
    parts = dict(p.split("=", 1) for p in value.split(","))
    need(set(parts) <= {"virtio", "bridge", "tag", "firewall"}, "unknown part of a card")
    need(re.fullmatch(r"[0-9A-Fa-f][02468ACEace](:[0-9A-Fa-f]{2}){5}", parts.get("virtio", "")), "not the address of one card")
    need(re.fullmatch(r"[-_.\w]+", parts.get("bridge", "")), "bridge")
    need("tag" not in parts or 1 <= int(parts["tag"]) <= 4094, "tag")

def disk(value, number, conf):
    first, *rest = value.split(",")
    parts = dict(p.split("=", 1) for p in rest)
    need(re.fullmatch(r"[\w.-]+:0", first) and "import-from" in parts, "'import-from' requires special syntax - use <storage ID>:0,import-from=<source>")
    need(set(parts) <= {"import-from", "discard", "backup", "format"}, "unknown part of a disk")
    need(parts.get("discard", "on") in ("on", "ignore") and parts.get("backup", "1") in ("0", "1") and parts.get("format", "raw") in ("raw", "qcow2", "vmdk"), "value")
    store = first.split(":")[0]
    source = pathlib.Path(parts["import-from"])
    need(source.is_absolute() and source.is_file(), "source")
    need(store in state["storages"], "storage")
    kind = state["storages"][store][0]
    need(kind == "dir" or parts.get("format", "raw") == "raw", "unsupported format")
    state["sources"][f"{number}/{source.name}"] = source.read_bytes().decode()
    volume = f"{store}:vm-{number}-disk-{len(state['volumes'].get(number, []))}"
    state["volumes"].setdefault(number, []).append(volume)
    return volume + "".join(f",{k}={v}" for k, v in parts.items() if k in ("discard", "backup"))

def load(number):
    path = conf_dir / f"{number}.conf"
    if not path.exists(): die(f"Configuration file 'nodes/test/qemu-server/{number}.conf' does not exist", 2)
    lines = path.read_text().split("\n[")[0].splitlines()
    conf = dict(l.split(": ", 1) for l in lines if not l.startswith("#"))
    text = [l[1:] for l in lines if l.startswith("#")]
    if text: conf["description"] = "\n".join(text) + "\n"
    return conf
def store(number, conf):
    text = conf.pop("description", "")
    snapshots = "".join(f"\n[{s}]\ntags: {conf.get('tags', '')}\n" for s in state["snapshots"].get(number, []))
    (conf_dir / f"{number}.conf").write_text("".join(f"#{l}\n" for l in text.splitlines()) + "".join(f"{k}: {v}\n" for k, v in sorted(conf.items())) + snapshots)

def qm():
    command, rest = args[0], args[1:]
    if command == "disk": command, rest = rest[0], rest[1:]
    need(command in OPTIONS, "unknown command")
    known, positional, options = OPTIONS[command], [], []
    while rest:
        word = rest.pop(0)
        if not word.startswith("--"): positional.append(word); continue
        need(word[2:] in known and rest, "Unknown option")
        options.append((word[2:], rest.pop(0)))
    need(len(positional) == {"list": 0, "snapshot": 2, "resize": 3}.get(command, 1), "wrong number of arguments")
    if command == "list":
        print("      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID       ")
        for path in sorted(conf_dir.glob("*.conf")):
            c = load(path.stem)
            print(f"{path.stem:>10} {c.get('name', ''):<20} {'running' if path.stem in state['running'] else 'stopped':<10} {c.get('memory', 512):<10} {'0.00':>12} 0")
        done()
    number = positional[0]
    need(re.fullmatch(r"[1-9]\d{2,8}", number), "invalid format - value does not look like a valid VM ID")
    fail = state["fail"].get(f"{command} {number}")
    if fail:
        state["fail"].pop(f"{command} {number}")
        if command != "set": die(fail)
    if command == "create":
        need(not (conf_dir / f"{number}.conf").exists(), "VM already exists on node")
        conf = {}
        for key, value in options:
            if known[key] == "card": card(value)
            else: need(re.fullmatch(known[key], value), "value of " + key)
            conf[key] = value
        need(int(conf["balloon"]) <= int(conf["memory"]), "balloon is larger than memory")
        store(number, conf); done()
    conf = load(number)
    running = number in state["running"]
    if command == "config":
        if number in state["locked"]: conf["lock"] = state["locked"][number]
        # The server prints a line break, a colon and a percent sign as a code.
        done("\n".join(f"{k}: " + (re.sub(r"[%:\n]", lambda m: f"%{ord(m[0]):02X}", v) if k == "description" else v) for k, v in sorted(conf.items())))
    if command in ("start", "stop", "snapshot", "destroy", "set") and number in state["locked"]: die(f"VM is locked ({state['locked'][number]})")
    if command == "status": done("status: " + ("running" if running else "stopped"))
    if command == "listsnapshot":
        found = state["snapshots"].get(number, [])
        for depth, s in enumerate(found): print(" " * depth + f"`-> {s:<27} 2026-12-26 10:00:00     After the first start")
        done(" " * len(found) + "`-> current                                             You are here!")
    if command == "set":
        for key, value in options:
            if known[key] == "disk": conf[key] = disk(value, number, conf)
            else: need(re.fullmatch(known[key], value), "value of " + key); conf[key] = value
        store(number, conf)
        if fail: die(fail)
        done()
    if command == "resize":
        need(positional[1] in conf and re.fullmatch(r"\+?\d+(\.\d+)?[KMGT]?", positional[2]), "size"); done()
    if command == "start":
        if running: die(f"VM {number} already running")
        for key in ("net0", "net1"):
            if key in conf:
                bridge = dict(p.split("=", 1) for p in conf[key].split(","))["bridge"]
                if not (top / "sys/class/net" / bridge).exists(): die(f"bridge '{bridge}' does not exist")
        state["running"].append(number); state["most"] = max(state["most"], len(state["running"]))
        run = top / "var/run/qemu-server"; run.mkdir(parents=True, exist_ok=True)
        (run / f"{number}.serial0").write_text("first" if number not in state["started"] else "again")
        # A machine takes its memory little by little.
        (run / f"{number}.pid").write_text(number + "\n"); (top / "proc" / number).mkdir(exist_ok=True)
        (top / "proc" / number / "status").write_text("Name:\tkvm\nVmRSS:\t  102400 kB\n")
        (top / "proc" / number / "oom_score_adj").write_text("0\n")
        # The list of tasks, as in the web page.
        count = len(state["started"]); tasks = top / "var/log/pve/tasks" / f"{count % 16:X}"; tasks.mkdir(parents=True, exist_ok=True)
        (tasks / f"UPID:test:{count:08X}:00000001:676D000{count % 16:X}:qmstart:{number}:root@pam:").write_text("TASK OK\n")
        state["started"].append(number); done()
    if command == "stop":
        if running: off(number)
        done()
    if command == "snapshot":
        need(re.fullmatch(r"[A-Za-z][\w-]+", positional[1]), "invalid configuration ID")
        if running: die("the test wants a snapshot of a machine that is off")
        state["snapshots"].setdefault(number, []).append(positional[1]); store(number, conf); done()
    if command == "destroy":
        if running: die(f"VM {number} is running - destroy failed")
        (conf_dir / f"{number}.conf").unlink()
        for part in ("volumes", "snapshots"): state[part].pop(number, None)
        state["started"] = [n for n in state["started"] if n != number]
        done()

def pvesm():
    if args[0] == "status":
        need(args[1:] in ([], ["--content", "images"]), "Unknown option")
        print("Name         Type     Status           Total            Used       Available        %")
        for store_name, (kind, total, used, images) in sorted(state["storages"].items()):
            if images or len(args) == 1: print(f"{store_name:<12} {kind:>8} {'active' if total else 'inactive':>10} {total:>15} {used:>15} {total - used:>15} {used * 100 / total if total else 0:>7.2f}%")
        done()
    need(args[0] == "list" and len(args) == 4 and args[2] == "--vmid" and args[1] in state["storages"], "Unknown option")
    print("Volid Format Type Size VMID")
    done("\n".join(f"{v} raw images 1 {args[3]}" for v in state["volumes"].get(args[3], []) if v.startswith(args[1] + ":")))

def pvesh():
    need(args[:3] == ["get", "/cluster/nextid", "--vmid"] and len(args) == 4, "no such call in this test")
    if list(top.glob(f"etc/pve/nodes/*/*/{args[3]}.conf")): die(f"vmid: VM {args[3]} already exists", 2)
    done(args[3])

def interfaces():
    """The files that ifup reads: the main file and what it names."""
    found = {}
    def one(path):
        for line in path.read_text().splitlines():
            words = line.split()
            if words[:1] == ["source"]:
                place = top / words[1].lstrip("/")
                for more in sorted(place.parent.glob(place.name)): one(more)
            if words[:1] == ["iface"]: found[words[1]] = True
    one(top / "etc/network/interfaces")
    return found

def ip():
    bridges = [p.name for p in (top / "sys/class/net").iterdir()]
    if args[:4] == ["-4", "route", "get", args[-1]]:
        way = next((w for prefix, w in state["routes"].items() if args[-1].startswith(prefix)), "via 192.0.2.1 dev vmbr0 src 192.0.2.7 uid 0")
        done(f"{args[-1]} {way}\n    cache")
    if args == ["-4", "-br", "addr"]: done("lo UNKNOWN 127.0.0.1/8\nvmbr0 UP 192.0.2.7/24")
    if args == ["-4", "route"]: done("default via 192.0.2.1 dev vmbr0 proto kernel onlink")
    die("no such call in this test")

def off(number):
    state["running"].remove(number); (top / f"var/run/qemu-server/{number}.pid").unlink(missing_ok=True); shutil.rmtree(top / "proc" / number, ignore_errors=True)

def socat():
    # The serial line of a machine: what it says, and that it goes off after its first start.
    need(args[0] == "-u" and args[1].startswith("UNIX-CONNECT:") and args[2].startswith("OPEN:") and args[2].endswith(",append"), "socat")
    line = pathlib.Path(args[1].split(":", 1)[1]); number = line.name.split(".")[0]
    if number in state["cut"] and line.read_text() == "again":
        # The login prompt takes the line away, and the next report comes 30 seconds later.
        with open(args[2][5:-7], "a") as out: out.write("\r\nPVLAB address 10.77.0.11/24\r\n\r\nprovaset login: ")
        save(); lock.close(); import time; time.sleep(1)
        with open(args[2][5:-7], "a") as out: out.write("\r\nPVLAB address 10.77.0.11/24\r\nPVLAB key (ED25519) " + state["host_key"] + "\r\nPVLAB end\r\n")
        return
    if number in state["silent"]: save(); lock.close(); import time; time.sleep(60); return
    conf = load(number)
    text = "\x1b[2Jlogin: \r\n" + (f"PVLAB address {state['address']}/24\r\n" if conf["name"] == "provaset-lab" and state["address"] else "")
    text += "\x1b]0;x\x07provaset login: PVLAB key (ED25519) " + state["host_key"] + "\r\nPVLAB key (RSA) SHA256:other\r\nPVLAB end\r\n"
    with open(args[2][5:-7], "a") as out: out.write(text)
    if line.read_text() == "first": off(number)
    done()

def curl():
    need({"--fail", "--location", "--proto", "--connect-timeout", "--speed-limit", "--speed-time"} <= set(args) and args[args.index("--proto") + 1] == "=https" and args[-1].startswith("https://"), "curl")
    if state["offline"] and state["offline"] in args[-1]: die("curl: (28) Connection timed out", 28)
    if "--head" in args: need("--max-time" in args and args[args.index("--output") + 1] == "/dev/null", "curl"); done()
    kind = next(i for i, word in enumerate(("ubuntu", "debian", "rockylinux")) if word in args[-1])
    pathlib.Path(args[args.index("--output") + 1]).write_bytes(state["images"][kind].encode()); done()

def genisoimage():
    need(args[0] == "-quiet" and args[1] == "-output" and args[3:7] == ["-volid", "cidata", "-joliet", "-rock"], "genisoimage")
    pathlib.Path(args[2]).write_text(json.dumps({f: pathlib.Path(f).read_text() for f in args[7:]})); done()

def ifup():
    need(len(args) == 1 and args[0] in interfaces(), "unknown interface")
    (top / "sys/class/net" / args[0] / "bridge").mkdir(parents=True); done()
def ifdown():
    need(len(args) == 1 and args[0] in interfaces(), "unknown interface")
    if "ifdown" in state["fail"]: die(state["fail"].pop("ifdown"), 1)
    shutil.rmtree(top / "sys/class/net" / args[0]); done()
def lvs():
    need(args[:3] == ["--noheadings", "-o", "metadata_percent"], "lvs")
    done(f"  {state['meta'].get(args[3], 5.5)}")
def df(): done(f"Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/root 99999999 1 {state['root_free']} 1% /")
def pveversion(): done(state["version"])
def id(): done("0")
def ping(): need(args[:-1] == ["-c", "1", "-W", "2"], "ping"); (done if args[-1] in state["answers"] else die)("")
def sleep(): import time; time.sleep(0.05); done()

globals()[name]()
'''
COMMANDS = ["qm", "pvesm", "pvesh", "ip", "socat", "curl", "genisoimage", "ifup", "ifdown", "lvs", "df", "pveversion", "id", "ping", "sleep"]
MAIN_FILE = """auto lo
iface lo inet loopback

auto vmbr0
iface vmbr0 inet static
    address 192.0.2.7/24
    gateway 192.0.2.1
    bridge-ports eno1
    bridge-stp off
    bridge-fd 0
"""
SOURCE_ALL = "\nsource /etc/network/interfaces.d/*\n"


class Lab(unittest.TestCase):
    """A server with two storages of 900 GB, one that is almost full, and some machines."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="provaset-proxmox-")
        self.addCleanup(tmp.cleanup)
        base = pathlib.Path(tmp.name)
        self.top, self.bin, self.fake, self.dir = (base / n for n in ("top", "bin", "fake", "lab"))
        for d in (self.bin, self.fake, self.top / "proc", self.top / "dev", self.top / "etc/network/interfaces.d",
                  self.top / "etc/pve/nodes/test/qemu-server", self.top / "etc/pve/nodes/test/lxc", self.top / "sys/class/net/vmbr0", self.top / "sys/class/net/vmbr3"):
            d.mkdir(parents=True)
        (self.top / "etc/pve/qemu-server").symlink_to("nodes/test/qemu-server")
        (self.top / "dev/kvm").touch()
        (self.top / "etc/hosts").write_text("127.0.0.1 localhost\n")
        (self.top / "etc/network/interfaces").write_text(MAIN_FILE + SOURCE_ALL)
        (self.top / "etc/pve/storage.cfg").write_text("dir: local\n\tpath /var/lib/vz\n\nlvmthin: one\n\tthinpool one\n\tvgname vg1\n\nlvmthin: two\n\tthinpool data\n\tvgname pve\n\nlvmthin: full\n\tthinpool full\n\tvgname vg3\n")
        self.memory(14)
        self.machine(140, "net0: virtio=BC:24:11:00:00:01,bridge=vmbr3,firewall=1,tag=20\nname: desktop\n")
        self.machine(141, "net0: virtio=BC:24:11:00:00:02,bridge=vmbr0\nname: router\n#notes\n")
        self.change(storages={"one": ["lvmthin", 900 * GB, 340 * GB, True], "two": ["lvmthin", 790 * GB, 230 * GB, True], "full": ["lvmthin", 900 * GB, 890 * GB, True],
                              "local": ["dir", 900 * GB, 10 * GB, False], "away": ["nfs", 0, 0, True]},
                    volumes={}, snapshots={}, sources={}, running=["140", "141"], started=[], most=0, fail={}, silent=[], cut=[], meanwhile=[], locked={}, offline="", answers=[], routes={}, meta={}, root_free=20 * GB,
                    images=[i.decode() for i in IMAGES], address="192.0.2.77", host_key=HOST_KEY, version="pve-manager/8.3.4/65224a0f9cd294a3 (running kernel: 6.8.12-8-pve)")
        for name in COMMANDS:
            (self.bin / name).write_text(FAKE.replace("@PYTHON@", sys.executable))
            (self.bin / name).chmod(0o755)
        self.create = self.copy("create-lab.sh")
        self.remove = self.copy("remove-lab.sh")

    def copy(self, name: str) -> pathlib.Path:
        """The script with the checksums of the small files that stand for the systems."""
        text = (SCRIPTS / name).read_text()
        if name == "create-lab.sh":
            sums = [hashlib.sha256(IMAGES[0]), hashlib.sha512(IMAGES[1]), hashlib.sha256(IMAGES[2])]
            text = re.sub(r"(?ms)^sums=\(.*?^\)$", "sums=(" + " ".join(s.hexdigest() for s in sums) + ")", text)
        path = self.fake / name
        path.write_text(text)
        return path

    def memory(self, available: float, swap_free: int = 0) -> None:
        (self.top / "proc/meminfo").write_text(f"MemTotal: 131000000 kB\nMemAvailable: {int(available * GB)} kB\nSwapTotal: 8388604 kB\nSwapFree: {swap_free} kB\n")

    def machine(self, number: int, text: str) -> None:
        (self.top / f"etc/pve/qemu-server/{number}.conf").write_text("".join(sorted(text.splitlines(True))))

    def state(self) -> dict:
        return json.loads((self.fake / "state.json").read_text())

    def change(self, **values: object) -> None:
        path = self.fake / "state.json"
        path.write_text(json.dumps({**(self.state() if path.exists() else {}), **values}))

    def start(self, script: pathlib.Path, *args: str, answers: tuple[str, ...] = ("yes",) * 5, key: str = KEY, **env: str) -> tuple[int, str]:
        """Run a script on a terminal and answer its questions like a person. The key is given like in the block, or remembered."""
        if script == self.create and not (self.dir / "option-key").exists() or key != KEY:
            args += ("--key", key)
        full = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.fake), "FAKE": str(self.fake), "LC_ALL": "C.UTF-8",
                "PROVASET_LAB_TOP": str(self.top), "PROVASET_LAB_DIR": str(self.dir), **env}
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe("bash", ["bash", str(script), *args], full)
        left, seen, new, end = list(answers), b"", b"", time.time() + 90
        while time.time() < end:
            if select.select([fd], [], [], 0.5)[0]:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    break
                seen, new = seen + data, new + data
                if new.endswith((b"Type yes or no: ", b"(VMID): ")):
                    time.sleep(0.05)
                    os.write(fd, (left.pop(0) if left else "no").encode() + b"\n")
                    new = b""
        os.close(fd)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        return code, seen.decode(errors="replace").replace("\r\n", "\n")

    def build(self, *args: str, **kw) -> str:
        code, text = self.start(self.create, "--like", "140", *args, **kw)
        self.assertEqual(code, 0, text)
        return text

    def assertStops(self, words: str, *args: str, script: pathlib.Path | None = None, **kw) -> str:
        code, text = self.start(script or self.create, *(args or (() if script == self.remove else ("--like", "140"))), **kw)
        self.assertEqual(code, 2, text)
        self.assertIn(words, text)
        return text

    def calls(self, name: str = "", *start: str) -> list[list[str]]:
        path = self.fake / "calls"
        found = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        return [c for c in found if (not name or c[0] == name) and c[1:len(start) + 1] == list(start)]

    def changing(self) -> list[list[str]]:
        reads = {"qm": {"list", "config", "status", "listsnapshot"}, "pvesm": {"status", "list"}, "pvesh": {"get"}, "ip": {"-4"}}
        return [c for c in self.calls() if c[0] in ("ifup", "ifdown", "curl", "genisoimage", "socat") and "--head" not in c or c[0] in reads and c[1] not in reads[c[0]]]

    def files(self) -> dict[str, str]:
        return {str(p.relative_to(self.top)): p.read_text() for p in sorted(self.top.rglob("*")) if p.is_file()}

    def conf(self, number: int) -> dict[str, str]:
        lines = (self.top / f"etc/pve/qemu-server/{number}.conf").read_text().split("\n[")[0].splitlines()
        return dict(line.split(": ", 1) for line in lines if not line.startswith("#"))


class StandIn(Lab):
    def test_it_refuses_what_the_server_refuses(self) -> None:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "FAKE": str(self.fake), "PROVASET_LAB_TOP": str(self.top)}
        for line in ("qm create 200 --memry 512", "qm create 99 --memory 512 --balloon 0", "qm set 140 --scsi0 one:5,import-from=/x", "qm set 140 --boot scsi0",
                     "qm snapshot 140 1st", "qm destroy 140 --force 1", "qm resize 140 scsi0 1X", "pvesm status --all 1", "qm config 999"):
            with self.subTest(line=line):
                self.assertNotEqual(subprocess.run(line.split(), env=env, capture_output=True).returncode, 0)


class Create(Lab):
    def test_a_dry_run_changes_nothing(self) -> None:
        before = self.files()
        text = self.build("--dry-run", answers=())
        self.assertIn("Nothing was changed", text)
        self.assertIn("would run: qm create 7701", text)
        self.assertEqual(self.changing(), [])
        self.assertEqual(self.files(), before)
        self.assertFalse(self.dir.exists())

    def test_the_whole_lab(self) -> None:
        before = self.files()
        text = self.build()
        state = self.state()
        self.assertEqual([self.conf(n)["name"] for n in (7701, 7702, 7703)], NAMES)
        for number in (7701, 7702, 7703):
            conf = self.conf(number)
            self.assertEqual((conf["onboot"], conf["tags"]), ("0", "provaset-lab"))
            self.assertIn("backup=0", conf["scsi0"])
            self.assertTrue(conf["scsi0"].startswith("two:"), conf["scsi0"])  # 40 % afterwards, and "one" 48 %
            self.assertEqual(state["snapshots"][str(number)], ["fresh"])
        self.assertRegex(self.conf(7701)["net0"], r",bridge=vmbr3,tag=20,firewall=1$")
        self.assertRegex(self.conf(7701)["net1"], r",bridge=vmbr77$")
        for number in (7702, 7703):
            self.assertRegex(self.conf(number)["net0"], r",bridge=vmbr77$")
            self.assertNotIn("net1", self.conf(number))
        # One at a time: a machine goes off before the next one is made.
        order = [c[1:3] for c in self.calls("qm") if c[1] in ("create", "start", "snapshot")]
        self.assertEqual(order, [[what, n] for n in ("7701", "7702", "7703") for what in ("create", "start", "snapshot")] + [["start", n] for n in ("7701", "7702", "7703")])
        # Nothing of the server changed except the new files.
        after = self.files()
        self.assertEqual({k: v for k, v in after.items() if k in before}, before)
        self.assertEqual({k for k in after if k not in before and not k.startswith(("etc/pve", "var/run", "var/log/pve/tasks", "proc/77"))}, {"etc/network/interfaces.d/provaset-lab"})
        self.assertEqual(self.calls("ifup"), [["ifup", "vmbr77"]])
        for words in ("The storage full is 99 % full, only 10 GB are left", "every machine on it can be damaged", "The swap memory of this server is full",
                      "addresses and routes of the server are the same", "Memory: about 8.3 GB stay available",
                      "reaches from there", "address in your network: from your router (DHCP)", "like machine 140 desktop", "Storage: two. 30 % are used now, at most 42 % when the lab is full"):
            self.assertIn(words, text)
        # The lines to send back: the address and three host keys.
        result = text.split("-" * 60)[1]
        self.assertEqual(result.count(HOST_KEY), 3)
        self.assertIn("192.0.2.77", result)
        self.assertIn("10.77.0.11", result)
        self.assertIn("vmbr3 VLAN 20 like 140, and vmbr77 with 10.77.0.0/24", result)
        self.assertNotIn("\x1b", result)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), 
                         [*(f"fresh-{n}" for n in (7701, 7702, 7703)), *(f"key-{n}" for n in (7701, 7702, 7703)), "lock", "log",
                          "option-fixed", "option-gateway", "option-key", "option-like", "option-storage", "result"])

    def test_the_first_settings_of_the_machines(self) -> None:
        self.build()
        sources = self.state()["sources"]
        for number, name in zip((7701, 7702, 7703), NAMES):
            seed = json.loads(sources[f"{number}/seed-{name}.iso"])
            self.assertTrue(seed["user-data"].startswith("#cloud-config\n"))
            data = yaml.safe_load(seed["user-data"])
            self.assertEqual([u["name"] for u in data["users"]], ["lab"])
            self.assertEqual(data["users"][0]["ssh_authorized_keys"], [KEY + " provaset-lab"])
            self.assertTrue(data["users"][0]["lock_passwd"])
            self.assertIs(data["ssh_pwauth"], False)
            self.assertIs(data["package_upgrade"], False)
            self.assertNotIn("passwd", str(data["users"][0]).replace("lock_passwd", ""))
            self.assertNotIn("PRIVATE KEY", str(seed))
            self.assertEqual(data["power_state"]["mode"], "poweroff")
            self.assertEqual(data.get("swap"), {"filename": "/swapfile", "size": "4G"} if name == "provaset-lab" else None)
            files = {f["path"]: f["content"] for f in data["write_files"]}
            for path, content in files.items():
                if path.startswith("/usr/local/sbin/"):
                    self.assertEqual(subprocess.run(["sh", "-n"], input=content.encode()).returncode, 0)
            cards = yaml.safe_load(seed["network-config"])["config"]
            conf = self.conf(number)
            # cloud-init finds no card when the address has large letters. The server does not care.
            self.assertEqual(str(cards), str(cards).replace(cards[0]["mac_address"], cards[0]["mac_address"].lower()))
            self.assertEqual([c["mac_address"] for c in cards], [conf[n].split(",")[0].split("=")[1] for n in ("net0", "net1") if n in conf])
            if name == "provaset-lab":
                self.assertEqual([c["subnets"][0]["type"] for c in cards], ["dhcp4", "static"])
                self.assertEqual(cards[1]["subnets"][0]["address"], "10.77.0.1/24")
                self.assertIn("lab-internet off", files["/etc/systemd/system/lab-internet.service"])
                # In a real start of Ubuntu this closed a circle: network, cloud-init, basic.target, this unit, network.
                self.assertNotIn("network-pre.target", files["/etc/systemd/system/lab-internet.service"])
                self.assertIn("-s 10.77.0.0/24", files["/usr/local/sbin/lab-internet"])
            else:
                self.assertEqual(cards[0]["subnets"][0]["gateway"], "10.77.0.1")
            # Only the old Debian has to stay as it is.
            self.assertEqual("bootcmd" in data and "apt-daily.timer" in str(data["bootcmd"]), name == "provaset-old-debian")
            self.assertEqual('Unattended-Upgrade "0"' in files.get("/etc/apt/apt.conf.d/99provaset-lab", ""), name == "provaset-old-debian")

    def test_a_no_changes_nothing(self) -> None:
        before = self.files()
        self.assertStops("Nothing was changed", answers=("",))
        self.assertStops("Nothing was changed", answers=("maybe",))
        self.assertEqual(self.changing(), [])
        self.assertStops("The network was not made", answers=("yes", "no"))
        self.assertEqual(self.changing(), [])
        self.assertEqual(self.files(), before)

    def test_nobody_can_answer(self) -> None:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": "/", "FAKE": str(self.fake), "PROVASET_LAB_TOP": str(self.top), "PROVASET_LAB_DIR": str(self.dir)}
        result = subprocess.run(["bash", str(self.create), "--like", "140", "--key", KEY], env=env, input="yes\nyes\n", capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("nobody can type one here", result.stderr)
        self.assertEqual(self.changing(), [])

    def test_too_little_memory(self) -> None:
        self.memory(7)
        self.assertStops("has not enough memory")
        self.assertEqual(self.changing(), [])
        # Enough for two of them: the third is built, and stays off at the end.
        self.memory(9)
        text = self.build()
        self.assertIn("provaset-rocky stays off", text)
        self.assertEqual(self.state()["running"], ["140", "141", "7701", "7702"])
        self.assertIn("switched off: provaset-rocky", text.split("-" * 60)[1])

    def test_a_large_server_gives_more_memory(self) -> None:
        self.memory(60, swap_free=8000000)
        self.assertNotIn("swap", self.build())
        self.assertEqual((self.conf(7701)["memory"], self.conf(7701)["balloon"]), ("4096", "3072"))

    def test_memory_that_a_running_machine_was_promised(self) -> None:
        self.build()
        # provaset-lab runs and has taken 1 GB of its 3 GB so far.
        self.change(running=["140", "141", "7701"])
        (self.top / "proc/7701/status").write_text("Name: kvm\nVmRSS:   1048576 kB\n")
        self.memory(6.8)  # 6.8 - 2 - 0.9 is less than 4
        text = self.build()
        self.assertIn("provaset-old-debian stays off", text)

    def test_no_storage_gets_too_full(self) -> None:
        storages = self.state()["storages"]
        for name, used in (("one", 630), ("two", 540)):  # with the lab 80.8 % and 80.6 %
            storages[name][2] = used * GB
        self.change(storages=storages)
        self.assertStops("No storage has enough room")
        self.assertStops("No storage has enough room", "--like", "140", "--storage", "full")
        self.assertEqual(self.changing(), [])

    def test_a_full_directory_of_a_pool_counts(self) -> None:
        self.change(meta={"pve/data": 85.2})
        self.build()
        self.assertTrue(self.conf(7701)["scsi0"].startswith("one:"))

    def test_a_storage_that_was_chosen(self) -> None:
        self.build("--storage", "one")
        self.assertTrue(self.conf(7702)["scsi0"].startswith("one:"))

    def test_a_directory_gets_disks_that_can_take_snapshots(self) -> None:
        self.change(storages={"files": ["dir", 900 * GB, 10 * GB, True]})
        self.build()
        self.assertTrue(all(any("format=qcow2" in a for a in c) for c in self.calls("qm", "set")))

    def test_no_room_for_the_downloads(self) -> None:
        self.change(root_free=3 * GB)
        self.assertStops("5 GB are needed for the downloads")

    def test_the_wrong_file_is_deleted(self) -> None:
        self.change(images=["ubuntu", "changed", "rocky"])
        text = self.assertStops("not the one that was expected")
        self.assertRegex(text, r"7701  provaset-lab +stopped\n  7702  provaset-old-debian +not there\n  7703  provaset-rocky +not there")
        self.assertEqual([p.name for p in self.dir.iterdir() if "debian" in p.name], [])
        self.assertEqual(self.calls("qm", "create", "7702"), [])

    def test_network_changes_that_wait(self) -> None:
        (self.top / "etc/network/interfaces.new").write_text("something\n")
        self.assertStops("did not apply them")
        self.assertEqual(self.changing(), [])

    def test_a_server_that_does_not_read_the_directory(self) -> None:
        main = self.top / "etc/network/interfaces"
        for text in (MAIN_FILE, MAIN_FILE.rstrip("\n")):
            main.write_text(text)
            shown = self.build()
            self.assertIn("get this one line at the end", shown)
            self.assertEqual(main.read_text(), MAIN_FILE + "source /etc/network/interfaces.d/provaset-lab\n")
            self.assertEqual((self.dir / "interfaces.before").read_text(), text)
            code, shown = self.start(self.remove)
            self.assertEqual(code, 0, shown)
            self.assertEqual(main.read_text(), MAIN_FILE)

    def test_names_and_numbers_that_are_taken(self) -> None:
        self.machine(7702, "name: other\nnet0: virtio=BC:24:11:00:00:03,bridge=vmbr78\n")
        (self.top / "etc/pve/nodes/test/lxc/7701.conf").write_text("hostname: other\n")
        (self.top / "sys/class/net/vmbr77").mkdir()
        self.change(volumes={"7704": ["one:vm-7704-disk-0"]}, routes={"10.77.0.": "dev vmbr0 src 10.77.0.3 uid 0"})
        text = self.build()
        self.assertEqual([self.conf(n)["name"] for n in (7703, 7705, 7706)], NAMES)
        self.assertIn("bridge=vmbr79", self.conf(7703)["net1"])
        self.assertIn("10.77.77.11", text)

    def test_a_machine_with_the_same_name(self) -> None:
        self.machine(150, "name: provaset-rocky\nmemory: 512\n")
        self.assertStops("machine 150 is called provaset-rocky and is not from this script")
        self.assertEqual(self.changing(), [])

    def test_it_goes_on_after_a_stop(self) -> None:
        self.change(fail={"set 7702": "the disk is on fire"})
        text = self.assertStops("the disk is on fire")
        self.assertRegex(text, r"7701  provaset-lab +stopped\n  7702  provaset-old-debian +not finished\n  7703  provaset-rocky +not there")
        self.assertIn("go on:", text)
        first = self.conf(7701)
        text = self.build()
        self.assertIn("is there already and stays as it is", text)
        self.assertIn("was not finished, is removed and built again", text)
        self.assertEqual(self.conf(7701), first)
        self.assertEqual(self.calls("qm", "stop"), [])
        self.assertEqual(self.calls("qm", "destroy"), [["qm", "destroy", "7702", "--purge", "1", "--destroy-unreferenced-disks", "1"]])
        self.assertEqual(len(self.calls("ifup")), 1)
        self.assertEqual([self.conf(n)["name"] for n in (7701, 7702, 7703)], NAMES)
        # The third time there is nothing left to build, also when somebody has deleted a snapshot.
        self.change(snapshots={"7701": ["fresh", "mine"], "7703": ["fresh"]})
        count = len(self.calls("qm", "create"))
        text = self.build(answers=())
        self.assertEqual(len(self.calls("qm", "create")), count)
        self.assertEqual(text.split("-" * 60)[1].count(HOST_KEY), 3)
        # A pause: what is stopped starts only after a yes. The number of the machine is remembered.
        self.change(running=["140", "141"])
        started = len(self.calls("qm", "start"))
        # A slip of the finger is no answer, so it asks again.
        code, text = self.start(self.create, answers=("nno", "no"))
        self.assertEqual((code, len(self.calls("qm", "start"))), (0, started), text)
        self.assertIn("switched off: provaset-lab provaset-old-debian provaset-rocky", text)

    def test_somebody_else_takes_a_number_in_the_meantime(self) -> None:
        # While the first system is loaded, somebody restores a machine with the number that was meant for the second one.
        theirs = "name: owners-database\nscsi0: one:vm-7702-disk-0\ntags: provaset-lab\n"
        self.change(meanwhile=[["--output " + str(self.dir / "ubuntu"), "etc/pve/qemu-server/7702.conf", theirs]])
        text = self.assertStops("The number 7702 belongs to another machine now. It was not touched")
        self.assertRegex(text, r"7701  provaset-lab +stopped\n  7702  provaset-old-debian +not there, the number belongs to another machine now\n")
        self.build()
        self.assertEqual([self.conf(n)["name"] for n in (7701, 7703, 7704)], NAMES)
        self.assertEqual((self.top / "etc/pve/qemu-server/7702.conf").read_text(), theirs)
        self.assertEqual(self.calls("qm", "stop") + self.calls("qm", "destroy"), [])

    def test_somebody_else_makes_a_network_in_the_meantime(self) -> None:
        self.change(meanwhile=[["pvesh get", "sys/class/net/vmbr77/theirs", ""]])
        self.assertStops("Somebody made a network with the name vmbr77 in the meantime")
        self.assertEqual(self.changing(), [])
        self.build()
        self.assertIn("bridge=vmbr78", self.conf(7702)["net0"])

    def test_another_key(self) -> None:
        self.build()
        count = len(self.changing())
        other = KEY[:-4] + "AAAA"
        self.assertStops("accepts only the key that it was built with", key=other)
        self.assertEqual(len(self.changing()), count)
        self.build(answers=())  # and without an option it still knows the key of the lab

    def test_the_lab_ends_first_when_the_memory_runs_out(self) -> None:
        marks = lambda: [(self.top / f"proc/{n}/oom_score_adj").read_text() for n in (7701, 7702, 7703)]
        self.assertNotIn("may take up to", self.build())
        self.assertEqual(marks(), ["1000\n"] * 3)
        # A machine that was started in the web page has lost the mark.
        (self.top / "proc/7702/oom_score_adj").write_text("0\n")
        self.build(answers=())
        self.assertEqual(marks(), ["1000\n"] * 3)
        self.machine(141, "name: router\nmemory: 124000\nnet0: virtio=BC:24:11:00:00:02,bridge=vmbr0\n")
        self.assertIn("may take up to 121.6 GB together, the lab 5.2 GB, and the server has 124.9 GB", self.build(answers=()))

    def test_a_snapshot_that_did_not_work(self) -> None:
        self.change(fail={"snapshot 7701": "can't lock file '/var/lock/qemu-server/lock-7701.conf' - got timeout"})
        self.assertStops("can't lock file")
        self.assertEqual(self.state()["snapshots"], {})
        self.assertIn("which is still missing", self.build())
        self.assertEqual(self.state()["snapshots"], {str(n): ["fresh"] for n in (7701, 7702, 7703)})
        # Somebody deletes one later. That is no reason to make it again.
        self.change(snapshots={})
        self.assertNotIn("snapshot", self.build(answers=()))
        self.assertEqual(self.state()["snapshots"], {})

    def test_a_missing_snapshot_of_a_machine_that_ran_since(self) -> None:
        self.change(fail={"snapshot 7701": "can't lock file"})
        self.assertStops("can't lock file")
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "FAKE": str(self.fake), "PROVASET_LAB_TOP": str(self.top)}
        for what in ("start", "stop"):  # in the web page
            subprocess.run(["qm", what, "7701"], env=env, check=True)
        self.assertIn('provaset-lab (machine 7701) has no snapshot "fresh"', self.build())
        self.assertNotIn("7701", self.state()["snapshots"])

    def test_a_locked_machine(self) -> None:
        self.build()
        self.change(running=["140", "141"], locked={"7701": "backup"})
        self.assertIn("type: qm unlock", self.assertStops("VM is locked (backup)"))

    def test_a_server_without_internet(self) -> None:
        for host in ("ubuntu.com", "rockylinux.org"):
            self.change(offline=host)
            self.assertStops("This file cannot be loaded: https://")
        self.assertEqual(self.changing(), [])

    def test_a_report_that_was_cut_off(self) -> None:
        self.change(cut=["7702", "7703"])
        self.assertNotIn("has not answered", self.build())

    def test_a_fixed_address(self) -> None:
        self.assertEqual(self.start(self.create, "--like", "140", "--address", "192.0.2.50/24")[0], 2)
        fixed = ("--like", "140", "--address", "192.0.2.50/24", "--gateway", "192.0.2.1")
        self.change(answers=["192.0.2.50"])
        self.assertStops("Another device in your network has the address 192.0.2.50 already", *fixed)
        self.assertEqual(self.changing(), [])
        self.change(answers=[], fail={"create 7701": "no"})
        self.assertIn("address in your network: 192.0.2.50/24", self.assertStops("This did not work", *fixed))
        self.assertEqual(self.start(self.create)[0], 0)  # it remembers the address
        card = yaml.safe_load(json.loads(self.state()["sources"]["7701/seed-provaset-lab.iso"])["network-config"])["config"][0]
        self.assertEqual(card["subnets"], [{"type": "static", "address": "192.0.2.50/24", "gateway": "192.0.2.1", "dns_nameservers": ["192.0.2.1", "9.9.9.9"]}])
        self.assertStops("is there already, with another address", "--address", "192.0.2.51/24", "--gateway", "192.0.2.1")

    def test_a_script_that_was_cut_off_does_nothing(self) -> None:
        for script in (self.create, self.remove):
            lines = script.read_text().splitlines(True)
            for part in (4, 2):
                script.write_text("".join(lines[:-len(lines) // part]))
                self.assertNotEqual(self.start(script)[0], 0)
        self.assertEqual(self.calls(), [])

    def test_a_machine_that_somebody_removed_is_built_again(self) -> None:
        self.build()
        (self.top / "etc/pve/qemu-server/7702.conf").unlink()
        self.change(running=["140", "141", "7701", "7703"], started=["7701", "7703"], snapshots={"7701": ["fresh"], "7703": ["fresh"]}, volumes={}, fail={"set 7702": "no"})
        self.assertRegex(self.assertStops("This did not work"), r"7702  provaset-old-debian +not finished")
        self.assertIn("was not finished, is removed and built again", self.build())
        self.assertEqual(self.state()["snapshots"]["7702"], ["fresh"])

    def test_the_file_of_the_network_is_gone(self) -> None:
        self.build()
        (self.top / "etc/network/interfaces.d/provaset-lab").unlink()
        self.assertStops("of the lab is gone")

    def test_a_started_machine_does_not_keep_the_lock(self) -> None:
        # The stand-in writes down whether it got the lock of the script.
        self.build()
        self.assertEqual(self.state().get("got_lock", []), [])

    def test_a_machine_that_says_nothing(self) -> None:
        self.change(silent=["7701"])
        text = self.assertStops("did not finish its first start", PROVASET_LAB_MINUTES="0")
        self.assertIn("7701  provaset-lab         not finished", text)

    def test_no_address(self) -> None:
        self.change(address="")
        text = self.build()
        self.assertIn("got no address", text)
        self.assertIn("no address", text.split("-" * 60)[1])

    def test_a_host_key_that_is_none(self) -> None:
        self.change(host_key="SHA256:short")
        self.assertStops("did not tell its host key")

    def test_what_it_does_not_start_with(self) -> None:
        for key in ("", "PROVASET_LAB_PUBLIC_KEY", KEY[:-1]):
            self.assertStops("There is no public key for the lab here, or it is damaged", key=key)
        self.assertStops("There is no virtual machine 999", "--like", "999")
        self.assertStops("unknown option --yes", "--yes")
        self.machine(142, "name: cardless\n")
        self.assertStops("has no network card", "--like", "142")
        self.change(version="pve-manager/7.4-3/9002ab8a")
        self.assertStops("made for Proxmox VE 8 and 9")
        self.change(version="pve-manager/8.3.4/x")
        (self.top / "dev/kvm").unlink()
        self.assertStops("/dev/kvm is missing")
        self.assertEqual(self.changing(), [])

    def test_the_number_can_be_typed(self) -> None:
        code, text = self.start(self.create, "--dry-run", answers=("140",))
        self.assertEqual(code, 0, text)
        self.assertIn("desktop", text)


class Remove(Lab):
    def test_exactly_the_lab(self) -> None:
        before = self.files()
        volumes = self.state()["volumes"]
        self.build()
        # A machine that somebody tagged, and a copy that has the name and not the description.
        self.machine(300, "name: theirs\ntags: provaset-lab;web\nmemory: 512\n")
        self.machine(301, "name: provaset-lab\ntags: provaset-lab\nmemory: 512\n#A copy of mine\n")
        code, text = self.start(self.remove, "--dry-run")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.calls("qm", "destroy"), [])
        self.assertStops("Nothing was removed", script=self.remove, answers=("no",))
        self.assertEqual(self.calls("qm", "destroy"), [])
        code, text = self.start(self.remove)
        self.assertEqual(code, 0, text)
        for number in (300, 301):
            self.assertIn(f"machine {number} has the tag of the lab and is not from create-lab.sh", text)
            (self.top / f"etc/pve/qemu-server/{number}.conf").unlink()
        self.assertEqual([c[2] for c in self.calls("qm", "destroy")], ["7701", "7702", "7703"])
        self.assertEqual({k: v for k, v in self.files().items() if not k.startswith(("var/run", "var/log/pve/tasks", "proc/77"))}, before)
        self.assertEqual(self.state()["volumes"], volumes)
        self.assertFalse((self.top / "sys/class/net/vmbr77").exists())
        self.assertFalse(self.dir.exists())
        code, text = self.start(self.remove)
        self.assertEqual((code, text), (0, "There is no Provaset lab on this server.\n"))

    def test_network_changes_that_wait(self) -> None:
        main = self.top / "etc/network/interfaces"
        main.write_text(MAIN_FILE)
        self.build()
        (self.top / "etc/network/interfaces.new").write_text("something\n")
        code, text = self.start(self.remove)
        self.assertEqual(code, 0, text)
        self.assertIn("network changes wait in the web page", text)
        self.assertEqual(main.read_text(), MAIN_FILE + "source /etc/network/interfaces.d/provaset-lab\n")

    def test_a_locked_machine(self) -> None:
        self.build()
        self.change(locked={"7702": "backup"})
        self.assertIn("type: qm unlock 7702", self.assertStops("Machine 7702 is locked (backup)", script=self.remove))
        self.assertEqual(self.calls("qm", "stop") + self.calls("qm", "destroy"), [])
        # Errors in the middle, and it goes on with what is left.
        self.change(locked={}, fail={"stop 7702": "timeout", "destroy 7703": "timeout", "ifdown": "busy"})
        self.assertStops("Machine 7702 could not be removed", script=self.remove)
        self.assertStops("Machine 7703 could not be removed", script=self.remove)
        self.assertStops("The network vmbr77 could not be stopped", script=self.remove)
        self.assertEqual(self.start(self.remove)[0], 0)
        self.assertFalse(self.dir.exists())

    def test_a_network_that_somebody_uses_stays(self) -> None:
        self.build()
        self.machine(302, "name: theirs\nnet0: virtio=BC:24:11:00:00:09,bridge=vmbr77\n")
        self.assertStops("these machines use it: 302", script=self.remove)
        self.assertEqual(self.calls("ifdown"), [])
        self.assertTrue((self.top / "etc/network/interfaces.d/provaset-lab").exists())
        (self.top / "etc/pve/qemu-server/302.conf").unlink()
        self.assertEqual(self.start(self.remove)[0], 0)
        self.assertEqual(self.calls("ifdown"), [["ifdown", "vmbr77"]])


class Paste(Lab):
    def paste(self, *args: str, key: str = KEY + " mail@example.com\n") -> subprocess.CompletedProcess:
        (self.fake / "lab.pub").write_text(key)
        return subprocess.run([str(SCRIPTS / "make-paste.sh"), "--key-file", str(self.fake / "lab.pub"), *args], capture_output=True, text=True, timeout=30)

    def test_what_is_refused(self) -> None:
        for key, words in (("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc\n", "private key"), (KEY[:-9] + "\n", "not a public key"), (KEY + "\n" + KEY + "\n", "one public key"), ("", "one public key")):
            with self.subTest(words=words):
                result = self.paste(key=key)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn(words, result.stderr)
        self.assertEqual(self.paste("--like", "1;reboot").returncode, 2)
        self.assertEqual(self.paste("--address", "192.0.2.50/24").returncode, 2)
        self.assertEqual(self.paste("--address", "192.0.2.50/24;reboot", "--gateway", "192.0.2.1").returncode, 2)

    def test_without_a_key_there_is_a_word_to_replace(self) -> None:
        result = subprocess.run([str(SCRIPTS / "make-paste.sh"), "--like", "140"], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("PROVASET_LAB_PUBLIC_KEY"), 1)
        self.assertEqual(result.stdout.replace("PROVASET_LAB_PUBLIC_KEY", KEY), self.paste("--like", "140").stdout)

    def block(self, *args: str) -> str:
        result = self.paste(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.replace("/root/provaset-lab", str(self.dir))

    def test_the_block_in_a_real_shell(self) -> None:
        """Paste the block into an interactive bash. The files arrive unchanged, and the script starts."""
        text = self.block("--like", "999", "--address", "192.0.2.50/24", "--gateway", "192.0.2.1")
        self.assertNotIn("mail@example.com", text)
        self.assertLess(len(text), 100000)  # the server takes no more than 128 KiB at once
        # The lower end of the screen shows the last line, and "STOPPED" there looks like a failure. It covers what stood there before.
        last = self.paste("--like", "123456789", "--address", "192.168.100.100/24", "--gateway", "192.168.100.100").stdout.rpartition("END_OF_FILE\n")[2].splitlines()
        self.assertLess(max(map(len, last[:-1])), len(last[-1]))
        self.assertRegex(text, r"\nfi\n# The whole text has arrived\. Now press Enter once\. #{50,}\n$")
        # The path of the test stands in the files as well, so their checksums change with it.
        for name in ("create-lab.sh", "remove-lab.sh"):
            body = (SCRIPTS / name).read_text().replace("/root/provaset-lab", str(self.dir))
            text = re.sub(rf"(?m)^[0-9a-f]{{64}}  {re.escape(name)}\.new$", f"{hashlib.sha256(body.encode()).hexdigest()}  {name}.new", text)
        # A script of an earlier block that still runs keeps its own file.
        self.dir.mkdir()
        (self.dir / "create-lab.sh").write_text("old")
        with open(self.dir / "create-lab.sh") as running:
            shown = self.type_into_bash(text.replace("set -euo pipefail\n", "", 1).replace("# set -euo pipefail\n", "", 1))
            self.assertIn("a part of the text got lost", shown)
            self.assertEqual((self.dir / "create-lab.sh").read_text(), "old")
            shown = self.type_into_bash(text)
            self.assertIn("There is no virtual machine 999", shown)
            self.assertNotIn("a part of the text got lost", shown)
            self.assertEqual(running.read(), "old")
        for name in ("create-lab.sh", "remove-lab.sh"):
            self.assertEqual((self.dir / name).read_text(), (SCRIPTS / name).read_text().replace("/root/provaset-lab", str(self.dir)))

    def test_a_block_without_its_beginning(self) -> None:
        """The rest of the block is comments: from no line on does it start anything of the lab."""
        lines = self.block("--like", "140").splitlines(True)
        ends = [n for n, line in enumerate(lines) if line == "END_OF_FILE\n"]
        self.assertEqual(len(ends), 3)
        loose = [n for n, line in enumerate(lines[:ends[1]]) if not line.startswith("#")]
        self.assertEqual(loose, [0, 1, ends[0], ends[0] + 1])
        for first in (1, 2, 80, ends[0] // 2, ends[0], ends[0] + 1, ends[0] + 2, *range(ends[1], len(lines))):
            with self.subTest(first=first):
                before = self.files()
                home = pathlib.Path(tempfile.mkdtemp(dir=self.fake))
                self.type_into_bash("".join(lines[first:]), home)
                self.assertEqual(self.calls(), [])
                self.assertEqual(self.files(), before)
                self.assertEqual([p.name for p in home.iterdir()], [])
                self.assertFalse(self.dir.exists())

    def type_into_bash(self, text: str, home: pathlib.Path | None = None) -> str:
        """Paste text like the web page of the server does, and return what comes after it."""
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.fake), "FAKE": str(self.fake), "TERM": "xterm", "LC_ALL": "C.UTF-8", "PROVASET_LAB_TOP": str(self.top), "PROVASET_LAB_DIR": str(self.dir)}
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(home or self.fake)
            os.execvpe("bash", ["bash", "--norc", "--noprofile", "-i"], env)
        # bash sends the first of these when it waits for a line, and the second when it begins to work on one.
        waits, works = b"\x1b[?2004h", b"\x1b[?2004l"
        seen, end = b"", time.time() + 60
        while waits not in seen:
            seen += os.read(fd, 65536)
        seen, data = b"", b"\x1b[200~" + text.replace("\n", "\r").encode() + b"\x1b[201~\r"
        while time.time() < end and waits not in seen.partition(works)[2]:
            readable, writable, _ = select.select([fd], [fd] if data else [], [], 0.5)
            if readable:
                seen += os.read(fd, 65536)
            if writable:
                data = data[os.write(fd, data[:512]):]
        os.close(fd)
        os.waitpid(pid, 0)
        return seen.partition(works)[2].decode(errors="replace")


class Text(unittest.TestCase):
    def test_help(self) -> None:
        for name in ("create-lab.sh", "remove-lab.sh", "make-paste.sh"):
            result = subprocess.run([str(SCRIPTS / name), "--help"], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0)
            self.assertIn("Exit code", result.stdout)

    def test_there_is_no_key_in_the_repository(self) -> None:
        for path in SCRIPTS.iterdir():
            self.assertNotRegex(path.read_text(), r"ssh-ed25519 AAAA[A-Za-z0-9+/]{8}")


if __name__ == "__main__":
    unittest.main()
