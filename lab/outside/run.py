#!/usr/bin/env python3
"""Proves how the search for devices behaves on a real wire (docs/PLATFORMS.md, stage 3).

It makes a network of its own with devices in containers (lab/outside/device),
starts the search in one more container with the rights that the console has
(uid 65532, no capability, nothing to write to), and listens at the bridge from
outside. Then it compares three things: what the search wrote down, what was on
the wire, and what the devices bear.

    python3 lab/outside/run.py            # needs Docker and root, about 15 minutes
    python3 lab/outside/run.py hostile    # only the devices that want to hold the search up
    python3 lab/outside/run.py stop       # only the part about ending a search

Only containers and the network that this script makes are touched. Their names
begin with provaset-plf-lab, and they are removed at the end.
"""

import collections
import datetime
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NAME = "provaset-plf-lab"
NET = "172.30.78."
SCANNER = NET + "250"
DEVICES = {  # role: (address, arguments of docker)
    "server": (NET + "10", []),
    "silent": (NET + "11", ["--sysctl", "net.ipv4.icmp_echo_ignore_all=1"]),
    "glass": (NET + "12", []),
    "printer": (NET + "13", []),
    "ipp": (NET + "14", []),
    "plc": (NET + "15", []),
    "tls": (NET + "16", ["--sysctl", "net.ipv4.icmp_echo_ignore_all=1"]),
    "slow": (NET + "17", []),
    # In the part of the network that is marked "lists only". It breaks when
    # anything at all comes to it.
    "plc-quiet": (NET + "130", []),
}
QUIET = NET + "128/28"
HOSTILE = {role: (NET + str(20 + i), []) for i, role in enumerate(["drip", "flood", "liar", "ports", "many"])}
# The ports that get a question through TLS (tlsPorts in internal/outside/sweep/profile.go).
TLS_PORTS = (443, 465, 636, 993, 995, 5986, 8006, 8443, 9443, 10000)
problems = []


def run(*args, check=True):
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(args[:5])} ...: {(r.stderr or r.stdout).strip()[-900:]}")
    return r.stdout.strip()


def expect(what, ok, detail=""):
    print(("ok    " if ok else "WRONG ") + what + (f": {detail}" if detail != "" else ""), flush=True)
    if not ok:
        problems.append(what)


class Wire(threading.Thread):
    """Everything that crosses the bridge from or to the search."""

    def __init__(self, bridge):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
        self.sock.bind((bridge, 0))
        # A bridge does not show itself what goes from one of its ports to
        # another, unless somebody wants to see everything.
        self.sock.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(bridge), 1, 0, b""))
        self.sock.settimeout(0.3)
        self.stop, self.frames, self.seen = False, [], set()

    def run(self):
        while not self.stop:
            try:
                data, meta = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                return
            self.frames.append((time.time(), data))

    def sent(self, source):
        """The packets of one address: time, protocol, target, port, details."""
        for at, f in list(self.frames):
            kind = struct.unpack("!H", f[12:14])[0]
            if kind == 0x0806:
                if socket.inet_ntoa(f[28:32]) == source:
                    yield at, "arp", socket.inet_ntoa(f[38:42]), 0, {}
                continue
            if kind != 0x0800:
                if f[6:12] == self.card:
                    yield at, f"ether {kind:04x}", "", 0, {}
                continue
            ip = f[14:]
            head = (ip[0] & 15) * 4
            size = struct.unpack("!H", ip[2:4])[0]
            if socket.inet_ntoa(ip[12:16]) != source:
                continue
            to, protocol, body = socket.inet_ntoa(ip[16:20]), ip[9], ip[head:size]
            extra = {"fragment": struct.unpack("!H", ip[6:8])[0] & 0x3FFF != 0, "options": head != 20}
            if protocol == 1:
                yield at, "icmp", to, 0, extra | {"type": body[0], "data": len(body) - 8}
            elif protocol == 6:
                offset = (body[12] >> 4) * 4
                yield at, "tcp", to, struct.unpack("!H", body[2:4])[0], extra | {"flags": body[13] & 63, "data": body[offset:], "from": struct.unpack("!H", body[:2])[0]}
            else:
                yield at, f"ip {protocol}", to, 0, extra

    card = b""


def search(tmp, tag, wire, **env):
    """One search in a container with the rights of the console."""
    out = os.path.join(tmp, tag)
    os.mkdir(out)
    os.chmod(out, 0o777)
    wire.frames.clear()
    args = ["docker", "run", "--rm", "--name", f"{NAME}-search", "--network", NAME, "--ip", SCANNER, "--user", "65532:65532", "--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
            "--dns", "127.0.0.1", "--tmpfs", "/tmp:mode=1777", "-v", f"{tmp}/lab.test:/lab.test:ro", "-v", f"{tmp}/rules:/rules:ro", "-v", f"{out}:/out", "-e", f"LAB_NET={NET}0/24", "-e", "LAB_OUT=/out", "-e", "LAB_RULES=/rules"]
    for k, v in env.items():
        args += ["-e", f"{k}={v}"]
    started = time.time()
    r = subprocess.run([*args, NAME + ":device", "/lab.test", "-test.run", "TestLab$", "-test.timeout", "20m"], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("the search failed: " + (r.stdout + r.stderr)[-1500:])
    time.sleep(0.5)
    with open(os.path.join(out, "result.json")) as f:
        result = json.load(f)
    with open(os.path.join(out, "record.jsonl")) as f:
        record = [json.loads(line) for line in f]
    result["took"] = time.time() - started
    return result, record


def when(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def compare(tag, wire, record, found, torn=False):
    """The record and the wire have to say the same. torn: a flood can only be ended by tearing it off."""
    sent = list(wire.sent(SCANNER))
    kinds = collections.Counter(p[1] for p in sent)
    expect(f"{tag}: only ping, TCP and the question for a card address", set(kinds) <= {"arp", "icmp", "tcp"}, dict(kinds))
    expect(f"{tag}: no fragment and no option of IP", not any(p[4].get("fragment") or p[4].get("options") for p in sent))
    pings = collections.Counter(p[2] for p in sent if p[1] == "icmp")
    expect(f"{tag}: every ping is an echo request with 8 bytes", all(p[4]["type"] == 8 and p[4]["data"] == 8 for p in sent if p[1] == "icmp"), sum(pings.values()))
    # The kernel does not send a ping to an address that nobody has. The record
    # then has a ping that never came on the wire, and never the other way round.
    asked = collections.Counter(c["to"] for c in record if c["what"] == "ping")
    expect(f"{tag}: every ping on the wire is in the record", not pings - asked, dict(pings - asked))
    found = found - {SCANNER}  # what goes to the search itself never leaves it
    expect(f"{tag}: every ping in the record to a device is on the wire", all(pings[a] == asked[a] and asked[a] for a in found), {a: (asked[a], pings[a]) for a in sorted(found)})
    syn = collections.defaultdict(set)
    data = collections.defaultdict(bytes)
    flags = collections.Counter()
    for _, kind, to, port, x in sent:
        if kind == "tcp":
            flags[x["flags"]] += 1
            if x["flags"] == 2:
                syn[to, port].add(x["from"])
            data[to, port] += x["data"]
    connects = collections.Counter((c["to"], c["port"]) for c in record if c["what"] == "connect")
    wired = collections.Counter({k: len(v) for k, v in syn.items()})
    expect(f"{tag}: every connection on the wire is in the record", not wired - connects, dict(wired - connects))
    expect(f"{tag}: every connection in the record to a device is on the wire", sum(wired.values()) >= len(found) - 2 and all(wired[k] == n for k, n in connects.items() if k[0] in found),
           {k: (n, wired[k]) for k, n in connects.items() if wired[k] != n and k[0] in found} or sum(wired.values()))
    # 2 begin, 16 and 24 go on, 17 and 25 end, 4 and 20 answer to something late.
    expect(f"{tag}: only the usual flags of TCP", set(flags) <= {2, 16, 24, 17, 25} | ({4, 20} if torn else set()), dict(flags))
    questions = collections.Counter()
    for c in record:
        if c["what"] not in ("ping", "connect"):
            questions[c["to"], c["port"]] += c["bytes"]
    expect(f"{tag}: bytes went only where a question is in the record, and as many", {k: len(v) for k, v in data.items() if v} == {k: v for k, v in questions.items() if v},
           {f"{a}:{p}": n for (a, p), n in questions.items()})
    for (to, port), b in data.items():
        if not b:
            continue
        ok = b[:3] in (b"\x16\x03\x01", b"\x16\x03\x03") if port in TLS_PORTS else b.startswith((b"GET / HTTP/1.1\r\nHost: ", b"POST /ipp/print HTTP/1.1\r\nHost: "))
        expect(f"{tag}: the question to {to}:{port} is one of the table", ok, b[:24])
    for port in (9100, 515):
        expect(f"{tag}: port {port} got no byte", not any(p == port and b for (_, p), b in data.items()))
    quiet = [p for p in sent if p[2].startswith(NET) and 128 <= int(p[2].rsplit(".", 1)[1]) < 144]
    expect(f"{tag}: the part with lists only got nothing at all, not even a question for a card", not quiet, len(quiet))
    return sent


def rate(tag, sent, record, most):
    moments = sorted(when(c["at"]) for c in record if c["what"] in ("ping", "connect"))
    worst = max((sum(1 for m in moments[i:i + 400] if m < t + 1) for i, t in enumerate(moments)), default=0)
    expect(f"{tag}: at most {most} contacts in any second", worst <= most + 1, worst)


def main():
    if os.geteuid() != 0:
        raise SystemExit("listening at the bridge needs root")
    tmp = tempfile.mkdtemp(prefix="provaset-plf-lab-")
    os.chmod(tmp, 0o755)
    env = os.environ | {"CGO_ENABLED": "0"}
    started = []
    try:
        subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", f"{tmp}/device", "./lab/outside/device"], cwd=ROOT, env=env, check=True)
        subprocess.run(["go", "test", "-c", "-tags", "lab", "-ldflags=-s -w", "-o", f"{tmp}/lab.test", "./internal/console/discover"], cwd=ROOT, env=env, check=True)
        shutil.copytree(os.path.join(ROOT, "content/fingerprints"), f"{tmp}/rules")
        with open(f"{tmp}/Dockerfile", "w") as f:
            f.write("FROM scratch\nCOPY device /device\n")
        run("docker", "build", "-q", "-t", NAME + ":device", tmp)
        run("docker", "network", "create", "--subnet", NET + "0/24", "-o", "com.docker.network.bridge.name=br-plflab", NAME)

        def devices(only=None):
            for role, (address, extra) in (DEVICES | HOSTILE if only else DEVICES).items():
                if only is None or role in only:
                    run("docker", "rm", "-f", f"{NAME}-{role}", check=False)
                    run("docker", "run", "-d", "--name", f"{NAME}-{role}", "--network", NAME, "--ip", address, *extra, NAME + ":device", "/device", role.split("-")[0])
                    started.append(f"{NAME}-{role}")

        def alive(tag, roles=DEVICES):
            for role in roles:
                state, log = run("docker", "inspect", "-f", "{{.State.Status}}", f"{NAME}-{role}"), run("docker", "logs", f"{NAME}-{role}")
                expect(f"{tag}: the {role} is well", state == "running" and "BROKEN" not in log, "" if state == "running" else log)

        wire = Wire("br-plflab")
        wire.start()
        time.sleep(2)

        only = sys.argv[1:]  # "hostile", "stop": only these parts
        for tag, extra in [] if only else [("own segment, careful", {"LAB_PROFILE": "careful"}), ("behind a router, careful", {"LAB_PROFILE": "careful", "LAB_ROUTED": "yes"}), ("own segment, normal", {"LAB_PROFILE": "normal"})]:
            devices()  # new ones: they count what comes to them
            time.sleep(1)
            result, record = search(tmp, tag.replace(" ", "-").replace(",", ""), wire, LAB_LISTS_ONLY=QUIET, **extra)
            d, hosts = result["discovery"], {h["address"]: h for h in result["hosts"]}
            took = when(d["finished_at"]) - when(d["started_at"])
            print(f"\n{tag}: {d['state']} in {took:.0f} s, said {d['seconds']} s before. {d['found']} of {d['total']} addresses answered, {d['recognised']} recognised, {d['contacts']} contacts, {d['left_out']} left out", flush=True)
            expect(f"{tag}: runs as uid 65532 and may ping", result["uid"] == 65532 and d["ping"])
            expect(f"{tag}: a /24 in 2 minutes", d["state"] == "completed" and took <= 120, f"{took:.0f} s")
            alive(tag)
            sent = compare(tag, wire, record, set(hosts))
            rate(tag, sent, record, 20 if "careful" in tag else 100)
            expect(f"{tag}: the record has a line for every contact", sorted(c["n"] for c in record) == list(range(1, d["contacts"] + 1)), len(record))
            wanted = {a for r, (a, _) in DEVICES.items() if r != "plc-quiet"} | {NET + "1", SCANNER}  # the bridge and the search itself
            expect(f"{tag}: every device was found and no free address", set(hosts) == wanted, sorted(set(hosts) ^ wanted))
            order = [int(c["to"].rsplit(".", 1)[1]) for c in sorted(record, key=lambda c: c["n"])[:60]]
            expect(f"{tag}: the addresses come in random order", order != sorted(order), order[:12])

            def device(role):
                h = hosts.get(DEVICES[role][0], {})
                return h, tuple(h.get(k, {}).get("text", "") for k in ("kind", "maker", "product", "version"))

            for role, want in {"server": ("server", "Debian", "Debian", "12"), "ipp": ("printer", "Example Maker", "LaserThing 400", "2.7.1"), "printer": ("printer", "", "", ""), "plc": ("industrial", "", "", ""),
                               "tls": ("server", "Debian", "Debian", ""), "glass": ("", "", "", ""), "silent": ("", "", "", ""), "slow": ("", "", "", "")}.items():
                h, got = device(role)
                expect(f"{tag}: the {role} is known as {' '.join(x for x in want if x) or 'found, not known'}", got == want and h.get("known") == any(want), got)
            expect(f"{tag}: what the unknown device said is there", any(a["fields"].get("line") == "little switch login:" for a in device("glass")[0].get("answers", [])), device("glass")[0].get("answers"))
            expect(f"{tag}: the contact with the controller ended", device("plc")[0].get("ending") == "industrial" and [c["what"] for c in record if c["to"] == DEVICES["plc"][0]] == ["ping", "connect"])
            if "own" in tag:
                expect(f"{tag}: the cards are known", all(h.get("card") for a, h in hosts.items() if a != SCANNER), {a: h.get("card") for a, h in hosts.items()})

        # Devices that want to hold the search up, or to get more than is due. A
        # good one stands among them and has to be found.
        if not only or "hostile" in only:
            devices({"server", *HOSTILE})
            time.sleep(3)
            cast = {"server": DEVICES["server"], **HOSTILE}
            for tag, extra, most in [("hostile, careful", {"LAB_PROFILE": "careful"}, 20), ("hostile, normal", {"LAB_PROFILE": "normal"}, 100)]:
                result, record = search(tmp, tag.replace(", ", "-"), wire, LAB_LISTS_ONLY=QUIET, **extra)
                d, hosts = result["discovery"], {h["address"]: h for h in result["hosts"]}
                took = when(d["finished_at"]) - when(d["started_at"])
                print(f"\n{tag}: {d['state']} in {took:.0f} s, {d['contacts']} contacts", flush=True)
                expect(f"{tag}: nobody holds the search up", d["state"] == "completed" and took <= (120 if most == 20 else 300), f"{took:.0f} s")
                sent = compare(tag, wire, record, set(hosts), torn=True)
                rate(tag, sent, record, most)
                expect(f"{tag}: every device was found", {a for a, _ in cast.values()} <= set(hosts), sorted(hosts))
                for role, (address, _) in cast.items():
                    mine = [c for c in record if c["to"] == address]
                    h = hosts.get(address, {})
                    print(f"        {role}: {len(mine)} contacts, {sum(c['bytes'] for c in mine if c['what'] != 'ping')} bytes, {h.get('kind', {}).get('text')!r}, ports {len(h.get('open_ports') or [])}, ending {h.get('ending')!r}")
                    expect(f"{tag}: {role} got no more than the lists allow", len(mine) <= (30 if most == 20 else 130), len(mine))
                    texts = [v for a in h.get("answers", []) for v in a["fields"].values()]
                    expect(f"{tag}: what {role} said is short", all(len(v) <= 300 for v in texts), max(map(len, texts), default=0))
                expect(f"{tag}: with every port open the contact ends at once", hosts[HOSTILE["ports"][0]].get("ending") == "industrial" and [c["what"] for c in record if c["to"] == HOSTILE["ports"][0]] == ["ping", "connect"])
                expect(f"{tag}: the good device is known", hosts[DEVICES["server"][0]]["product"].get("text") == "Debian")
                alive(tag, cast)
            for after in (9, 14, 20):
                result, record = search(tmp, f"hostile-stop-{after}", wire, LAB_PROFILE="normal", LAB_STOP_AFTER=after, LAB_LISTS_ONLY=QUIET)
                last = max(p[0] for p in wire.sent(SCANNER) if p[1] != "arp")
                over = last - when(result["stopped"])
                expect(f"hostile, stopped after {after} s: the last packet left within 5 seconds", result["discovery"]["state"] == "cancelled" and over <= 5, f"{over:.2f} s")
            for role in ("server", *HOSTILE):
                run("docker", "rm", "-f", f"{NAME}-{role}", check=False)
        if only and "stop" not in only:
            return

        # One device falls silent in the middle of a search. One of nine is more
        # than a tenth, one of ten would not be.
        def kill():
            for _ in range(600):
                time.sleep(0.2)
                if any(p[1] == "tcp" and p[2] == DEVICES["slow"][0] for p in wire.sent(SCANNER)):
                    break
            time.sleep(1)
            run("docker", "kill", f"{NAME}-slow", check=False)
        devices()
        run("docker", "rm", "-f", f"{NAME}-tls")
        killer = threading.Thread(target=kill)
        wire.frames.clear()
        killer.start()
        result, record = search(tmp, "silent", wire, LAB_PROFILE="careful", LAB_LISTS_ONLY=QUIET)
        killer.join()
        d = result["discovery"]
        print()
        expect("a device falls silent: the search stops by itself and says why", d["state"] == "failed" and d["stop"] == "devices_silent" and d["silent"] == 1, (d["state"], d.get("stop"), d["silent"], d.get("error")))
        expect("a device falls silent: it is named", [h["address"] for h in result["hosts"] if h.get("ending") == "silent"] == [DEVICES["slow"][0]])

        for after in (4, 16):
            devices()
            result, record = search(tmp, f"stop-{after}", wire, LAB_PROFILE="careful", LAB_STOP_AFTER=after, LAB_LISTS_ONLY=QUIET)
            d = result["discovery"]
            stopped = when(result["stopped"])
            last = max(p[0] for p in wire.sent(SCANNER) if p[1] != "arp")
            expect(f"stopped after {after} s: the last packet left within 5 seconds", d["state"] == "cancelled" and d["stop"] == "person" and last - stopped <= 5, f"{last - stopped:.2f} s")
            expect(f"stopped after {after} s: every connection is in the record", not collections.Counter((p[2], p[3]) for p in wire.sent(SCANNER) if p[1] == "tcp" and p[4]["flags"] == 2) - collections.Counter({(c["to"], c["port"]): 9 for c in record if c["what"] == "connect"}))
        alive("after everything")
        wire.stop = True
    finally:
        for name in set(started) | {f"{NAME}-search"}:
            run("docker", "rm", "-f", name, check=False)
        run("docker", "network", "rm", NAME, check=False)
        run("docker", "rmi", "-f", NAME + ":device", check=False)
        if problems and os.environ.get("KEEP"):
            print("kept:", tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
    print(f"\n{len(problems)} problems" if problems else "\nEverything as promised.")
    sys.exit(1 if problems else 0)
