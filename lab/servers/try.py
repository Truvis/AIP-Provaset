#!/usr/bin/env python3
"""Try the readers for the settings of servers on the servers themselves. README.md says how.

Every case of cases.py runs in one container with systemd. Each answer of the scanner is held against what the running program
says: its sockets, the libraries that it has loaded, its log, its own list of settings. The program is always right.

    lab/servers/try.py IMAGE SYSTEM TEST-PROGRAM [SERVER] [CASE]
"""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cases as c  # noqa: E402

NAME = os.environ.get("PROVASET_LAB_NAME", "provaset-servers")
OPEN = {"used", "network"}
KEPT = "/etc/rsyslog.conf /etc/rsyslog.d /etc/dnsmasq.conf /etc/dnsmasq.d /etc/default /etc/sysconfig /etc/avahi /etc/mysql /etc/my.cnf /etc/my.cnf.d"
LOST = "/etc/lab* /etc/systemd/system/*.service.d/lab.conf /etc/dbus-1/system.d/lab.conf"


def run(*argv: str, text: str | None = None, timeout: int = 240) -> tuple[int, str]:
    r = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=timeout, errors="replace")
    return r.returncode, r.stdout + r.stderr


def sh(script: str, timeout: int = 120) -> str:
    return run("docker", "exec", NAME, "sh", "-c", "umask 022; " + script, timeout=timeout)[1]


class Machine:
    def __init__(self, image: str, system: str, program: str) -> None:
        self.system = system
        run("docker", "rm", "-f", NAME)
        code, out = run("docker", "run", "-d", "--name", NAME, "--memory", "900m", "--privileged", "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/tmp", image)
        if code:
            sys.exit(out)
        run("docker", "cp", program, f"{NAME}:/lab-collect.test")
        self.address = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", NAME)[1].strip()
        for _ in range(60):
            if sh("systemctl is-system-running").strip() in ("running", "degraded"):
                break
            time.sleep(1)
        # Docker gives no IPv6 to a container, and the servers ask for it.
        sh("for c in all default lo eth0; do sysctl -qw net.ipv6.conf.$c.disable_ipv6=0; done; ip -6 addr add fd00:99::1/64 dev eth0 nodad; true")
        self.ipv6 = "ok" in sh("test -e /proc/net/if_inet6 && echo ok")
        sh(f"tar cf /root/lab-kept.tar {KEPT} 2>/dev/null; mkdir -p /lab /var/log/lab; command -v openssl >/dev/null && cd /lab && openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 30 -subj /CN=a.example 2>/dev/null && cp cert.pem ca.pem; true")
        self.late = "/etc/mysql/mariadb.conf.d" if "ok" in sh("test -d /etc/mysql/mariadb.conf.d && echo ok") else "/etc/my.cnf.d"
        self.main = "/etc/mysql/my.cnf" if self.late.startswith("/etc/mysql") else "/etc/my.cnf"
        self.exe = "/usr/sbin/mariadbd" if "ok" in sh("test -x /usr/sbin/mariadbd && echo ok") else "/usr/libexec/mariadbd"
        self.sock = "/run/mysqld/mysqld.sock" if self.late.startswith("/etc/mysql") else "/var/lib/mysql/mysql.sock"

    def fill(self, s: str) -> str:
        return s.replace("@main", self.main).replace("@exe", self.exe).replace("@socket", self.sock).replace("@/", self.late + "/")

    def put(self, case: c.Case) -> None:
        sh(f"rm -rf {LOST}; rm -rf {KEPT}; tar xf /root/lab-kept.tar -C /; rm -rf /var/log/lab/* /var/log/syslog /var/log/messages /var/log/lab.log")
        for path, text in case.files.items():
            path = self.fill(path)
            run("docker", "exec", "-i", NAME, "sh", "-c", 'umask 022; mkdir -p "$(dirname "$1")" && cat > "$1"', "sh", path, text=self.fill(text))
        for path, mode in case.modes.items():
            sh(f"chmod {mode} {self.fill(path)}")
        if case.before:
            sh(self.fill(case.before))

    def start(self, unit: str) -> bool:
        sh(f"systemctl daemon-reload; systemctl reset-failed; systemctl restart {unit}", timeout=240)
        for _ in range(20):
            state = sh(f"systemctl is-active {unit}").strip()
            if state != "activating":
                break
            time.sleep(0.5)
        time.sleep(1.2)
        return sh(f"systemctl is-active {unit}").strip() == "active"

    def ask(self, server: str) -> dict[str, str]:
        out = run("docker", "exec", "-e", "PROVASET_SERVERS_TARGET=local", "-e", f"PROVASET_SERVERS={server}", NAME, "/lab-collect.test", "-test.run", "TestServerSettingsOnTarget", "-test.v", timeout=400)[1]
        if c.MARK in out:
            raise SystemExit(f"a password came out: {out[max(0, out.index(c.MARK) - 200):][:400]}")
        for line in out.splitlines():
            if "ANSWERS " in line:
                raw = json.loads(line.split("ANSWERS ", 1)[1])
                return {k.split("#", 1)[1]: " + ".join(v.get("values") or []) or "? " + v["unread"] for k, v in raw.items()}
        raise SystemExit(out)

    def pid(self, program: str) -> str:
        return sh(f"systemctl show -p MainPID --value {c.UNITS[program]}").strip()

    def sockets(self, program: str) -> list[tuple[str, str, int]]:
        """Protocol, address and port of every socket of a program for TCP and UDP."""
        out = []
        for line in sh("ss -lntupH").splitlines():
            f = line.split()
            if f'"{program}"' in line:
                address, _, port = f[4].rpartition(":")
                out.append((f[0], address.strip("[]").split("%")[0], int(port)))
        return out


def where(addresses: list[str]) -> str:
    if not addresses:
        return "nowhere"
    return "this machine" if all(a == "::1" or a.startswith("127.") for a in addresses) else "network"


def used(yes: bool) -> str:
    return "used" if yes else "not used"


def rsyslog_dump(m: Machine, case: c.Case) -> str:
    """What rsyslog writes about its configuration when it is asked to debug itself."""
    text = "\n".join(case.files.values())
    file = (re.search(r"rsyslogd .*-f (\S+)", text) or [None, "/etc/rsyslog.conf"])[1]
    env = " ".join(re.findall(r"^Environment=(\S+)$", text, re.M))
    return sh(f"systemctl stop syslog.socket rsyslog 2>/dev/null; env {env} timeout -s KILL 2 rsyslogd -n -d -iNONE -f {file} 2>&1 | cut -c1-300 | grep -a 'ACTION\\|Template: Name\\|function .\\|CALL \\[\\|dynafile:'")


def truth_rsyslog(m: Machine, case: c.Case, dump: str) -> dict[str, str]:
    pid = m.pid("rsyslogd")
    libraries = set(re.findall(r"/([^/\s]+)\.so", sh(f"cat /proc/{pid}/maps")))
    sockets = [s for s in m.sockets("rsyslogd") if s[2] < 32768]
    out = {k: used(k.split(".", 1)[1] in libraries) for k in KEYS["rsyslogd"] if k.startswith("module.")}
    out["tls.gtls"] = used("lmnsd_gtls" in libraries)
    out["listens"] = where([a for _, a, _ in sockets])
    out["listens.tcp"] = where([a for p, a, n in sockets if p == "tcp"])
    out["listens.imptcp"] = where([a for p, a, n in sockets if p == "tcp" and n in (5516, 5517)])
    out["listens.imdtls"] = "nowhere"
    # systemd hands its socket over whether rsyslog reads it or not. So a message has to come through it.
    sh("for s in /run/systemd/journal/syslog /dev/log /run/lab.sock; do [ -S $s ] && timeout 2 logger -u $s lab-knock-$(basename $s).; done; sleep 0.7")
    out["log-socket"] = used("yes" in sh("grep -rqs 'lab-knock-\\(syslog\\|lab.sock\\)' /var/log/syslog /var/log/messages /var/log/lab.log && echo yes"))
    out["messages-to-users"] = used("[builtin:omusrmsg" in dump)
    out["file-names-from-messages"] = used(bool(re.search(r"dynafile:\s+'|ACTION \d+ \[builtin:omfile:-?\?", dump)))
    own = [t for t in re.findall(r"Template: Name='([^']*)' \[[^]]*Format", dump) if not t.startswith(" ")]
    out["template-escapes"] = used(bool(own))
    out["function.replace"] = used(bool(re.search(r"function '(replace|wrap)'", dump)))
    out["call"] = used("CALL [" in dump)
    return out


def question(address: str, name: str = "localhost") -> bool:
    """Whether a DNS server answers from here. It knows this name itself, so no other server has a say."""
    head = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    body = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1.5)
        try:
            s.sendto(head + body, (address, 53))
            return bool(s.recvfrom(512))
        except OSError:
            return False


def truth_dnsmasq(m: Machine, case: c.Case, dump: str) -> dict[str, str]:
    pid = m.pid("dnsmasq")
    sockets = m.sockets("dnsmasq")
    dns = [a for _, a, n in sockets if n == 53]
    out = {}
    if not dns:
        out["dns"] = "nowhere"
    elif question(m.address):
        out["dns"] = "network"
    else:
        out["dns"] = "network, dropped" if where(dns) == "network" else "this machine"
    sh("command -v getent >/dev/null; printf 'nameserver 127.0.0.1\\n' > /tmp/r; exec 3<>/dev/udp/127.0.0.1/53 2>/dev/null; true")
    run("docker", "exec", NAME, "bash", "-c", "exec 3<>/dev/udp/127.0.0.1/53 && printf '\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x03lab\\x07example\\x00\\x00\\x01\\x00\\x01' >&3; sleep 0.3")
    log = sh(f"journalctl -o cat _PID={pid} 2>/dev/null")
    out["dnssec"] = used("DNSSEC validation enabled" in log)
    out["dhcp4"] = used(bool(re.search(r"DHCP, (IP range|static|proxy|sockets)", log)))
    out["dhcp6"] = used("DHCPv6, " in log)
    out["dhcp-relay6"] = used(bool(re.search(r"DHCP relay from [0-9a-f]*:", log)))
    out["tftp"] = used(bool(re.search(r"^TFTP (enabled|root)", log, re.M)))
    out["split-dns"] = used(bool(re.search(r"using nameserver \S+ for domain", log)))
    if dns:
        out["log-queries"] = used("query[A]" in log)
    out["leasequery"] = "not used"
    return out


def truth_avahi(m: Machine, case: c.Case, dump: str) -> dict[str, str]:
    pid = m.pid("avahi-daemon")
    time.sleep(1)
    log = sh(f"journalctl -o cat _PID={pid} 2>/dev/null")
    cards = set(re.findall(r"New relevant interface (\S+)\.IPv[46] for mDNS", log))
    out = {"answers": where(["127.0.0.1" if n == "lo" else "" for n in cards])}
    if m.ipv6:
        out["ipv6"] = used(any(a == "::" for _, a, n in m.sockets("avahi-daemon") if n == 5353))
    bus = "ok" in sh("busctl --no-pager list 2>/dev/null | grep -q 'org.freedesktop.Avahi .*avahi-daemon' && echo ok")
    out["dbus"] = used(bus)
    out["user-services"] = used(bus and "Established" in sh("timeout 4 avahi-publish -s lab _http._tcp 8099 2>&1"))
    return out


def truth_maria(m: Machine, case: c.Case, dump: str) -> dict[str, str]:
    pid = m.pid("mariadbd")
    out = {"listens": where([a for p, a, _ in m.sockets("mariadbd") if p == "tcp"])}
    # Without the files: a group for clients can hold options that a client does not take.
    ask = f"mariadb --no-defaults -S {m.sock} -N -e"
    # By name and by library: a build can have a plugin in it.
    plugins = sh(ask + " \"select concat(plugin_name, ' ', ifnull(plugin_library, '')) from information_schema.plugins where plugin_status='ACTIVE'\"").lower()
    for key, word in {"plugin.connect": "connect", "plugin.spider": "spider", "plugin.query-cache-info": "query_cache_info", "plugin.mysql-json": "mysql_json", "plugin.server-audit": "server_audit", "plugin.caching-sha2": "sha2"}.items():
        out[key] = used(word in plugins)
    settings = dict(line.split("\t", 1) for line in sh(ask + " 'show global variables'").splitlines() if "\t" in line)
    if "performance_schema" not in settings:
        raise SystemExit(f"{case.name}: the server {pid} gives no list of its settings")
    out["performance-schema"] = used(settings["performance_schema"] == "ON")
    out["galera"] = used(settings.get("wsrep_on") == "ON" or settings.get("wsrep_provider", "none") not in ("none", ""))
    return out


TRUTH = {"rsyslogd": truth_rsyslog, "dnsmasq": truth_dnsmasq, "avahi-daemon": truth_avahi, "mariadbd": truth_maria}
KEYS: dict[str, list[str]] = {}


def main() -> int:
    image, system, program, *only = sys.argv[1:]
    source = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../internal/applies/servers.go"), encoding="utf-8").read()
    KEYS["rsyslogd"] = re.findall(r'"([a-z0-9.-]+)"', source.split("ServerRsyslog: {")[1].split("\n\t},")[0])
    m = Machine(image, system, program)
    package = {"rsyslogd": "rsyslog", "dnsmasq": "dnsmasq-base dnsmasq", "avahi-daemon": "avahi-daemon avahi", "mariadbd": "mariadb-server"}
    total = {"same": 0, "no answer": 0, "more than there is": 0, "WRONG": 0}
    for server, list_ in c.CASES.items():
        if only and only[0] != server:
            continue
        version = sh(f"for p in {package[server]}; do dpkg-query -W -f '${{Version}} ' $p 2>/dev/null || {{ rpm -q $p >/dev/null 2>&1 && rpm -q --qf '%{{EVR}} ' $p; }}; done").split() or ["?"]
        print(f"{system} {server} {version[0]}", flush=True)
        for case in list_:
            if system in case.not_on or len(only) > 1 and only[1] not in case.name:
                continue
            if case.ipv6 and not m.ipv6:
                print(f"{system} {server}: {case.name}: not tried, this kernel has no IPv6", flush=True)
                continue
            m.put(case)
            dump = rsyslog_dump(m, case) if server == "rsyslogd" else ""
            runs = m.start(c.UNITS[server])
            if case.after:
                time.sleep(3.5)
                sh(m.fill(case.after), timeout=240)
                runs = sh(f"systemctl is-active {c.UNITS[server]}").strip() == "active"
            says = m.ask(server)
            told = {}
            if runs:
                told = {**TRUTH[server](m, case, dump), **case.expect}
            if case.undo:
                sh(m.fill(case.undo))
            counts = {k: 0 for k in total}
            notes = []
            if runs != case.starts:
                notes.append(f"    the server {'runs' if runs else 'does not run'}: " + " | ".join(sh(f"journalctl -u {c.UNITS[server]} -n 4 -o cat").splitlines())[:300])
            for key, answer in says.items():
                if not runs:
                    kind = "no answer" if answer.startswith("?") else "more than there is"
                elif key not in told:
                    continue
                elif answer.startswith("?"):
                    kind = "no answer"
                elif told[key] in answer.split(" + "):
                    kind = "same"
                elif "another server" in answer:
                    kind = "no answer"
                else:
                    kind = "WRONG" if told[key] in OPEN or told[key] == "network, dropped" and answer != "network" else "more than there is"
                counts[kind] += 1
                if kind in ("WRONG", "more than there is"):
                    notes.append(f"    {kind}: {key}: the program {told.get(key, 'does not run')}, the scanner {answer}")
            reasons = {a for a in says.values() if a.startswith("?")}
            notes += [f"    no answer to {sum(a == r for a in says.values())}: {r[2:]}" for r in sorted(reasons)]
            notes += [f"    not read in full: {k}: {a}" for k, a in says.items() if "another server" in a][:1]
            for k in total:
                total[k] += counts[k]
            print(f"{system} {server}: {case.name}: " + ", ".join(f"{n} {k}" for k, n in counts.items() if n), *notes, sep="\n", flush=True)
    print(f"{system}: all: " + ", ".join(f"{n} {k}" for k, n in total.items()))
    run("docker", "rm", "-f", NAME)
    return 1 if total["WRONG"] else 0


if __name__ == "__main__":
    sys.exit(main())
