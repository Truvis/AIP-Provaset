"""Makes the systems, the builds and the machines of the matrix.

Three steps, each kept as a stopped container, so that only the last one costs
memory:

    base-<system>      the system with systemd, an SSH server and the account
                       for the scanner. Snapshot "ready"
    build-<row>        a copy with the service in one version. Snapshot "installed"
    <row>--<setting>   a copy with one setting, started, proven. Snapshot "proven"

A copy shares the disk with what it was made from (btrfs). Nothing in here
sends a request that triggers a flaw. A state is proven by the program's own
test command, the package database and systemd.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import shlex
import socket
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import table
from archive import Archive, ArchiveError
from incus import MARK, PATIENCE, Incus, IncusError

REPO = Path(__file__).resolve().parents[2]
ACCOUNT = REPO / "scripts/prepare-target.sh"
NET = "10.77.1"
BRIDGE = "pvmx0"  # of setup-host.sh
TEMPORARY = "provaset-matrix-"
COMMON = {
    "debian": "systemd systemd-sysv dbus openssh-server iproute2 procps ca-certificates kmod",
    "redhat": "systemd dbus openssh-server openssh-clients iproute procps-ng passwd kmod tar",
}
ADDRESS_UNIT = """[Unit]
Description=The address of this machine in the lab
Before=network-pre.target ssh.service sshd.service
Wants=network-pre.target
DefaultDependencies=no
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip link set lo up; ip link set eth0 up; ip addr add $(cat /etc/lab-address)/24 dev eth0'
[Install]
WantedBy=multi-user.target
"""
# What a system in a container cannot use, or would do to the outside.
QUIET = ("apt-daily.timer apt-daily-upgrade.timer dnf-makecache.timer systemd-resolved.service systemd-networkd.service systemd-networkd.socket "
         "NetworkManager.service systemd-udevd.service systemd-timesyncd.service e2scrub_all.timer fstrim.timer")


# A file that changes right after the start of a program cannot be told from one that it has read, because clocks and file
# times are not exact. The scanner allows two seconds (docs/LIMITS.md, attempt S37). The lab stays clear of that.
OLDER = 6


BARE = "lxc.init.cmd = /usr/bin/tail -f /dev/null"


class NotReached(Exception):
    """A machine is not in the state it should be in. Then nothing is judged."""


class NotSealed(Exception):
    """A container could reach something, or the lab machine would reach something else. Then nothing goes on."""


def log(text: str) -> None:
    with contextlib.suppress(OSError):  # the terminal can be gone, and what is left to do is to clean up
        print(f"[matrix {time.strftime('%H:%M:%S')}] {text}", flush=True)


def way_to(address: str) -> str:
    """The address of our own from which this machine would reach another one. Nothing is sent: a datagram socket only asks the table of routes."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asked:
        try:
            asked.connect((address, 9))
        except OSError:
            return "nowhere"
        return str(asked.getsockname()[0])


def as_root(argv: list[str], *, stdin: bytes | None = None, env: dict[str, str] | None = None, timeout: float = 1800) -> subprocess.CompletedProcess[bytes]:
    """debootstrap needs administrator rights on the lab machine. Everything else goes through Incus."""
    sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
    argv = [*sudo, "env", *[f"{k}={v}" for k, v in (env or {}).items()], *argv]
    # A group of its own: who stops the lab stops everything that belongs to the command, and not only its first process.
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True) as child:
        try:
            out, err = child.communicate(stdin or b"", timeout=timeout * PATIENCE)
        except BaseException as exc:
            # debootstrap mounts /proc into the new system and takes it away again when it is interrupted, not when it is killed.
            for name, patience in (("INT", 20), ("KILL", 10)):
                subprocess.run([*sudo, "kill", f"-{name}", "--", f"-{child.pid}"], capture_output=True, check=False)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(patience)
            if isinstance(exc, subprocess.TimeoutExpired):
                raise NotReached(f"no end after {timeout * PATIENCE:.0f} s: {' '.join(argv)[:200]}") from None
            raise
    return subprocess.CompletedProcess(argv, child.returncode, out, err)


def clear(directory: Path) -> None:
    """Takes a directory of the lab away. Never through a mount: half a system can have the real /proc and /sys of this machine in it."""
    inside = f"{directory.resolve()}/"
    points = [line.split()[1].encode().decode("unicode_escape") for line in Path("/proc/self/mounts").read_text(encoding="utf-8").splitlines()]
    for point in sorted((p for p in points if p.startswith(inside)), reverse=True):
        as_root(["umount", "--lazy", point])
    as_root(["rm", "-rf", "--one-file-system", str(directory)])


@contextlib.contextmanager
def workplace() -> Iterator[Path]:
    """A directory for making a system, away again whatever happens."""
    path = Path(tempfile.mkdtemp(prefix=TEMPORARY))
    try:
        yield path
    finally:
        clear(path)


class Maker:
    def __init__(self, incus: Incus, archive: Archive, data: dict[str, Any], key: str) -> None:
        self.incus, self.archive, self.data, self.key = incus, archive, data, key
        self.recipes = table.recipes()
        self.told = False
        self.failed: dict[str, str] = {}  # rows that could not be installed. Their other machines do not try again

    # ---- systems -------------------------------------------------------------

    def base(self, name: str) -> str:
        own = f"base-{name.replace('.', '-')}"
        if self.incus.has_snapshot(own, "ready"):
            return own
        base = self.data["bases"][name]
        log(f"{base['title']}: making the system, once")
        self.incus.delete(own)
        try:
            return self._base(own, base)
        except BaseException:  # also when somebody stops the lab: half a system would go on running, with the way to the archive open
            self.incus.delete(own)
            raise

    def _base(self, own: str, base: dict[str, Any]) -> str:
        image = f"{own}-image"
        self.incus.delete_image(image)
        with workplace() as tmp:
            root = getattr(self, f"_{base['make']['way']}")(base, tmp)
            self.incus.import_image(_metadata(tmp, base["title"]), root, image)
        bare = base["make"]["way"] == "rootfs"
        self.incus.create(image, own, {MARK: "base", "boot.autostart": "false", **({"raw.lxc": BARE} if bare else {})})
        self.incus.delete_image(image)
        if bare:  # it has no systemd yet, so the first start is without one
            self.incus.start(own)
        else:
            self._start(own)
        self._with_archive(own, self._sources(base, base.get("day")) + self._install_common(base["family"]))
        if bare:
            self.incus.switch_off(own)
            self.incus.unset(own, "raw.lxc")
            self._start(own)
        self.incus.push(own, "/etc/systemd/system/lab-address.service", ADDRESS_UNIT)
        self.incus.push_file(own, ACCOUNT, "/root/prepare-target.sh", "0755")
        unit = {"debian": "ssh", "redhat": "sshd"}[base["family"]]
        self.incus.shell(own, f"""set -e
umask 022
ssh-keygen -A >/dev/null
systemctl mask {QUIET} >/dev/null 2>&1 || true
systemctl enable -q lab-address.service {unit}.service
systemctl set-default -q multi-user.target
sh /root/prepare-target.sh --key {shlex.quote(self.key)} --yes >/dev/null
mkdir -p -m 0700 /root/.ssh
printf 'restrict %s\\n' {shlex.quote(self.key)} > /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys
rm -f /root/prepare-target.sh
: > /etc/machine-id
""", check=True)
        self._keep(own, "ready")
        return own

    def _debootstrap(self, base: dict[str, Any], tmp: Path) -> Path:
        make, root, out = base["make"], tmp / "root", tmp / "root.tar"
        with_proxy = {"http_proxy": f"http://127.0.0.1:{self.archive.port}", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
        done = as_root(["debootstrap", "--variant=minbase", "--include=" + COMMON["debian"].replace(" ", ","), "--components=" + make.get("parts", "main").replace(" ", ","),
                        f"--keyring={make['keyring']}", "--force-check-gpg", make["suite"], str(root), f"{make['archive']}/{base['day']}/"], env=with_proxy)
        if done.returncode:
            raise NotReached(f"debootstrap: {(done.stdout + done.stderr).decode(errors='replace').strip()[-400:]}")
        packed = as_root(["tar", "--numeric-owner", "--one-file-system", "--exclude=./var/cache/apt/archives/*.deb", "--exclude=./dev/*", "-C", str(root), "-cf", str(out), "."])
        if packed.returncode:
            raise NotReached(f"tar: {packed.stderr.decode(errors='replace').strip()[-300:]}")
        clear(root)
        as_root(["chown", str(os.getuid()), str(out)])
        return out

    def _rootfs(self, base: dict[str, Any], tmp: Path) -> Path:
        file = self.archive.fetch(base["make"]["url"], base["make"]["sha256"])
        link = tmp / Path(base["make"]["url"]).name
        link.symlink_to(file.path)
        return link

    def _installroot(self, base: dict[str, Any], tmp: Path) -> Path:
        """dnf of a sister system puts the root file system together in a directory of its container."""
        make = base["make"]
        inside, worker = self.base(make["inside"]), "base-worker"
        key = self.archive.fetch(make["key_url"], make["key_sha256"])
        self.incus.delete(worker)
        self.incus.copy(f"{inside}/ready", worker, {MARK: "worker"})
        try:
            self._start(worker)
            self.incus.push_file(worker, key.path, make["key"])
            repos = self._sources(base, None).replace("/etc/yum.repos.d/", "/tmp/repos/")
            self._with_archive(worker, "mkdir -p /tmp/repos\n" + repos + f"""
dnf -y -q --installroot=/build --releasever=9 --setopt=reposdir=/tmp/repos --setopt=install_weak_deps=0 --setopt=varsdir=/tmp install {make['release']} dnf coreutils-single {COMMON['redhat']}
tar --numeric-owner --exclude=./dev/* -C /build -cf /root/build.tar .
""", timeout=3600)
            out = tmp / "root.tar"
            self.incus.run(*self.incus._in("file", "pull"), f"{worker}/root/build.tar", str(out), timeout=600)
        finally:
            self.incus.delete(worker)
        return out

    def _sources(self, base: dict[str, Any], day: str | None, row: dict[str, Any] | None = None) -> str:
        """Shell that writes where packages come from. Each address has the day of the archive in it."""
        make = base["make"]
        if base["family"] == "redhat":
            text = "".join(f"[lab-{part.lower()}]\nname={part}\nbaseurl={make['archive']}/{part}/x86_64/os/\ngpgcheck=1\ngpgkey=file://{make['key']}\nproxy=http://127.0.0.1:{self.archive.port}\nenabled=1\n"
                           for part in ("BaseOS", "AppStream"))
            return f"rm -f /etc/yum.repos.d/*.repo\ncat > /etc/yum.repos.d/lab.repo <<'END'\n{text}END\n"
        lines = []
        for one in [d for d in ((row or {}).get("day"), day) if d]:
            if row and one == row.get("day") and row.get("suite"):
                lines.append(f"deb {make['archive']}/{one}/ {row['suite']} main")
                continue
            lines.append(f"deb {make['archive']}/{one}/ {make['suite']} {make.get('parts', 'main')}")
            if "ubuntu" in make["archive"]:
                lines += [f"deb {make['archive']}/{one}/ {make['suite']}-{pocket} {make['parts']}" for pocket in ("updates", "security")]
            else:
                lines.append(f"deb {make['security']}/{one}/ {make.get('security_suite', make['suite'] + '-security')} main")
        text = "\n".join(lines)
        return (f"rm -f /etc/apt/sources.list.d/*\ncat > /etc/apt/sources.list <<'END'\n{text}\nEND\n"
                f"printf 'Acquire::http::Proxy \"http://127.0.0.1:{self.archive.port}\";\\nAcquire::Check-Valid-Until \"false\";\\nAcquire::Retries \"3\";\\nAcquire::Languages \"none\";\\nAPT::Install-Recommends \"false\";\\n' > /etc/apt/apt.conf.d/99lab\n"
                "printf '#!/bin/sh\\nexit 101\\n' > /usr/sbin/policy-rc.d; chmod 0755 /usr/sbin/policy-rc.d\n"
                "apt-get -q update >/tmp/lab-out 2>&1 || { tail -5 /tmp/lab-out; exit 1; }\n")

    def _install_common(self, family: str) -> str:
        if family == "redhat":
            return f"dnf -y -q --setopt=install_weak_deps=0 install {COMMON['redhat']} >/tmp/lab-out 2>&1 || {{ tail -8 /tmp/lab-out; exit 1; }}\n"
        return ("export DEBIAN_FRONTEND=noninteractive\n"
                f"apt-get -q -y -o Dpkg::Options::=--force-confold dist-upgrade >/tmp/lab-out 2>&1 && apt-get -q -y install {COMMON['debian']} >>/tmp/lab-out 2>&1 || {{ tail -8 /tmp/lab-out; exit 1; }}\n")

    # ---- one version of one service --------------------------------------------

    def build(self, build: table.Build) -> str:
        if build.id in self.failed:
            raise NotReached(self.failed[build.id])
        try:
            return self._build(build)
        except (NotReached, IncusError, ArchiveError) as exc:
            self.failed[build.id] = f"{build.service['title']} {build.version} could not be installed: {exc}"
            self.incus.delete(f"build-{build.id.replace('.', '-')}")
            raise NotReached(self.failed[build.id]) from exc
        except BaseException:  # stopped by somebody
            self.incus.delete(f"build-{build.id.replace('.', '-')}")
            raise

    def _build(self, build: table.Build) -> str:
        own = f"build-{build.id.replace('.', '-')}"
        if self.incus.has_snapshot(own, "installed"):
            return own
        base = self.base(build.base_id)
        log(f"{build.id}: installing {build.service['title']} {build.version}")
        self.incus.delete(own)
        self.incus.copy(f"{base}/ready", own, {MARK: "build", **({"security.nesting": "true"} if build.service.get("nested") else {})})
        self._start(own)
        self.archive.forget()
        more = " ".join(build.service.get("with") or [])
        script = self._sources(build.base, build.base.get("day"), build.row)
        if build.family == "redhat":
            wanted = " ".join(f"{p}-{build.version}" for p in build.packages)
            script += f"dnf -y -q --setopt=install_weak_deps=0 --allowerasing install {wanted} {more} >/tmp/lab-out 2>&1 || {{ tail -8 /tmp/lab-out; exit 1; }}\n"
        elif build.packages:
            # Every package that exists in this version is taken in it, whatever else depends on it. "*" takes no version, "/./" does.
            pins = "\\n".join(f"Package: /./\\nPin: version {one}\\nPin-Priority: 1001\\n" for one in build.versions)
            script += (f"printf '{pins}' > /etc/apt/preferences.d/lab\n"
                       "export DEBIAN_FRONTEND=noninteractive\n"
                       f"apt-get -q -y --allow-downgrades -o Dpkg::Options::=--force-confold install {' '.join(build.packages)} {more} >/tmp/lab-out 2>&1 || {{ tail -8 /tmp/lab-out; exit 1; }}\n")
        elif more:
            script += f"export DEBIAN_FRONTEND=noninteractive\napt-get -q -y install {more} >/tmp/lab-out 2>&1 || {{ tail -8 /tmp/lab-out; exit 1; }}\n"
        self._with_archive(own, script, timeout=2400)
        if build.row.get("url"):
            self.incus.push_file(own, self.archive.fetch(build.row["url"], self.locked(build).get(Path(build.row["url"]).name)).path, "/root/project-file")
        # During the installation nothing is started: a service that cannot start yet would end it. Each machine starts it.
        if build.service.get("install"):
            self.incus.shell(own, "set -e\n" + build.service["install"], timeout=600, check=True)
        self._same_files(build)
        self.incus.shell(own, ": > /etc/machine-id\nrm -f /root/project-file /tmp/lab-out", check=True)
        self._keep(own, "installed")
        return own

    def locked(self, build: table.Build) -> dict[str, str]:
        """File name to SHA-256, from files.lock.yaml."""
        return dict((self.data.get("lock") or {}).get(build.id) or {})

    def _same_files(self, build: table.Build) -> None:
        """apt and dnf have checked the signature. This asks whether the files are the ones somebody has looked at."""
        came = {urllib.parse.unquote(f.url.rsplit("/", 1)[-1]): f.sha256 for f in self.archive.served.values()}
        wanted = self.locked(build)
        if not wanted:
            raise NotReached(f"{build.id} has no entry in files.lock.yaml. Make one: python3 lab/matrix lock")
        for name, sha in wanted.items():
            if came.get(name) not in (None, sha):
                raise NotReached(f"{name} has the SHA-256 {came[name]}, files.lock.yaml says {sha}")
        if not any(name in came for name in wanted):
            raise NotReached(f"none of the files of {build.id} came from the archive")

    # ---- one machine -------------------------------------------------------------

    def machine(self, machine: table.Machine, address: str) -> list[dict[str, Any]]:
        """Starts the machine and proves its state. Returns the proof. Raises NotReached with the reason."""
        build, own, setting = machine.build, name_of(machine), machine.setting
        self.incus.delete(own)
        self.incus.copy(f"{self.build(build)}/installed", own, {
            MARK: "machine", **self.limits(machine.memory),
            **({"security.nesting": "true"} if build.service.get("nested") else {})})
        self.incus.push(own, "/etc/lab-address", address + "\n")
        self._start(own)
        # Its own host keys. The scanner is told them through Incus and not over the network.
        ssh = {"debian": "ssh.service", "redhat": "sshd.service"}[build.family]
        self.incus.shell(own, f"rm -f /etc/ssh/ssh_host_*\nssh-keygen -A >/dev/null\nsystemctl restart {ssh}", check=True)
        if setting.get("first"):
            self._apply(own, build, build.service["settings"][setting["first"]])
        if setting.get("restart") is False:
            time.sleep(OLDER)
        self._apply(own, build, setting)
        proof = self._prove(own, machine)
        self.incus.snapshot(own, "proven")
        return proof

    def limits(self, memory: int) -> dict[str, str]:
        """One machine that goes wild must not take the others down. Needs control groups of version 2, which Ubuntu 24.04 has."""
        if "memory" not in _controllers():
            if not self.told:
                log("this machine cannot limit the memory of a container (no control groups of version 2)")
                self.told = True
            return {}
        return {"limits.memory": f"{max(memory * 3, 160)}MiB", "limits.processes": "600"}

    def _apply(self, own: str, build: table.Build, setting: dict[str, Any]) -> None:
        for path, text in (setting.get("write") or {}).items():
            self.incus.push(own, path, text)
        if setting.get("run"):
            done = self.incus.shell(own, "set -e\n" + setting["run"], timeout=180)
            if done.returncode:
                raise NotReached(f"the setting could not be made: {(done.stdout + done.stderr).strip()[-300:]}")
        if build.unit and setting.get("restart", True) and (setting.get("write") or setting.get("run")):
            done = self.incus.shell(own, f"systemctl daemon-reload\nsystemctl restart {shlex.quote(build.unit)} || {{ systemctl status --no-pager -n 12 {shlex.quote(build.unit)}; exit 1; }}", timeout=240)
            if done.returncode:
                raise NotReached(f"{build.unit} did not start with this setting: {done.stdout.strip()[-400:]}")

    def _prove(self, own: str, machine: table.Machine) -> list[dict[str, Any]]:
        build, out = machine.build, []

        def record(what: str, command: str, shown: str, fine: bool) -> None:
            out.append({"what": what, "command": command, "shown": shown.strip()[-400:], "as_wanted": fine})
            if not fine:
                raise NotReached(f"{what}: {shown.strip()[-300:] or 'no output'}")

        if build.packages:
            query = {"debian": "dpkg-query -W -f '${Version}\\n'", "redhat": "rpm -q --qf '%{VERSION}-%{RELEASE}\\n'"}[build.family]
            for name in build.packages:
                done = self.incus.shell(own, f"{query} {name}")
                record("the version of the package", f"{query} {name}", done.stdout, done.stdout.strip() in build.versions)
        if build.service.get("installed"):
            done = self.incus.shell(own, build.service["installed"])
            record("the version of the program", build.service["installed"], done.stdout, done.stdout.strip() == build.version)
        if build.unit:
            command = f"systemctl is-active {build.unit}"
            for _ in range(int(40 * PATIENCE)):
                done = self.incus.shell(own, command)
                if done.stdout.strip() not in ("activating", "reloading"):
                    break
                time.sleep(1)
            if machine.setting.get("ends"):
                record("the service has ended by itself", command, done.stdout, done.stdout.strip() == "inactive")
            else:
                record("the service runs", command, done.stdout, done.stdout.strip() == "active")
        for proof in machine.setting["proof"]:
            command = proof.get("run") or table.ask(self.recipes[build.service["recipe"]], proof["ask"])
            for turn in range(8):  # a service that has just started may not answer yet
                done = self.incus.shell(own, command)
                shown = done.stdout + done.stderr
                fine = (not proof.get("has") or bool(re.search(proof["has"], shown, re.MULTILINE))) and (not proof.get("hasnt") or not re.search(proof["hasnt"], shown, re.MULTILINE))
                fine = fine and (proof.get("exit") is None or (done.returncode == 0) == (proof["exit"] == "ok"))
                if fine or turn == 7:
                    break
                time.sleep(1.5 * PATIENCE)
            matched = re.search(proof["has"], shown, re.MULTILINE) if proof.get("has") else None
            record("the program's own test", command, matched.group(0) if fine and matched else shown, fine)
        return out

    # ---- nothing gets out ------------------------------------------------------

    def sweep(self) -> None:
        """What a run left behind that was ended in the middle: containers that go on running, and half a system on the disk.

        Without it an old machine would still have the address of a new one. A machine that was kept for a person stays, stopped."""
        states, marks = self.incus.names(), self.incus.marks()
        for name in sorted(n for n, state in states.items() if state != "stopped"):
            if marks[name] == "kept":
                log(f"{name} was kept and runs. It is stopped, because its address is needed")
                self.incus.stop(name)
            else:
                log(f"{name} is left from a run that was ended. It is removed")
                self.incus.delete(name)
        for left in Path(tempfile.gettempdir()).glob(f"{TEMPORARY}*"):
            if left.is_dir() and not left.is_symlink():
                clear(left)

    def sealed(self, own: str, address: str) -> None:
        """Tries from inside, as an attacker would, with a route that nobody gave it. Asked for each group, because rules of a
        firewall can go away while the lab runs: "systemctl restart nftables" on Ubuntu throws all of them away."""
        own_side = way_to(address)
        if own_side != f"{NET}.1":
            raise NotSealed(f"this machine would reach {address} from {own_side} and not from {NET}.1, the bridge of the lab. A scan would go to a machine of another network. Is the bridge {BRIDGE} there? setup-host.sh makes it")
        # The firewall throws away what comes, so there is no answer at all. A refusal is an answer, and then the rules are gone.
        script = "\n".join([f"ip route add default via {NET}.1", *(f"timeout 3 bash -c 'exec 3<>/dev/tcp/{NET}.1/{port}' 2>/dev/null; echo port {port} status $?" for port in (22, 9)), "ip route del default", ""])
        said = dict(re.findall(r"^port (\d+) status (\d+)$", self.incus.shell(own, script).stdout, re.MULTILINE))
        if said != {"22": "124", "9": "124"}:
            raise NotSealed(f"a container got an answer from this machine ({said or 'the test did not run'}), so its firewall does not hold. Nothing was scanned. Next: sudo systemctl restart provaset-matrix-firewall.service, and the same command again")

    # ---- helpers ---------------------------------------------------------------

    def _start(self, name: str) -> None:
        self.incus.start(name)
        script = f"""for n in $(seq 1 {int(120 * PATIENCE)}); do
  case $(systemctl is-system-running 2>/dev/null) in running|degraded) exit 0;; esac
  sleep 1
done
systemctl list-jobs --no-pager | head; exit 1"""
        done = self.incus.shell(name, script, timeout=150)
        if done.returncode:
            raise NotReached(f"{name} did not finish its start: {done.stdout.strip()[-300:]}")

    def _with_archive(self, name: str, script: str, *, timeout: float = 1200) -> None:
        self.incus.open_archive(name, self.archive.port)
        try:
            done = self.incus.long(name, "set -e\numask 022\n" + script, timeout=timeout)
        finally:
            self.incus.close_archive(name)
        if done.returncode:
            raise NotReached(f"{name}: {(done.stdout + done.stderr).strip()[-600:]}")

    def _keep(self, name: str, snapshot: str) -> None:
        """Takes the traces of the archive away and stores the stopped container."""
        self.incus.shell(name, """rm -f /etc/apt/apt.conf.d/99lab /etc/apt/preferences.d/lab /usr/sbin/policy-rc.d
rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb /var/cache/dnf /var/log/journal/*
sync""")
        self.incus.stop(name)
        self.incus.snapshot(name, snapshot)


def _controllers() -> list[str]:
    try:
        return Path("/sys/fs/cgroup/cgroup.controllers").read_text(encoding="utf-8").split()
    except OSError:
        return []


def name_of(machine: table.Machine) -> str:
    return machine.id.replace(".", "-")


def host_keys(incus: Incus, name: str, address: str) -> str:
    """Lines for known_hosts, read through Incus."""
    done = incus.shell(name, "cat /etc/ssh/ssh_host_*_key.pub", check=True)
    return "".join(f"{address} {' '.join(line.split()[:2])}\n" for line in done.stdout.splitlines() if line.strip())


def _metadata(directory: Path, title: str) -> Path:
    """The second file of an image: what Incus wants to know about a root file system."""
    text = f"architecture: x86_64\ncreation_date: {int(time.time())}\nproperties:\n  description: Provaset matrix lab, {title}\n".encode()
    path = directory / "metadata.tar"
    with tarfile.open(path, "w") as out:
        entry = tarfile.TarInfo("metadata.yaml")
        entry.size = len(text)
        out.addfile(entry, io.BytesIO(text))
    return path
