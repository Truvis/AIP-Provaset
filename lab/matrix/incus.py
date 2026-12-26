"""The commands of Incus that the lab uses, all inside of one project.

Everything carries "--project provaset-matrix". So the lab cannot reach a
container, an image or a profile that is not its own, whatever its name is.
Written for Incus 6.0.0, the version in the archive of Ubuntu 24.04.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

PROJECT = "provaset-matrix"
MARK = "user.provaset-matrix"
PATIENCE = float(os.environ.get("PROVASET_MATRIX_PATIENCE", "1"))  # a slow machine needs longer times


class IncusError(Exception):
    """A command of Incus failed."""


class Incus:
    def __init__(self, program: str = "incus", project: str = PROJECT) -> None:
        self.program, self.project = program, project

    def run(self, *words: str, stdin: str | bytes | None = None, timeout: float = 300, check: bool = True) -> subprocess.CompletedProcess[str]:
        """words is the command and its arguments. The project goes behind the command."""
        argv = [self.program, *words]
        data = stdin.encode() if isinstance(stdin, str) else stdin
        try:
            done = subprocess.run(argv, input=data if data is not None else b"", capture_output=True, timeout=timeout * PATIENCE, check=False)
        except FileNotFoundError:
            raise IncusError(f"the command {self.program!r} is missing. Start lab/matrix/setup-host.sh first") from None
        except subprocess.TimeoutExpired:
            raise IncusError(f"no end after {timeout * PATIENCE:.0f} s: {' '.join(argv)[:200]}") from None
        out = subprocess.CompletedProcess(argv, done.returncode, done.stdout.decode(errors="replace"), done.stderr.decode(errors="replace"))
        if check and out.returncode:
            raise IncusError(f"{' '.join(argv)[:200]}: {(out.stderr or out.stdout).strip()[-600:]}")
        return out

    def _in(self, *command: str) -> list[str]:
        return [*command, "--project", self.project]

    # ---- what is there -------------------------------------------------------

    def _all(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = json.loads(self.run(*self._in("list"), "--format", "json").stdout)
        return out

    def names(self) -> dict[str, str]:
        """Every container of the lab with its state in small letters."""
        return {entry["name"]: entry["status"].lower() for entry in self._all()}

    def marks(self) -> dict[str, str]:
        """What the lab has written on each container: base, build, machine, kept, memory, worker."""
        return {entry["name"]: str((entry.get("config") or {}).get(MARK) or "") for entry in self._all()}

    def mark(self, name: str, word: str) -> None:
        self.run(*self._in("config", "set"), name, f"{MARK}={word}")

    def has_snapshot(self, name: str, snapshot: str) -> bool:
        if name not in self.names():
            return False
        done = self.run("query", f"/1.0/instances/{name}/snapshots?project={self.project}")
        return any(path.split("?")[0].endswith(f"/{snapshot}") for path in json.loads(done.stdout) or [])

    def memory(self, name: str) -> dict[str, float]:
        """MB of a running container. "processes" is what its programs hold: their own memory, and their share of what
        several use. "counted" is what its control group counts, with the files in the cache and the kernel. It is 0
        where control groups of version 1 are in use."""
        done = self.run("query", f"/1.0/instances/{name}/state?project={self.project}")
        state: dict[str, Any] = json.loads(done.stdout)
        shares = self.shell(name, "cat /proc/[0-9]*/smaps_rollup 2>/dev/null | awk '/^Pss(_Anon|_File|_Shmem)?:/ {s[$1] += $2} END {print s[\"Pss:\"] + 0, s[\"Pss_File:\"] + 0}'").stdout.split()
        total, files = (float(shares[0]), float(shares[1])) if len(shares) == 2 else (0.0, 0.0)
        return {"processes": round(total / 1024, 1), "of_it_files": round(files / 1024, 1), "counted": round(int((state.get("memory") or {}).get("usage") or 0) / 1048576, 1)}

    # ---- make and remove -----------------------------------------------------

    def import_image(self, metadata: Path, rootfs: Path, alias: str) -> None:
        self.run(*self._in("image", "import"), str(metadata), str(rootfs), "--alias", alias, timeout=900)

    def delete_image(self, alias: str) -> None:
        self.run(*self._in("image", "delete"), alias, check=False)

    def create(self, image: str, name: str, config: dict[str, str]) -> None:
        self.run(*self._in("create"), image, name, *_config(config), timeout=900)

    def copy(self, source: str, name: str, config: dict[str, str]) -> None:
        """source is a container or CONTAINER/SNAPSHOT. The snapshots do not come along."""
        self.run(*self._in("copy"), source, name, *([] if "/" in source else ["--instance-only"]), *_config(config), timeout=900)

    def start(self, name: str) -> None:
        self.run(*self._in("start"), name)

    def stop(self, name: str) -> None:
        """Lets the system shut down. When it does not, it is switched off."""
        if self.run(*self._in("stop"), name, "--timeout", "60", check=False, timeout=120).returncode:
            self.run(*self._in("stop"), name, "--force", check=False)

    def switch_off(self, name: str) -> None:
        self.run(*self._in("stop"), name, "--force")

    def unset(self, name: str, key: str) -> None:
        self.run(*self._in("config", "unset"), name, key)

    def delete(self, name: str) -> None:
        self.run(*self._in("delete"), "--force", name, check=False)

    def snapshot(self, name: str, snapshot: str) -> None:
        self.run(*self._in("snapshot", "create"), name, snapshot, "--reuse")

    # ---- inside --------------------------------------------------------------

    def shell(self, name: str, script: str, *, timeout: float = 120, check: bool = False) -> subprocess.CompletedProcess[str]:
        """Runs a script in the container as root. It is given on standard input, so nothing has to be quoted."""
        return self.run(*self._in("exec"), name, "-T", "--", "sh", stdin=script, timeout=timeout, check=check)

    def long(self, name: str, script: str, *, timeout: float = 1200) -> subprocess.CompletedProcess[str]:
        """Like shell, for something that takes minutes. It runs on its own in the container and is asked again and again
        whether it has ended, because on a busy machine the connection of one long "exec" breaks (seen on 2026-12-26)."""
        self.push(name, "/root/lab-step", script, "0700")
        self.shell(name, "rm -f /root/lab-done\nsetsid sh -c 'sh /root/lab-step > /root/lab-out 2>&1; echo $? > /root/lab-end; mv /root/lab-end /root/lab-done' > /dev/null 2>&1 < /dev/null &", check=True)
        end = time.monotonic() + timeout * PATIENCE
        while time.monotonic() < end:
            time.sleep(3)
            try:
                done = self.shell(name, "cat /root/lab-done")
            except IncusError:
                continue
            if done.returncode == 0 and done.stdout.strip().isdigit():
                shown = self.shell(name, "tail -c 4000 /root/lab-out; rm -f /root/lab-step /root/lab-done /root/lab-out").stdout
                return subprocess.CompletedProcess([], int(done.stdout), shown, "")
        raise IncusError(f"{name}: no end after {timeout * PATIENCE:.0f} s")

    def push(self, name: str, path: str, text: str | bytes, mode: str = "0644") -> None:
        self.run(*self._in("file", "push"), "-", f"{name}{path}", "--create-dirs", "--mode", mode, "--uid", "0", "--gid", "0", stdin=text)

    def push_file(self, name: str, source: Path, path: str, mode: str = "0644") -> None:
        self.run(*self._in("file", "push"), str(source), f"{name}{path}", "--create-dirs", "--mode", mode, "--uid", "0", "--gid", "0", timeout=600)

    def open_archive(self, name: str, port: int) -> None:
        """A port inside of the container that leads to the proxy of the lab machine, without a network."""
        self.run(*self._in("config", "device", "add"), name, "archive", "proxy", f"listen=tcp:127.0.0.1:{port}", f"connect=tcp:127.0.0.1:{port}", "bind=instance")

    def close_archive(self, name: str) -> None:
        self.run(*self._in("config", "device", "remove"), name, "archive")


def _config(config: dict[str, str]) -> list[str]:
    return [word for key, value in config.items() for word in ("--config", f"{key}={value}")]
