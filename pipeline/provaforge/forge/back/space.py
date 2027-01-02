"""What the lab may use of the disk, and what it takes away again.

A session of the daily run has a fixed disk, and a full one breaks everything that
runs on it. So nothing is made below MIN_FREE, the images of a flaw go when its
machines were asked, and what a run left that was cut off goes before the next
one begins. Only things with the own prefix are touched, and never one in use.
"""

from __future__ import annotations

import fcntl
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ...util import PipelineError, info

MIN_FREE = 2.5  # GB. The engine makes no image and starts no lab with less
LABEL = "provaset.lab.for"  # the flaw that an image was made for
GB = 1 << 30


def _docker(*argv: str) -> str:
    try:
        return subprocess.run(["docker", *argv], capture_output=True, text=True, errors="replace", check=False, timeout=300).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def places() -> list[Path]:
    """Where the lab writes: the images of Docker and the directory for temporary files."""
    root = Path(_docker("info", "-f", "{{.DockerRootDir}}") or "/")
    return [root if root.is_dir() else Path("/"), Path(tempfile.gettempdir())]


def free() -> float:
    """GB that are free at the tightest of these places."""
    return min(shutil.disk_usage(place).free for place in places()) / GB


def _alive(pid: str) -> bool:
    return Path(f"/proc/{pid}").exists()


def folder(name_prefix: str, what: str) -> tempfile.TemporaryDirectory[str]:
    """A temporary directory that says whose it is, so that a later run can take it away when this one is cut off."""
    return tempfile.TemporaryDirectory(prefix=f"{name_prefix}-{os.getpid()}-{what}-")


def images(image_prefix: str) -> list[dict[str, str]]:
    """The images that were made for flaws under this prefix: name, flaw, MB."""
    out = []
    for line in _docker("images", "--filter", f"label={LABEL}", "--format", "{{.Repository}}:{{.Tag}}").splitlines():
        if line.startswith(f"{image_prefix}/"):
            shown = _docker("image", "inspect", "-f", f'{{{{index .Config.Labels "{LABEL}"}}}} {{{{.Size}}}}', line).split()
            out.append({"name": line, "for": shown[0] if shown else "", "mb": str(int(shown[1]) >> 20) if len(shown) > 1 else "0"})
    return out


def mark(image: str, cve: str) -> None:
    """Says on an image of a fixture for which flaw it was made, so that it goes like the others, also when the run is cut off."""
    subprocess.run(["docker", "build", "-q", "-t", image, "-"], input=f"FROM {image}\nLABEL {LABEL}={cve}\n", capture_output=True, text=True, check=False, timeout=300)


def remove(image_prefix: str, cve: str | None = None, keep: tuple[str, ...] = ()) -> int:
    """Takes the images of one flaw away, or of all. Docker refuses one that a container uses, and that is right."""
    gone = 0
    for image in images(image_prefix):
        if (cve is None or image["for"] == cve) and image["for"] not in keep:
            _docker("rmi", image["name"])
            gone += 1
    return gone


def leftovers(name_prefix: str) -> dict[str, list[str]]:
    """Containers and directories of runs that are no longer there. Their names have the number of the process."""
    mine = re.compile(rf"{re.escape(name_prefix)}-([0-9]+)-.+")
    containers = [n for n in _docker("ps", "-a", "--format", "{{.Names}}").splitlines() if (m := mine.fullmatch(n)) and not _alive(m[1])]
    folders = [str(p) for p in Path(tempfile.gettempdir()).iterdir() if (m := mine.fullmatch(p.name)) and p.is_dir() and not p.is_symlink() and not _alive(m[1])]
    return {"containers": containers, "folders": folders}


def tidy(name_prefix: str) -> int:
    """Takes away what runs left that were cut off."""
    found = leftovers(name_prefix)
    for name in found["containers"]:
        _docker("rm", "-f", "-v", name)
    for path in found["folders"]:
        shutil.rmtree(path, ignore_errors=True)
    return len(found["containers"]) + len(found["folders"])


def need(name_prefix: str, image_prefix: str, cve: str, gb: float = 0.0) -> None:
    """Room for gb more, or an error. First goes what nobody needs any more: remains of old runs, then the images of other flaws."""
    if free() - gb >= MIN_FREE:
        return
    tidy(name_prefix)
    if free() - gb < MIN_FREE:
        remove(image_prefix, keep=(cve,))
    left = free()
    if left - gb < MIN_FREE:
        raise PipelineError(f"the disk has {left:.1f} GB free, and this needs {gb:.1f} GB and {MIN_FREE} GB that stay free. Nothing was made. Look at \"forge clean\" and at \"docker system df\"")


@contextmanager
def alone(name_prefix: str) -> Iterator[None]:
    """One heavy piece of work at a time under one prefix, whoever starts it. The lock ends with the process."""
    path = Path(tempfile.gettempdir()) / f"{name_prefix}.lock"
    with path.open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            info("another run uses the lab. This one waits")
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def report(name_prefix: str, image_prefix: str) -> dict[str, Any]:
    made = images(image_prefix)
    return {"free_gb": round(free(), 1), "min_free_gb": MIN_FREE, "images": made, "images_gb": round(sum(int(i["mb"]) for i in made) / 1024, 1)} | leftovers(name_prefix)
