"""Write what the page "Detection content" of a console from compose.yaml shows
about the version data.

    python3 -I helper_status.py <volume of fetch> <status.json> <problem of sign>

The container fetch leaves a few lines in its volume, and the console does not see
that volume. The container sign runs this every half minute. It gives the console
one small file. Text in there can come from a list of a maker, so it is cut and
cleaned here, and the console does that once more.
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import subprocess
import sys

STATES = {"off", "waiting", "fetching", "current", "held", "failed"}
PARTS = {"linux": "packages of Linux distributions", "programs": "programs", "windows": "Windows", "network": "network devices"}


def clean(value: str, limit: int = 300) -> str:
    text = " ".join("".join(c if c.isprintable() else " " for c in value).split())
    return text if len(text) <= limit else text[:limit] + "..."


def read(path: pathlib.Path, limit: int = 4096) -> str:
    """The start of a small file, "" when there is none. A link is not followed."""
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def moment(value: str) -> str | None:
    """Seconds since 1970 as the console reads them. 0 means never."""
    if not value.isdigit() or not 0 < int(value) < 1 << 40:
        return None
    return datetime.datetime.fromtimestamp(int(value), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def part(names: str) -> str:
    """"linux programs" as "Packages of Linux distributions and programs"."""
    words = list(dict.fromkeys(PARTS.get(name, PARTS["linux"] if name.isalpha() else "") for name in names.split()))
    words = [word for word in words if word]
    if not words:
        return ""
    text = words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]
    return text[0].upper() + text[1:]


def status(fetch: pathlib.Path, problem: str, version: str, now: datetime.datetime) -> dict:
    lines = dict(line.split("=", 1) for line in read(fetch / "status").splitlines() if "=" in line)
    state = lines.get("state", "")
    out: dict = {"state": state if state in STATES else "waiting", "version": version, "written_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    for name, key in (("since", "since"), ("done", "done_at"), ("next", "next_at")):
        if at := moment(lines.get(name, "")):
            out[key] = at
    if out["state"] == "fetching":
        out["part"] = part(read(fetch / "version-data" / "names"))
        at_work = read(fetch / "version-data" / "work" / "now").splitlines()
        out["now"] = clean(at_work[0], 200) if at_work else ""
    out["problem"] = clean(lines.get("problem", ""))
    if problem:
        out["state"], out["problem"] = "failed", clean(problem)
    return {key: value for key, value in out.items() if value}


def main() -> int:
    fetch, target, problem = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
    said = subprocess.run(["provaset", "version"], capture_output=True, text=True, timeout=30, check=False).stdout.split()
    new = target.with_suffix(".new")
    new.write_text(json.dumps(status(fetch, problem, said[-1] if said else "", datetime.datetime.now(datetime.timezone.utc))) + "\n", encoding="utf-8")
    new.replace(target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
