"""Draws the held-back part (F10): flaws with known truth whose names stay out of the repository and of every result.

    python -m provaforge.forge bench hold-back --count 6 --branch det-2 --out ~/provaset-held-back/held-back.yaml

It draws by chance from the flaws of batch 2 that need no hand-written form:
their truth is the rows of the dossier and the shape package-only. A flaw with
a condition is added by a person, with the form in the way of known.yaml. The
program prints how many it drew and the hash of the file, and no name.
"""

from __future__ import annotations

import json
import random
import subprocess
from pathlib import Path
from typing import Any

import yaml

from ...util import PipelineError, sha256_hex
from .. import library
from ..back.machine import MANAGER, binaries, own_rows
from ..back.scanner import REPO

FALLBACK = library.FALLBACK


def _dossier(branch: str, cve: str) -> dict[str, Any] | None:
    done = subprocess.run(["git", "show", f"{branch}:content/dossiers/{cve}/rows.json"], cwd=REPO, capture_output=True, text=True, check=False)
    return json.loads(done.stdout) if done.returncode == 0 else None


def entry_of(document: dict[str, Any], tier: str) -> dict[str, Any] | None:
    """The form of a version-only flaw from its rows, or None when they compare nothing."""
    fields = ("id", "ecosystem", "distro", "release", "package", "package_kind", "binaries", "module", "introduced", "fixed", "status", "source")
    rows = [{k: r[k] for k in fields if k in r} for r in document.get("rows") or []]
    if not own_rows(rows):
        return None
    carriers = {(b, MANAGER[r["ecosystem"]]): {"package": b, "manager": MANAGER[r["ecosystem"]], "epoch": r["fixed"].partition(":")[0] if ":" in r["fixed"] else None}
                for r in own_rows(rows) for b in binaries(r)}
    return {"tier": tier, "shape": FALLBACK, "complete": False, "slots": {"carriers": list(carriers.values())[:32]}, "know": {}, "rows": rows}


def draw(count: int, branch: str, out: Path, *, chance: random.Random | None = None) -> str:
    """Writes the file and returns its hash."""
    out = out.expanduser().resolve()
    if REPO in out.parents:
        raise PipelineError("the held-back part must not stand in the repository")
    if out.exists():
        raise PipelineError("there is a held-back part already. Drawing again would make an earlier score worthless")
    pool = [f for f in library.known_flaws()["flaws"] if f["set"] == "batch-2" and f["shape"] == FALLBACK]
    (chance or random.SystemRandom()).shuffle(pool)
    flaws = {}
    for flaw in pool:
        document = _dossier(branch, flaw["cve"])
        entry = entry_of(document, flaw["tier"]) if document else None
        if entry:
            flaws[flaw["cve"]] = entry
        if len(flaws) == count:
            break
    if len(flaws) < count:
        raise PipelineError(f"only {len(flaws)} flaws of the branch can be held back")
    out.parent.mkdir(parents=True, exist_ok=True)
    text = "# The held-back part of the benchmark. NO READER, NO REPORT AND NO COMMIT MAY NAME A FLAW OF THIS FILE.\n" + yaml.safe_dump({"version": 1, "flaws": flaws}, sort_keys=False)
    out.write_text(text, encoding="utf-8")
    out.chmod(0o600)
    return sha256_hex(text.encode())
