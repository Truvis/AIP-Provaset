"""The known set as forms, for the benchmark and for the proof of the library. It holds answers and never goes near a reader."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .. import contracts, library
from ..back.attacks.rows import Knowledge
from ..back.kits import Kit, kit
from ..back.material import Material, of_form

HERE = Path(__file__).resolve().parent


@lru_cache(maxsize=1)
def flaws() -> dict[str, dict[str, Any]]:
    return yaml.safe_load((HERE / "known.yaml").read_text(encoding="utf-8"))["flaws"]


def form(cve: str) -> dict[str, Any]:
    """A form as the front half would hand it over. No claims stand behind it, so its origin is "model"."""
    entry = flaws()[cve]
    shape = library.shape(entry["shape"])
    return contracts.require("form", {
        "schema_version": "1.0", "cve": cve, "made_at": "2026-12-25T00:00:00Z", "shape": {"id": shape["id"], "version": shape["version"], "sha256": library.shape_sha256(shape["id"])},
        "claims_sha256": hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest(), "complete_statement": {"value": entry["complete"], "claims": []}, "origin": "model",
        "slots": [{"slot": name, "value": value, "claims": [], "by": "code"} for name, value in entry["slots"].items()],
        "open": [], "fallback": library.FALLBACK, "in_addition": [], "needs_person": [],
    })


def material(cve: str) -> Material | None:
    entry = flaws()[cve]
    out = of_form(entry["shape"], entry["slots"])
    if out is not None:
        out.examples = [*out.examples, *entry.get("examples", [])]
    return out


def knowledge(cve: str) -> Knowledge:
    carriers: dict[str, list[str]] = {}
    for carrier in flaws()[cve]["slots"].get("carriers", []):
        carriers.setdefault(carrier["manager"], []).append(carrier["package"])
    return Knowledge(cve=cve, carriers=tuple((m, tuple(names)) for m, names in carriers.items()), **{k: tuple(str(x) for x in v) if isinstance(v, list) else str(v) for k, v in flaws()[cve]["know"].items()})


def kits(cve: str) -> list[Kit]:
    out = []
    for name in flaws()[cve].get("lab", []):
        made = kit(name, material(cve))
        made.material.prefer |= flaws()[cve].get("prefer", {})
        out.append(made)
    return out


def versions(cve: str) -> dict[str, str]:
    """The fixed version of the release on which the kits run, from the feeds, for machines whose package entry is changed by hand."""
    return dict(flaws()[cve].get("versions") or {})


@contextmanager
def instead(other: dict[str, dict[str, Any]]) -> Iterator[None]:
    """For the held-back part: the functions of this module speak about other flaws for a while."""
    global flaws
    normal = flaws
    flaws = lambda: other  # type: ignore[assignment]  # noqa: E731
    try:
        yield
    finally:
        flaws = normal
