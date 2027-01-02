"""Causes and lessons with their place (F9).

learn() turns the misses of one flaw into lessons. collect() puts the lessons
of many flaws together: a cause that comes back in several flaws is worth a
repair in its place, one that stands alone may be a mistake of its form.
Nothing here writes into rules, shapes or code. A person or an agent does, and
the library then tries it again on every check.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .. import library

HERE = Path(__file__).resolve().parent


@lru_cache(maxsize=1)
def places() -> dict[str, Any]:
    return yaml.safe_load((HERE / "lessons.yaml").read_text(encoding="utf-8"))


def problems() -> list[str]:
    """Classes without a place, and places without a class."""
    known, named = set(library.attack_classes()), set(places()["classes"])
    return [f"{name}: no place" for name in sorted(known - named)] + [f"{name}: no such class" for name in sorted(named - known)]


def learn(score: dict[str, Any], attacks: dict[str, Any], proof: dict[str, Any]) -> list[dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    group_of = {name: entry["class"] for entry in attacks["classes"] for name in [c["id"] for c in entry["cases"]]}
    for kind in ("wrong_safe", "wrong_alarms"):
        for miss in score[kind]:
            cause = miss["cause"] or group_of.get(miss["name"]) or "state"
            place = places()["classes"].get(cause, {}).get("place") or "shape"
            entry = out.setdefault((kind, cause), {"cause": cause, "kind": kind.rstrip("s") if kind == "wrong_alarms" else kind, "place": place, "first": places()["classes"].get(cause, {}).get("first", "the table of states"), "count": 0, "examples": []})
            entry["count"] += 1
            if len(entry["examples"]) < 3:
                entry["examples"].append(miss["name"])
    unbuilt = [r["state"] for r in proof["results"] if r["proven"] == "no"]
    if unbuilt:
        out["recipe", "state"] = {"cause": "state-not-built", "kind": "unproven", "place": "recipe", "first": "back/recipes.yaml", "count": len(unbuilt), "examples": unbuilt[:3]}
    return sorted(out.values(), key=lambda e: (e["kind"] != "wrong_safe", -e["count"]))


def collect(by_flaw: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The causes over many flaws, the most frequent first: [{cause, kind, place, first, flaws, count}]."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for cve, lessons in by_flaw.items():
        for lesson in lessons:
            entry = out.setdefault((lesson["kind"], lesson["cause"]), {k: lesson[k] for k in ("cause", "kind", "place", "first")} | {"flaws": [], "count": 0})
            entry["flaws"].append(cve)
            entry["count"] += lesson["count"]
    return sorted(out.values(), key=lambda e: (e["kind"] != "wrong_safe", -len(e["flaws"]), -e["count"], e["cause"]))
