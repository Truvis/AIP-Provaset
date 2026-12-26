"""Reads the table and turns each row and setting into one machine with what is true for it.

Nothing here asks the scanner. What is true follows from the words "affected"
and "repaired" of a row and from what a setting closes, both written by hand
from the words of the vendor.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
RECIPES = HERE.parents[1] / "pipeline/provaforge/forge/back/recipes.yaml"

OPEN, CLOSED, REPAIRED, UNCLEAR = "open", "closed", "repaired", "unclear"
TRUTHS = (OPEN, CLOSED, REPAIRED, UNCLEAR)

CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
NAME = re.compile(r"^[a-z][a-z0-9.-]{1,30}$")
DAY = re.compile(r"^20\d{6}T\d{6}Z$")
HASH = re.compile(r"^[0-9a-f]{64}$")
SETTING_FIELDS = {"says", "first", "write", "run", "restart", "ends", "proof", "closes", "unclear"}
PROOF_FIELDS = {"run", "ask", "has", "hasnt", "exit"}
SERVICE_FIELDS = {"title", "like", "packages", "with", "unit", "recipe", "memory", "nested", "install", "installed", "writes", "settings"}
ROW_FIELDS = {"id", "service", "base", "version", "also", "packages", "day", "suite", "url", "states", "flaws", "repairs", "source"}


class TableError(Exception):
    """The table has a mistake. The text names all of them."""


@dataclass(frozen=True)
class Truth:
    word: str
    why: str


@dataclass
class Build:
    """One version of one service on one system. Its machines differ in the setting only."""

    id: str
    service_id: str
    service: dict[str, Any]
    base_id: str
    base: dict[str, Any]
    row: dict[str, Any]
    machines: list[Machine] = field(default_factory=list)

    @property
    def family(self) -> str:
        return str(self.base["family"])

    @property
    def packages(self) -> list[str]:
        return list(self.row.get("packages") or (self.service.get("packages") or {}).get(self.family, []))

    @property
    def unit(self) -> str:
        return str((self.service.get("unit") or {}).get(self.family, ""))

    @property
    def version(self) -> str:
        return str(self.row["version"])

    @property
    def versions(self) -> list[str]:
        """The version of the row, and other numbers that packages of the same build carry."""
        return [self.version, *(self.row.get("also") or [])]


@dataclass
class Machine:
    build: Build
    setting_id: str
    setting: dict[str, Any]
    truths: dict[str, Truth]

    @property
    def id(self) -> str:
        return f"{self.build.id}--{self.setting_id}"

    @property
    def memory(self) -> int:
        return int(self.build.service["memory"])


@dataclass
class Table:
    data: dict[str, Any]
    builds: list[Build]

    @property
    def machines(self) -> list[Machine]:
        return [m for b in self.builds for m in b.machines]


def recipes() -> dict[str, dict[str, Any]]:
    """The recipes of the detection engine. The lab takes the program's own test command from there."""
    out: dict[str, dict[str, Any]] = yaml.safe_load(RECIPES.read_text(encoding="utf-8"))["kits"]
    return out


def ask(recipe: dict[str, Any], keys: list[str]) -> str:
    """Shell that asks the program's own test what holds, one line "key<TAB>value" for each key (see kits.py, look_file)."""
    where = f"{recipe['file_option']} {recipe['main']}".strip()
    return str(recipe["test"]).replace("%A", where).replace("%K", "|".join(re.escape(k).replace("\\ ", " ") for k in keys))


def load(path: Path = HERE / "table.yaml") -> Table:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    problems = _problems(data)
    if problems:
        raise TableError("\n".join(problems))
    builds = []
    for row in data["rows"]:
        build = Build(row["id"], row["service"], service_of(data, row["service"]), row["base"], data["bases"][row["base"]], row)
        for name in row["states"]:
            setting = build.service["settings"][name]
            build.machines.append(Machine(build, name, setting, {cve: _truth(cve, word, name, setting, row) for cve, word in row["flaws"].items()}))
        builds.append(build)
    return Table(data, builds)


def service_of(data: dict[str, Any], name: str) -> dict[str, Any]:
    """A service with "like" has everything of the other one but its settings and what it names itself."""
    own = data["services"][name]
    if "like" not in own:
        return dict(own)
    whole = copy.deepcopy({k: v for k, v in data["services"][own["like"]].items() if k != "settings"})
    whole.update({k: v for k, v in own.items() if k != "like"})
    return whole


def _truth(cve: str, word: str, name: str, setting: dict[str, Any], row: dict[str, Any]) -> Truth:
    if word == "repaired":
        return Truth(REPAIRED, f"{row['version']} has the repair")
    if cve in ((row.get("repairs") or {}).get(name) or {}):
        return Truth(REPAIRED, row["repairs"][name][cve])
    if cve in (setting.get("closes") or {}):
        return Truth(CLOSED, setting["closes"][cve])
    if cve in (setting.get("unclear") or {}):
        return Truth(UNCLEAR, setting["unclear"][cve])
    return Truth(OPEN, f"{row['version']} has the flaw, and nothing in this setting closes it")


def _problems(data: Any) -> list[str]:
    """Every mistake at once, in words."""
    out: list[str] = []

    def bad(where: str, what: str) -> None:
        out.append(f"{where}: {what}")

    if not isinstance(data, dict) or data.get("version") != 1:
        return ["the table is not of version 1"]
    known = recipes()
    for name, base in data["bases"].items():
        if not NAME.match(name):
            bad(name, "a name has small letters, digits, dots and hyphens")
        if base.get("family") not in ("debian", "redhat"):
            bad(name, "family is debian or redhat")
        make = base.get("make") or {}
        if make.get("way") not in ("debootstrap", "rootfs", "installroot"):
            bad(name, "make.way is debootstrap, rootfs or installroot")
        if make.get("way") == "debootstrap" and not DAY.match(str(base.get("day"))):
            bad(name, "day is missing")
        if make.get("way") == "rootfs" and not HASH.match(str(make.get("sha256"))):
            bad(name, "a downloaded root file system needs its sha256")
        if make.get("way") == "installroot" and (make.get("inside") not in data["bases"] or not HASH.match(str(make.get("key_sha256")))):
            bad(name, "installroot needs a base to work in and the sha256 of the key")
    for name in data["services"]:
        own = data["services"][name]
        if own.get("like") and own["like"] not in data["services"]:
            bad(name, f"there is no service {own['like']}")
            continue
        service = service_of(data, name)
        for extra in sorted(set(own) - SERVICE_FIELDS):
            bad(name, f"unknown field {extra}")
        if not isinstance(service.get("memory"), int):
            bad(name, "memory is a number of MB")
        if service.get("recipe") and service["recipe"] not in known:
            bad(name, f"the detection engine has no recipe {service['recipe']}")
        if not service.get("packages") and not (service.get("install") and service.get("installed")):
            bad(name, "without packages it needs install and installed")
        for key, setting in service["settings"].items():
            where = f"{name}, setting {key}"
            if not isinstance(key, str) or not re.match(r"^[a-z]{2,10}$", key):
                bad(where, 'the name is no word. on and off need quotes in YAML ("on")')
                continue
            for extra in sorted(set(setting) - SETTING_FIELDS):
                bad(where, f"unknown field {extra}")
            if not setting.get("says"):
                bad(where, "says is missing")
            if not setting.get("proof"):
                bad(where, "without a proof nobody knows whether the state is there")
            if "first" in setting and (setting["first"] not in service["settings"] or setting.get("restart") is not False):
                bad(where, "first names another setting of the service, and restart has to be false")
            if "ends" in setting and (not service.get("unit") or setting.get("restart") is False):
                bad(where, "ends says why the service stops by itself. It needs a unit and a restart")
            for proof in setting.get("proof") or []:
                if set(proof) - PROOF_FIELDS or ("run" in proof) == ("ask" in proof) or not set(proof) & {"has", "hasnt", "exit"}:
                    bad(where, "a proof has run or ask, and has, hasnt or exit")
                if "ask" in proof and not service.get("recipe"):
                    bad(where, "ask needs a recipe")
                if proof.get("exit") not in (None, "ok", "refused"):
                    bad(where, "exit is ok or refused")
                for pattern in (proof.get("has"), proof.get("hasnt")):
                    try:
                        re.compile(pattern or "")
                    except re.error as exc:
                        bad(where, f"pattern {pattern!r}: {exc}")
    seen: set[str] = set()
    for row in data["rows"]:
        where = str(row.get("id"))
        if not NAME.match(where) or "--" in where:
            bad(where, "an id has small letters, digits and single hyphens, at most 31")
        if where in seen:
            bad(where, "this id is there twice")
        seen.add(where)
        for extra in sorted(set(row) - ROW_FIELDS):
            bad(where, f"unknown field {extra}")
        if row.get("service") not in data["services"] or row.get("base") not in data["bases"]:
            bad(where, "unknown service or base")
            continue
        service, base = service_of(data, row["service"]), data["bases"][row["base"]]
        if service.get("packages") and base["family"] not in service["packages"]:
            bad(where, f"the service has no packages for the family {base['family']}")
        if service.get("packages") and base["family"] == "debian" and not DAY.match(str(row.get("day"))):
            bad(where, "day is missing, a day on which the archive had this version")
        if not service.get("packages") and not str(row.get("url", "")).startswith("https://"):
            bad(where, "url is missing, the file of the project")
        if not str(row.get("source", "")).startswith("https://"):
            bad(where, "source is missing, the page behind affected and repaired")
        for name in row.get("states") or [None]:
            if name not in service["settings"]:
                bad(where, f"the service has no setting {name!r}")
        if not row.get("flaws"):
            bad(where, "no flaw: nothing would be expected of this machine")
        for name, repairs in (row.get("repairs") or {}).items():
            if name not in (row.get("states") or []) or set(repairs) - set(row.get("flaws") or {}):
                bad(where, "repairs names a setting and a flaw of this row, with the reason")
        for cve, word in (row.get("flaws") or {}).items():
            if not CVE.match(cve) or word not in ("affected", "repaired"):
                bad(where, f"{cve}: {word} (affected or repaired)")
    return out
