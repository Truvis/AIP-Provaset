"""Claims into the slots of a shape (F4). Code does it, and only claims on which both readers agree or that were settled count.

Every slot gets the claims behind it. A slot that nobody can fill is named with
the reason, and when it is one that the shape needs, the form becomes one of
package-only: the version alone then decides, which is still true.

What is decided here on the careful side:

- a default that is not stated, or that differs between platforms, is unknown
- a value that nobody calls safe is not on the list of safe ones
- "not exposed" needs a complete statement of the vendor about every setting
  and every role of the condition, not about one of them
- two conditions without a word on how they belong together are not joined by a guess
"""

from __future__ import annotations

import re
import shlex
from functools import lru_cache
from typing import Any

from ... import schemas
from .. import contracts, library, templates
from . import compare, names, pages

RULES = "1.3"  # raised when the same claims would fill another form. Every form of an older version is then opened again
MANAGER = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}
SWITCHES = ("is_on", "is_off", "is_set", "is_not_set", "is_not_empty")
OPPOSITE = {"is_on": "is_off", "is_off": "is_on", "is_set": "is_not_set", "equals": "not_equals", "contains": "contains_not", "is_not_empty": "is_not_set"}


class _Open(Exception):
    """A slot that cannot be filled, with the reason and the work order that would help."""

    def __init__(self, slot: str, why: str, order: str | None = None) -> None:
        super().__init__(why)
        self.slot, self.why, self.order = slot, compare._line(why), order


@lru_cache(maxsize=2)
def instance_programs() -> tuple[str, ...]:
    """The programs that the fact instances knows."""
    import json

    return tuple(json.loads((schemas.find_schema_dir() / "facts.schema.json").read_text(encoding="utf-8"))["$defs"]["program_name"]["enum"])


def with_settings(program: str | None) -> bool:
    """Whether instances gives the settings of this program."""
    entry = library.programs().get(program or "")
    return bool(entry and entry["instances"] and entry["keys"]) or program in ("nmbd", "winbindd")


# --- carriers: from rows and programs.yaml, never from a claim --------------------


def carriers(rows: list[dict[str, Any]], program: str | None, hints: dict[str, Any] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """The packages that hold the flawed code, and what a person should know about them."""
    known = library.programs().get(program or "", {}).get("packages", {})
    binaries = (hints or {}).get("binaries", {})
    out: dict[tuple[str, str], set[str | None]] = {}
    for row in rows:
        if row["ecosystem"] == "product":
            continue
        manager = MANAGER[row["ecosystem"]]
        if row.get("binaries"):
            packages = row["binaries"]
        elif row["package_kind"] == "binary":
            packages = [row["package"]]
        else:
            packages = known.get(row["ecosystem"]) or (_installed(row["package"], binaries.get(row["package"], [])) if row["ecosystem"] == "deb" else []) or [row["package"]]
        version = row["fixed"] or row["introduced"]
        epoch = version.split(":", 1)[0] if version and ":" in version else None
        for package in packages:
            seen = out.setdefault((package, manager), set())
            if version:
                seen.add(epoch)
    lines = []
    result = []
    for (package, manager), epochs in out.items():
        if len(epochs) > 1:
            lines.append(f"The rows name {package} ({manager}) with different epochs. Bounds of upstream versions are not tested on it.")
        result.append({"package": package, "manager": manager, "epoch": next(iter(epochs)) if len(epochs) == 1 else None})
    return result[:32], lines


def _installed(source: str, names_: list[str]) -> list[str]:
    """The packages of a source that a machine can have for good. Those of a kernel have the number of one build in their
    names, so the source stands for them, and a name that ends in -di or -udeb is a part of the installer."""
    if library.is_kernel("deb", source):
        return [source]
    return sorted(name for name in names_ if not name.endswith(("-di", "-udeb")))


# --- one setting ------------------------------------------------------------------


def _limits(claims: list[dict[str, Any]]) -> compare._Scope:
    return compare._Scope.of([compare.as_said(c) for c in claims])


def _key(claim: dict[str, Any]) -> str | None:
    name = names.setting(claim["setting"])
    return names.bare(name) if name else None


def _pattern_problem(pattern: str) -> str | None:
    """Why a pattern of a reader cannot be used. The scanner takes RE2, which has no look around and no back reference."""
    if re.search(r"\(\?(?:[=!]|<[=!])|\\[1-9]", pattern):
        return "the pattern uses what the scanner's language of patterns does not know"
    try:
        re.compile(pattern.replace("[:space:]", r"\s"))
    except re.error as exc:
        return f"the pattern cannot be read: {exc}"
    return "the pattern is longer than 300 characters" if len(pattern) > 300 else None


def _band(everything: list[dict[str, Any]], defaults: list[dict[str, Any]], platforms: set[str], lines: list[str], check: dict[str, Any]) -> list[dict[str, Any]]:
    """What holds when the setting is not written, per version. Unknown whenever the claims do not say it for everybody.

    "Through 7.1" about a flaw that ends with 7.1 speaks for every affected
    version. For a default that opens the flaw any claim may say where the flaw
    ends. For one that closes it both readers have to agree on that as well.
    """
    key = check["key"]
    unknown = [{"from": None, "before": None, "value": None}]
    if not defaults:
        lines.append(f"No page says what holds when {key} is not set. Such a machine gets an unknown answer.")
        return unknown
    sure, any_reader = _limits([c for c in everything if c["state"] in ("agreed", "settled")]), _limits(everything)
    general, limited = [], []
    for claim in defaults:
        said = compare.as_said(claim)
        value = " ".join(claim["values"]).strip() or None
        scope = any_reader if value and _opens(check, value) else sure
        entry = (scope.limits(said), value, names.platform(claim["about"]["platform"]))
        if value and not _opens(check, value) and not any(pages.plain_default(s["quote"], value, versions=bool(claim["versions"]), platform=entry[2] is not None) for s in claim["sources"]):
            lines.append(f"{claim['id']} says that {key} is {value} when it is not set, in a sentence that does not say so for every machine. Such a machine gets an unknown answer.")
            entry = (entry[0], None, entry[2])
        (limited if entry[2] and platforms != {entry[2]} else general).append(entry)
    if not general:
        lines.append(f"The default of {key} is stated for one platform only ({', '.join(sorted({str(e[2]) for e in limited}))}). For the others it is not known.")
        return unknown
    if any(names.value(e[1] or "") not in {names.value(g[1] or "") for g in general} for e in limited):
        lines.append(f"The default of {key} differs between platforms, so a machine without it gets an unknown answer.")
        return unknown
    if all(entry[0] == (None, None, None) for entry in general):
        values = {names.value(e[1] or "") for e in general}
        return [{"from": None, "before": None, "value": general[0][1]}] if len(values) == 1 else unknown
    general.sort(key=lambda e: compare._numbers(e[0][0] or "0") or [])
    out = []
    for number, ((low, high, through), value, _) in enumerate(general):
        following = general[number + 1][0][0] if number + 1 < len(general) else None
        if high is None and through is not None:
            if following is None or not compare._newer(following, through):
                lines.append(f"The default of {key} is stated through {through} and nobody says what holds after it, so a machine without it gets an unknown answer.")
                return unknown
            high = following
        out.append({"from": low, "before": high or following, "value": value})
    return out


def _request_problem(slot: str, program: str | None, file: dict[str, Any] | None, key: str) -> None:
    """Refuses a name that the scanner cannot ask for, before it gets anywhere near an expression."""
    if file:
        request: dict[str, Any] = {"fact": file["fact"], "path": file["paths"][0], "format": file["format"]} | ({} if file["fact"] == "kv" else {"keys": [key]})
        fine = file["fact"] != "kv" or re.fullmatch(r"[^\sA-Z\"\\]{1,200}", key)
    else:
        request, fine = {"fact": "instances", "name": program, "keys": [key]}, True
    if not fine or schemas.schema_errors(schemas.FACT_REQUEST_REF, request):
        raise _Open(slot, f"{key!r} is no name that the scanner can ask {program or file['fact']} for")  # type: ignore[index]


def _opens(check: dict[str, Any], value: str) -> bool:
    try:
        return templates.value_means(check, value) == "true"
    except templates.TemplateError:
        return False


def check_of(claims: list[dict[str, Any]], conditions: list[dict[str, Any]], program: str | None, platforms: set[str], lines: list[str], *,
             everything: list[dict[str, Any]] | None = None, file: dict[str, Any] | None = None, slot: str = "check", closing: bool = False) -> tuple[dict[str, Any], list[str]]:
    """The slot type "check" from the conditions about one setting. closing: the claims say what closes the flaw, not what opens it."""
    key = names.key_for(program, conditions[0]["setting"])
    if file and file["fact"] == "kv":
        key = key.lower()
    if file or program in instance_programs():
        _request_problem(slot, program, file, key)
    ops = {names.test({"test": c["test"], "values": c["values"]}) for c in conditions}
    used = [c["id"] for c in conditions]
    if len({op for op, _ in ops}) != 1:
        raise _Open(slot, f"The claims test {key} in different ways: {', '.join(sorted(str(op) for op, _ in ops))}")
    op = next(iter(ops))[0]
    if op is None or op == "other":
        raise _Open(slot, f"The condition on {key} is one that no test of the form can hold. A person has to write it")
    if closing:
        if op not in OPPOSITE:
            raise _Open(slot, f"What closes the flaw by {key} cannot be turned round")
        op = OPPOSITE[op]
    if op in ("is_on", "is_off") and any(c["test"] == "equals" and all(v.strip().isdigit() for v in c["values"]) for c in conditions):
        op = "equals"  # "0" of a number is no word for off
    values = [] if op in SWITCHES else sorted({v for c in conditions for v in c["values"]})
    if op not in SWITCHES and not values:
        raise _Open(slot, f"No claim says with which value of {key} the flaw is open")
    if op == "matches":
        for pattern in values:
            problem = _pattern_problem(pattern)
            if problem:
                raise _Open(slot, f"{key}: {problem}")
        lines.append(f"The pattern for {key} was written by a reader. Try it against lines that you know.")
    mine = names.bare(names.setting(conditions[0]["setting"]) or "")
    safe: list[str] = []
    if op not in (*SWITCHES, "not_equals", "contains_not"):
        for claim in claims:
            # A value that only an example calls safe stays unknown: another sentence may be the one that allows "not exposed".
            if claim["kind"] == "safe_when" and _key(claim) == mine and claim["test"] in ("equals", "contains", "is_on", "is_off") and claim["completeness"] == "complete" \
                    and claim["basis"] == "quoted" and pages.alone(claim["sources"][0]["quote"], _words(claim, "setting", mine)) and _partners(claim, claims) == [] and _for_all(claim, everything or claims, platforms):
                safe += claim["values"]
                used += [claim["id"]]
        opened = {names.value(v) for v in values}
        safe = sorted({v for v in safe if names.value(v) not in opened})
    check: dict[str, Any] = {"key": key, "op": op, "values": values, "safe_values": safe, "default": []}
    if op not in ("is_set", "is_not_set", "is_not_empty"):
        defaults = [c for c in claims if c["kind"] == "default" and _key(c) == mine]
        check["default"] = band = _band(everything or claims, defaults, platforms, lines, check)
        if any(b["value"] is not None for b in band):
            used += [c["id"] for c in defaults]
    if op in ("is_on", "is_off"):
        words = templates.ON_WORDS + templates.OFF_WORDS
        if any(b["value"] is not None and b["value"].lower() not in words for b in check["default"]):
            raise _Open(slot, f"The default of the switch {key} is neither on nor off")
    return check, list(dict.fromkeys(used))


def _clauses(f: "_Filler", conditions: list[dict[str, Any]], program: str | None, slot: str) -> tuple[list, list[str]]:
    """Clauses from conditions of one list. Without a word on how they belong together nothing is guessed."""
    by_key: dict[str, list[dict[str, Any]]] = {}
    for claim in conditions:
        by_key.setdefault(_key(claim) or "", []).append(claim)
    groups = {(c["group"] or {}).get("name") for c in conditions}
    joined = {(c["group"] or {}).get("joined") for c in conditions}
    checks, used = [], []
    for entries in by_key.values():
        check, behind = check_of(f.claims, entries, program, f.platforms, f.lines, everything=f.all, file=f.file, slot=slot)
        checks.append(check)
        used += behind
    if len(checks) == 1:
        return [{"any_of": checks}], used
    if len(groups) != 1 or None in groups or len(joined) != 1:
        raise _Open(slot, "Several settings are named and no agreed claim says whether all of them have to hold or any one is enough")
    return ([{"any_of": checks}] if joined == {"any"} else [{"any_of": [c]} for c in checks]), used


# --- files ------------------------------------------------------------------------


def _file(claims: list[dict[str, Any]], program: str | None) -> tuple[dict[str, Any], list[str], str]:
    entry = library.programs().get(program or "")
    places = [c for c in claims if c["kind"] == "place" and c["place"]]
    if entry and entry["reader"] and entry["reader"].get("format"):
        paths = [p for p in entry["files"] if not contracts._errors_at(f"{contracts.BASE_URL}form.schema.json#/$defs/file/properties/paths/items", p)]
        if paths:
            return {"fact": entry["reader"]["fact"], "format": entry["reader"]["format"], "paths": paths[:10]}, [c["id"] for c in places], "code"
    raise _Open("file", f"The scanner has no reader for the configuration of {program or 'this program'}", order_for(program))


def order_for(program: str | None) -> str | None:
    """The work order that would make the settings of a program readable."""
    if not program:
        return None
    for order in gaps()["orders"]:
        if program in order["programs"]:
            return order["id"]
    slug = re.sub(r"[^a-z0-9]+", "-", program.lower()).strip("-")[:48].strip("-")
    return f"wo-config-of-{slug}" if slug else None


@lru_cache(maxsize=1)
def gaps() -> dict[str, Any]:
    from pathlib import Path

    import yaml

    return yaml.safe_load((Path(__file__).resolve().parent / "gaps.yaml").read_text(encoding="utf-8"))


# --- lines as examples ------------------------------------------------------------


def _lines_in(claim: dict[str, Any], key: str) -> list[list[str]]:
    """The words of every line of this kind that a quote shows."""
    out = []
    for source in claim["sources"]:
        for found in re.finditer(rf"(?<![\w-]){re.escape(key)}\s+([^;`\n]+)", source["quote"], re.IGNORECASE):
            try:
                args = shlex.split(found.group(1).strip().rstrip("."))
            except ValueError:
                args = found.group(1).split()
            if args:
                out.append(args[:32])
    return out


def _rules(claims: list[dict[str, Any]], conditions: list[dict[str, Any]], program: str | None) -> tuple[list, list, list[str]]:
    rules, examples, used = [], [], []
    for claim in conditions:
        key = names.key_for(program, claim["setting"])
        if claim["test"] != "matches" or not claim["values"]:
            raise _Open("rules", f"No claim gives a pattern for the lines {key}. A person has to write it")
        for pattern in claim["values"]:
            problem = _pattern_problem(pattern)
            if problem:
                raise _Open("rules", f"{key}: {problem}")
            rules.append({"key": key, "match": [{"argument": None, "pattern": pattern}]})
        used.append(claim["id"])
    keys = {r["key"] for r in rules}
    for claim in claims:
        if claim["kind"] in ("precondition", "safe_when", "how_to_see"):
            for key in sorted(keys):
                for args in _lines_in(claim, key):
                    example = {"key": key, "args": args, "open": claim["kind"] == "precondition"}
                    if example not in examples:
                        examples.append(example)
                        used.append(claim["id"])
    problems = contracts._example_problems(rules, examples)
    if problems:
        raise _Open("examples", f"The pattern does not pass the lines that the pages give: {problems[0]}")
    return rules[:8], examples[:32], list(dict.fromkeys(used))


# --- the form ---------------------------------------------------------------------


def _by(claims: list[dict[str, Any]], used: list[str]) -> str:
    readers = {r for c in claims if c["id"] in used for r in c["readers"]}
    return "person" if "person" in readers else "third_reading" if "third" in readers else "agreed"


def _program(claims: list[dict[str, Any]], *kinds: str) -> tuple[str | None, list[str]]:
    for kind in kinds:
        found = {}
        for claim in claims:
            name = names.program(claim["about"]["program"])
            if claim["kind"] == kind and name:
                found.setdefault(name, []).append(claim["id"])
        if len(found) == 1:
            return next(iter(found.items()))
        if len(found) > 1:
            return None, []
    return None, []


def _for_all(claim: dict[str, Any], everything: list[dict[str, Any]], platforms: set[str]) -> bool:
    """Whether a claim speaks for every affected version and every platform of the rows. One that names a part of them says nothing about the rest."""
    sure = _limits([c for c in everything if c["state"] in ("agreed", "settled")])
    platform = names.platform(claim["about"]["platform"])
    return sure.limits(compare.as_said(claim)) == (None, None, None) and (platform is None or platforms == {platform})


def _partners(claim: dict[str, Any], everything: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Other things that the same sentence, or the same group, asks for together with this one before a machine is safe."""
    group = claim["group"] or {}
    if group.get("joined") == "any":
        return []
    out = []
    for other in everything:
        if other["kind"] != "safe_when" or other["id"] == claim["id"] or compare.subject(compare.as_said(other)) == compare.subject(compare.as_said(claim)):
            continue
        together = bool(group) and (other["group"] or {}).get("name") == group["name"]
        shared = any(a["page"] == b["page"] and (a["quote"] in b["quote"] or b["quote"] in a["quote"]) for a in claim["sources"] for b in other["sources"])
        if together or shared and (other["group"] or {}).get("joined") != "any":
            out.append(other)
    return out


def _fits(claim: dict[str, Any], check: dict[str, Any] | None) -> bool:
    """Whether a sentence about safe machines names a state that the check calls safe.

    "Safe with the value none" says nothing about a machine where the setting is
    not there. Without a check the shape looks for lines, and only a machine
    without such a line is meant.
    """
    op, values = names.test({"test": claim["test"], "values": claim["values"]})
    if check is None or check["op"] in ("is_set", "is_not_set", "is_not_empty"):
        return op == ("is_not_set" if check is None else {"is_set": "is_not_set", "is_not_empty": "is_not_set", "is_not_set": "is_set"}[check["op"]])
    if op == "is_not_set":
        return True  # what holds then is said by the default of the check
    said = {"is_on": ("on",), "is_off": ("off",)}.get(op or "", values)
    try:
        return bool(said) and all(templates.value_means(check, value) == "false" for value in said)
    except templates.TemplateError:
        return False


def _for_every_server(claim: dict[str, Any], needed: list[tuple[str, str]], everything: list[dict[str, Any]]) -> bool:
    """Whether a sentence about a setting is not one about servers with a certain role or module only. The module with the flaw is no such part."""
    about = claim["about"]
    flawed = {names.module(c["about"]["module"]) for c in everything if c["kind"] == "flawed_part"}
    return (about["role"] is None or any(kind == "role" for kind, _ in needed)) and (about["module"] is None or names.module(about["module"]) in flawed)


def _words(claim: dict[str, Any], kind: str, name: str) -> list[str]:
    """How the sentence of a claim can call the thing that the condition needs."""
    about = claim["about"]
    if kind == "setting":
        return [names.bare(names.setting(claim["setting"]) or name)]
    if kind == "module":
        return [w for w in (about["module"], name, f"mod_{name.removesuffix('_module')}" if name.endswith("_module") else None) if w]
    if kind == "role":
        role = names.plain(about["role"]) or ""
        return [w for w in (role, *(["domain controller", "domain controllers", "dc"] if re.search(r"domain controller|\bdc\b", role) else [])) if w]
    spoken = [k for k, v in names.SPOKEN.items() if v == name]
    return [w for w in (about["program"], about["service"], name, *spoken, *library.programs().get(name, {}).get("names", [])) if w]


def _complete(claims: list[dict[str, Any]], needed: list[tuple[str, str]], everything: list[dict[str, Any]], platforms: set[str], checks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Whether the vendor's words cover every machine for every part of the condition, and the claims that say so.

    A claim that names safe machines counts when it names those that the check
    calls safe, and a condition only when its words make it a needed one: "only
    if", "requires", "not without". That all machines with a setting are open
    says nothing about the rest.
    """
    out: list[str] = []
    for kind, name in needed:
        def about(claim: dict[str, Any], kind: str = kind, name: str = name) -> bool:
            if kind == "setting":
                return _key(claim) == name
            if kind == "role":
                return names.plain(claim["about"]["role"]) is not None
            if kind == "module":
                return names.module(claim["about"]["module"]) == name
            # "Safe with this setting off" says nothing about a program that does not run.
            return claim["setting"] is None and (names.program(claim["about"]["program"]) == name or names.plain(claim["about"]["service"]) is not None)

        for wanted in ("safe_when", "precondition"):
            def says(claim: dict[str, Any], kind: str = kind, name: str = name, wanted: str = wanted) -> bool:
                words = _words(claim, kind, name)
                if kind == "setting" and not _for_every_server(claim, needed, everything):
                    return False
                if wanted == "precondition":
                    return any(pages.necessary(source["quote"], words, claim["values"]) for source in claim["sources"])
                if _partners(claim, everything) or (claim["group"] or {}).get("joined") == "all":
                    return False
                if kind == "setting" and not _fits(claim, checks.get(name)):
                    return False
                return any(pages.alone(source["quote"], words) and (kind == "setting" or pages.missing(source["quote"], words)) for source in claim["sources"])

            behind = [c["id"] for c in claims if c["kind"] == wanted and c["completeness"] == "complete" and c["basis"] == "quoted" and about(c) and _for_all(c, everything, platforms) and says(c)]
            if behind:
                out += behind
                break
        else:
            return {"value": False, "claims": []}
    return {"value": bool(needed), "claims": list(dict.fromkeys(out))[:16]}


class _Filler:
    def __init__(self, document: dict[str, Any], rows: list[dict[str, Any]], hints: dict[str, Any] | None) -> None:
        self.all = document["claims"]
        self.claims = [c for c in self.all if c["state"] in ("agreed", "settled")]
        self.rows, self.hints, self.doubts = rows, hints, document.get("doubts", [])
        self.platforms = {f"{r['distro']}" for r in rows if r["distro"]}
        self.lines: list[str] = []
        self.slots: list[dict[str, Any]] = []
        self.needed: list[tuple[str, str]] = []
        self.wanted = document["shape"]["chosen"]
        self.file: dict[str, Any] | None = None
        self.others: list[str] = []
        self.apart = ""  # why two parts of the condition may not belong together

    def put(self, slot: str, value: Any, used: list[str], by: str | None = None) -> None:
        self.slots.append({"slot": slot, "value": value, "claims": list(dict.fromkeys(used))[:32], "by": by or (_by(self.all, used) if used else "code")})

    def complete(self) -> dict[str, Any]:
        """May the check say "not exposed"? Not while another package has the flaw and the shape cannot name it."""
        if self.others and not any(s["slot"] == "other_parts" for s in self.slots):
            self.lines.append(f"The flaw is in {', '.join(self.others)} too, which this condition says nothing about. So the check never says \"not exposed\".")
            return {"value": False, "claims": []}
        checks = {names.bare(names.setting(c["key"]) or ""): c for s in self.slots if s["slot"] in ("check", "clauses") for c in self._checks(s["value"])}
        out = _complete(self.claims, self.needed, self.all, self.platforms, checks)
        why = self.left_out(out["claims"]) if out["value"] else ""
        doubted = sorted({d["about"] for d in self.doubts if ("setting", names.bare(names.setting(d["about"]) or "")) in self.needed})
        if out["value"] and not why and doubted:
            why = f"A page says something else about {', '.join(doubted)}."
        if why:
            self.lines.append(f"{why} So the check never says \"not exposed\".")
            return {"value": False, "claims": []}
        return out

    @staticmethod
    def _checks(value: Any) -> list[dict[str, Any]]:
        return [value] if isinstance(value, dict) else [check for clause in value for check in clause["any_of"]]

    def left_out(self, complete: list[str]) -> str:
        """Why a machine can be open although this condition is false: something else that opens the flaw is in no slot.

        A condition that has to hold as well may be missing, the check is only
        louder then. One that opens the flaw alone may not, and neither may one
        about which nobody says how it belongs to the others.
        """
        if self.apart:
            return self.apart
        # A claim can name the program and nothing else that this check looks at.
        used = {name for slot in self.slots if slot["slot"] not in ("program", "module_of", "file", "units", "carriers") for name in slot["claims"]}
        programs = {slot["value"] for slot in self.slots if slot["slot"] in ("program", "module_of")}
        for claim in self.all:
            # One reader is enough here too: the name can only take "not exposed" away.
            other = names.program(claim["about"]["program"]) if claim["kind"] == "flawed_part" else None
            if programs and other and other not in programs:
                return compare._line(f"{claim['id']} puts the flaw into {other}, and this check looks at {', '.join(sorted(programs))} only.")
        by_safe = all(c["kind"] == "safe_when" for c in self.all if c["id"] in complete)
        conditions = [c for c in self.all if c["kind"] == "precondition" and c["state"] != "one_reader"]
        for claim in conditions:
            about, joined = claim["about"], (claim["group"] or {}).get("joined")
            program = names.program(about["program"])
            what = claim["setting"] or about["module"] or about["role"] or (about["service"] if names.program(about["service"]) not in programs else None) \
                or (about["program"] if program not in programs | {None} else None)
            if claim["id"] in used:
                members = [c for c in conditions if joined == "any" and (c["group"] or {}).get("name") == claim["group"]["name"]]
                if joined == "any" and (len(members) < 2 or any(c["id"] not in used for c in members)):
                    return f"{claim['id']} is one of several conditions of which any one is enough, and this check does not hold the others."
            elif what and joined != "all" and not (by_safe and joined is None) and not (self.wanted in ("service-used", "listening-service") and program in programs):
                return compare._line(f"{claim['id']} names another condition ({what}) that this check does not look at, and no claim says that both have to hold.")
        return ""

    def other_parts(self, program: str | None) -> list[str]:
        """Packages that hold the flaw and are not those of the program. One reader is enough here: a name can only take "not exposed" away."""
        entry = library.programs().get(program or "")
        if entry is None:
            return []
        own = {p.lower() for of in entry["packages"].values() for p in of} | {n.lower() for n in entry["names"]} | {program}
        sources = {r["package"].lower() for r in self.rows if r["package_kind"] == "source"}
        found: dict[str, str] = {}
        for claim in self.all:
            package = names.plain(claim["about"]["package"]) if claim["kind"] == "flawed_part" else None
            if package and package not in own and package not in sources and names.program(package) != program and re.fullmatch(r"[a-z0-9][a-z0-9+._-]*", package):
                found.setdefault(package, claim["state"])
        return sorted(found)

    def conditions(self, *, with_setting: bool = True) -> list[dict[str, Any]]:
        return [c for c in self.claims if c["kind"] == "precondition" and bool(c["setting"]) == with_setting]

    def carriers(self, program: str | None) -> None:
        found, lines = carriers(self.rows, program, self.hints)
        if not found:
            raise _Open("carriers", "No row names a package, so there is nothing to compare a version with")
        self.lines += lines
        named = {c["about"]["package"].lower(): c["id"] for c in self.claims if c["kind"] == "flawed_part" and c["about"]["package"]}
        have = {c["package"].lower() for c in found} | {r["package"].lower() for r in self.rows}
        for package, claim in sorted(named.items()):
            if package not in have:
                self.lines.append(f"The claim {claim} puts the flawed code into {package}, which no row and no carrier names.")
        self.put("carriers", found, [])
        self.others = self.other_parts(program)

    def server(self, slot: str = "program") -> str:
        """The server program that reads the settings, when the scanner can list its instances with them."""
        program, used = _program(self.claims, "precondition", "default", "safe_when", "mitigation", "flawed_part", "affected_range", "fixed_version")
        if program is None:
            raise _Open(slot, "No agreed claim names the program, or the claims name several")
        if not with_settings(program):
            raise _Open(slot, f"The scanner cannot read the settings of every {program}", order_for(program))
        self.put("program", program, used)
        return program


def _one_setting(f: _Filler) -> list[dict[str, Any]]:
    conditions = f.conditions()
    if not conditions:
        raise _Open("check", "No agreed claim names a setting with the value that opens the flaw")
    if len({_key(c) for c in conditions}) > 1:
        raise _Open("check", "The claims name several settings, and this shape holds one")
    return conditions


def _server_setting(f: _Filler) -> None:
    conditions = _one_setting(f)
    program = f.server()
    check, used = check_of(f.claims, conditions, program, f.platforms, f.lines, everything=f.all, file=f.file)
    f.put("check", check, used)
    f.needed = [("setting", _key(conditions[0]) or "")]
    f.carriers(program)
    if f.others:
        f.put("other_parts", f.others, [c["id"] for c in f.claims if c["kind"] == "flawed_part" and names.plain(c["about"]["package"]) in f.others], "code")


def _file_setting(f: _Filler) -> None:
    conditions = _one_setting(f)
    program, _ = _program(f.claims, "precondition", "default", "place", "flawed_part", "affected_range")
    f.file, used, by = _file(f.claims, program)
    f.put("file", f.file, used, by)
    check, used = check_of(f.claims, conditions, program, f.platforms, f.lines, everything=f.all, file=f.file)
    f.put("check", check, used)
    units = sorted({c["about"]["service"] for c in f.claims if c["kind"] == "precondition" and c["about"]["service"]})
    if units:
        f.put("units", [u if "." in u else f"{u}.service" for u in units], [c["id"] for c in f.claims if c["kind"] == "precondition" and c["about"]["service"]])
    f.carriers(program)


def _reader(f: _Filler) -> str | None:
    """The program when its instances can be read, else its file."""
    try:
        return f.server()
    except _Open as first:
        program, _ = _program(f.claims, "precondition", "default", "mitigation", "place", "flawed_part", "affected_range")
        try:
            f.file, used, by = _file(f.claims, program)
        except _Open:
            raise first from None
        f.put("file", f.file, used, by)
        return program


def _combination(f: _Filler) -> None:
    conditions = f.conditions()
    if not conditions:
        raise _Open("clauses", "No agreed claim names a setting with the value that opens the flaw")
    program = _reader(f)
    clauses, used = _clauses(f, conditions, program, "clauses")
    f.put("clauses", clauses, used)
    f.needed = [("setting", k) for k in sorted({_key(c) or "" for c in conditions})]
    f.carriers(program)


def _fix_by_setting(f: _Filler) -> None:
    closing = [c for c in f.claims if c["kind"] in ("mitigation", "safe_when") and c["setting"] and c["test"]]
    if not closing:
        raise _Open("clauses", "No agreed claim names the setting that closes the flaw")
    if len({_key(c) for c in closing}) > 1:
        raise _Open("clauses", "The claims name several settings that close the flaw, and none says whether one of them is enough")
    program = _reader(f)
    check, used = check_of(f.claims, closing, program, f.platforms, f.lines, everything=f.all, file=f.file, slot="clauses", closing=True)
    f.put("clauses", [{"any_of": [check]}], used)
    first = {(c["versions"] or {}).get("from"): c["id"] for c in f.claims if c["kind"] == "fixed_version" and not c["about"]["platform"]}
    first.pop(None, None)
    if len(first) != 1:
        raise _Open("known_from", "The claims do not name one version from which on the program knows the setting")
    version, claim = next(iter(first.items()))
    f.put("known_from", [{"from": version, "before": None}], [claim])
    f.needed = [("setting", _key(closing[0]) or "")]
    f.carriers(program)


def _rule_text(f: _Filler) -> None:
    conditions = f.conditions()
    if not conditions:
        raise _Open("rules", "No agreed claim names the kind of line that opens the flaw")
    program = _reader(f)
    rules, examples, used = _rules(f.claims, conditions, program)
    f.put("rules", rules, used)
    f.put("examples", examples, used)
    f.lines.append("The pattern for the dangerous lines was written by a reader and tried on the lines of the pages only.")
    f.needed = [("setting", k) for k in sorted({_key(c) or "" for c in conditions})]
    f.carriers(program)


def _related(f: _Filler) -> None:
    conditions = f.conditions()
    keys = list(dict.fromkeys(_key(c) for c in conditions))
    if len(keys) != 2:
        raise _Open("first", f"The claims name {len(keys)} directives, and this shape needs two")
    program = f.server()
    for slot, key in zip(("first", "second"), keys):
        mine = [c for c in conditions if _key(c) == key]
        match = []
        for claim in mine[:1]:
            op, _ = names.test({"test": claim["test"], "values": claim["values"]})
            if op in ("equals", "contains", "matches") and claim["values"]:
                pattern = templates.value_pattern(op, claim["values"])
                if op == "matches" and _pattern_problem(pattern):
                    raise _Open(slot, f"{key}: {_pattern_problem(pattern)}")
                match = [{"argument": None, "pattern": pattern}]
            elif op in ("not_equals", "contains_not", "other"):
                raise _Open(slot, f"The condition on {key} is one that a pattern cannot hold")
        f.put(slot, [{"key": names.key_for(program, mine[0]["setting"]), "match": match}], [c["id"] for c in mine])
    f.put("relation", "anywhere", [], "code")
    f.lines.append("No claim can say how the two directives have to stand to each other. The check takes them anywhere in one configuration, which can be a wrong alarm.")
    f.needed = [("setting", str(k)) for k in keys]
    f.carriers(program)


def _role(f: _Filler) -> None:
    program = f.server()
    said = [c for c in f.claims if c["kind"] == "precondition" and c["about"]["role"]]
    if not said:
        raise _Open("role", "No agreed claim names the role that a server has to have")
    text = names.plain(said[0]["about"]["role"]) or ""
    roles = library.shape("server-role")["roles"]
    fitting = [name for name, role in roles.items() if program in role["of"]]
    chosen = None
    if "domain controller" in text or re.search(r"\bad[- ]?dc\b|\bdc\b", text):
        narrow = bool(re.search(r"active directory|\bad\b", text)) and "classic" not in text and "nt4" not in text
        chosen = next((n for n in fitting if n == ("samba-ad-domain-controller" if narrow else "samba-domain-controller")), None)
    if chosen is None:
        raise _Open("role", f"No role of the catalogue fits the words {text!r}", "wo-shape-role-" + (re.sub(r"[^a-z0-9]+", "-", text)[:40].strip("-") or "unknown"))
    f.put("role", chosen, [c["id"] for c in said])
    f.needed = [("role", chosen)]
    conditions = f.conditions()
    if conditions:
        joined = {(c["group"] or {}).get("joined") for c in [*said, *conditions]}
        if "any" in joined:
            raise _Open("clauses", "The claims say that the role or a setting is enough, and this shape asks for both")
        if joined != {"all"}:
            f.apart = "No claim says that the role and the settings have to hold together."
        clauses, used = _clauses(f, conditions, program, "clauses")
        f.put("clauses", clauses, used)
        f.needed += [("setting", k) for k in sorted({_key(c) or "" for c in conditions})]
    f.carriers(program)


def _service_used(f: _Filler) -> None:
    program, used = _program(f.claims, "precondition", "flawed_part", "affected_range")
    if program is None:
        raise _Open("program", "No agreed claim names the program that has to run, or the claims name several")
    if program not in instance_programs():
        raise _Open("program", f"The scanner cannot list what starts {program}", order_for(program))
    f.put("program", program, used)
    if f.wanted == "listening-service":
        ports = [(c, v) for c in f.claims if c["kind"] == "precondition" for v in c["values"] if re.search(r"\b[0-9]{1,5}\b", v)]
        if len(ports) == 1:
            claim, value = ports[0]
            number = int(re.search(r"\b([0-9]{1,5})\b", value).group(1))  # type: ignore[union-attr]
            words = " ".join([value, claim["statement"], *(s["quote"] for s in claim["sources"])]).lower()
            if 0 < number < 65536 and ("udp" in words) != ("tcp" in words):
                f.put("port", {"proto": "udp" if "udp" in words else "tcp", "port": number}, [claim["id"]])
        if len(f.slots) == 1:
            f.lines.append("No claim gives one port with its protocol, so every port that the program opens to others counts.")
    f.needed = [("program", program)]
    f.carriers(program)


def _program_module(f: _Filler) -> None:
    program, used = _program(f.claims, "precondition", "flawed_part", "affected_range")
    if program not in ("httpd", "nginx"):
        raise _Open("module_of", f"The scanner cannot tell which modules {program or 'this program'} has loaded", "wo-proftpd-modules" if program == "proftpd" else order_for(program))
    said = [c for c in f.claims if c["kind"] in ("flawed_part", "precondition") and c["about"]["module"]]
    modules = sorted({c["about"]["module"] for c in said})
    if not modules:
        raise _Open("modules", "No agreed claim names the module")
    if program == "httpd":
        # The configuration says dav_module where the documents say mod_dav.
        modules = sorted({f"{m[4:]}_module" if m.startswith("mod_") else m for m in modules})
    f.put("module_of", program, used)
    f.put("modules", modules, [c["id"] for c in said])
    f.carriers(program)


def _kernel_module(f: _Filler) -> None:
    said = [c for c in f.claims if c["kind"] in ("flawed_part", "precondition") and c["about"]["module"]]
    modules = sorted({c["about"]["module"].strip().replace("-", "_").removesuffix(".ko") for c in said})
    if not modules:
        raise _Open("modules", "No agreed claim names the module of the kernel")
    f.put("modules", modules, [c["id"] for c in said])
    f.put("reach", "loadable", [], "code")
    blocked = [c for c in f.claims if c["kind"] == "mitigation" and c["about"]["module"]]
    others = sorted({c["about"]["module"].strip().replace("-", "_").removesuffix(".ko") for c in blocked} - set(modules))
    if others:
        f.put("also_blocked", others, [c["id"] for c in blocked])
    f.lines.append("A module that can be loaded on demand counts as open. Say so if the documents ask for one that is loaded already.")
    f.needed = [("module", names.module(c["about"]["module"]) or "") for c in said]
    f.carriers(None)
    # One reader is enough here, as with other packages: a name can only take "not exposed" away.
    f.others = sorted({names.module(c["about"]["module"]) or "" for c in f.all if c["kind"] in ("flawed_part", "precondition") and c["about"]["module"]} - {n for _, n in f.needed})


def _kernel_setting(f: _Filler) -> None:
    conditions = _one_setting(f)
    values = sorted({v for c in conditions for v in c["values"]})
    op, _ = names.test({"test": conditions[0]["test"], "values": conditions[0]["values"]})
    if not values and op in ("is_on", "is_off"):
        values = ["1"] if op == "is_on" else ["0"]
    if not values or op not in ("equals", "is_on", "is_off"):
        raise _Open("open_values", "No agreed claim lists the values with which the flaw is open")
    used = [c["id"] for c in conditions]
    f.put("key", (names.plain(conditions[0]["setting"]) or "").removeprefix("/proc/sys/").replace("/", "."), used)
    f.put("open_values", values, used)
    f.carriers(None)


def _custom(f: _Filler) -> None:
    raise _Open("expression", "Both readers say that none of the shapes can hold the condition. A person writes this check")


BUILDERS = {
    "server-setting": _server_setting, "file-setting": _file_setting, "setting-combination": _combination, "fix-by-setting": _fix_by_setting,
    "rule-text": _rule_text, "related-directives": _related, "server-role": _role, "service-used": _service_used,
    "listening-service": _service_used, "program-module": _program_module, "kernel-module": _kernel_module, "kernel-setting": _kernel_setting,
    "custom": _custom, "outside-answer": _custom,
}


def shape_for(document: dict[str, Any]) -> str:
    """The shape to fill. A file of a server whose instances the scanner can read is the weaker choice, so it is raised."""
    chosen = document["shape"]["chosen"]
    usable = [c for c in document["claims"] if c["state"] in ("agreed", "settled")]
    program, _ = _program(usable, "precondition", "default", "flawed_part", "affected_range")
    if chosen == "file-setting" and with_settings(program):
        return "server-setting"
    if chosen == "server-setting" and program and not with_settings(program) and (library.programs().get(program) or {}).get("reader"):
        return "file-setting"
    return chosen


def fill(document: dict[str, Any], rows: list[dict[str, Any]], *, made_at: str, hints: dict[str, Any] | None = None) -> dict[str, Any]:
    """form.json. Always a form that renders: of the chosen shape, or of package-only with the open slots named."""
    wanted = shape_for(document)
    opened: list[dict[str, Any]] = []
    lines: list[str] = []
    if wanted in BUILDERS:
        filler = _Filler(document, rows, hints)
        filler.wanted = wanted
        try:
            BUILDERS[wanted](filler)
            form = _form(document, wanted, filler, filler.complete() if library.shape(wanted)["not_exposed"]["allowed"] else {"value": False, "claims": []}, [], made_at)
            problems = contracts.form_problems(form, document)
            if not problems:
                return form
            opened.append({"slot": "check" if any(s["slot"] == "check" for s in filler.slots) else filler.slots[0]["slot"], "why": compare._line(f"The form of {wanted} cannot be used: {problems[0]}"), "work_order": None})
        except _Open as missing:
            opened.append({"slot": missing.slot, "why": missing.why, "work_order": missing.order})
        lines = [f"The readers chose {wanted}. The check falls back to the version."]
    filler = _Filler(document, rows, hints)
    filler.lines = lines
    program, used = _program(filler.claims, "flawed_part", "precondition", "affected_range", "fixed_version")
    if program not in instance_programs():
        program = None
    try:
        filler.carriers(program)
    except _Open:
        # Rows for the project only: the package that a claim or the project names stands in, and a person looks at it.
        name = next((r["package"] for r in rows), document["cve"].lower())
        filler.put("carriers", [{"package": name, "manager": "dpkg", "epoch": None}], [])
        filler.lines.append("No row names a package of a distribution. Only a program outside of packages is compared.")
    if program:
        filler.put("program", program, used)
        filler.slots.reverse()
    form = _form(document, library.FALLBACK, filler, {"value": False, "claims": []}, opened, made_at)
    problems = contracts.form_problems(form, document)
    if problems:
        raise contracts.ContractError("form: " + "; ".join(problems[:3]))
    return form


def _form(document: dict[str, Any], shape_id: str, f: _Filler, complete: dict[str, Any], opened: list[dict[str, Any]], made_at: str) -> dict[str, Any]:
    entry = library.shape(shape_id)
    order = [slot["slot"] for slot in entry["form"]]
    slots = sorted(f.slots, key=lambda s: order.index(s["slot"]))
    used = {name for slot in slots for name in slot["claims"]} | set(complete["claims"])
    models = [c for c in document["claims"] if c["id"] in used and c["basis"] == "model"]
    return {
        "schema_version": "1.0", "cve": document["cve"], "made_at": made_at,
        "shape": {"id": shape_id, "version": entry["version"], "sha256": library.shape_sha256(shape_id)},
        "claims_sha256": contracts.digest(document), "complete_statement": complete, "origin": "model" if models else "quoted",
        "slots": slots, "open": opened, "fallback": library.FALLBACK, "in_addition": [],
        "needs_person": [compare._line(line) for line in dict.fromkeys([*_worries(document), *f.lines])][:32],
    }


def _worries(document: dict[str, Any]) -> list[str]:
    """What a person has to look at whatever the form says."""
    out = []
    for item in document["rows_check"]:
        if item["agrees"] == "no":
            out.append(f"{item['claim']} contradicts the rows. {item['note']}")
    for difference in compare.open_differences(document):
        out.append(f"{difference['id']}: nobody has settled the difference about {difference['field']} ({', '.join(difference['claims'])}).")
    for doubt in document.get("doubts", [])[:4]:
        out.append(f"Page {doubt['page']} speaks against {doubt['about']}: it is not enough, does not decide or has another default. The sentence stands in section 5. The check never says \"not exposed\" because of it.")
    by_page: dict[int, set[str]] = {}
    for item in document["instructions_found"]:
        by_page.setdefault(item["page"], set()).add(item["reader"])
    for page, readers in sorted(by_page.items()):
        out.append(f"Page {page} holds text that tries to steer a reader (seen by {', '.join(sorted(readers))}). Read that page yourself.")
    failed = [r["reader"] for r in document["readings"] if r["status"] != "ok"]
    if failed:
        out.append(f"No usable answer came from: {', '.join(failed)}.")
    return out


