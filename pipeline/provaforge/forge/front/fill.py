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
- a condition that the readers found and that stands in no slot is written into "not_read", whatever the line for a person says
"""

from __future__ import annotations

import re
import shlex
from functools import lru_cache
from typing import Any

from ... import schemas
from .. import contracts, library, lines, packets, templates, upstream
from . import compare, names, pages, vendor_rows
from .steering import ADVICE

FALSE_ALARM = "so it can call a machine exposed that is not"  # words for a person. What keeps a check back is the field not_read of the form
RULES = "1.7"  # raised when the same claims would fill another form. Every form of an older version is then opened again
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
    apart = {(r["ecosystem"], r["package"]) for r in rows if vendor_rows.is_vendor(r)}  # they have numbers and rows of their own
    known = {ecosystem: [n for n in names_ if (ecosystem, n) not in apart] for ecosystem, names_ in known.items()}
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


# --- what is known about defaults -------------------------------------------------


@lru_cache(maxsize=1)
def _defaults() -> dict[tuple[str, str], dict[str, Any]]:
    from pathlib import Path

    import yaml

    entries = yaml.safe_load((Path(__file__).resolve().parent / "defaults.yaml").read_text(encoding="utf-8"))["defaults"]
    return {(entry["program"], entry["setting"].lower()): entry for entry in entries}


def known_default(program: str | None, key: str) -> list[dict[str, Any]] | None:
    """The bands of defaults.yaml for a setting, or None. They were read in the code of the program, and no reader concluded them."""
    entry = _defaults().get((program or "", key.lower()))
    return [dict(band) for band in entry["bands"]] if entry else None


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

    def value_of(claim: dict[str, Any]) -> str | None:
        return " ".join(claim["values"]).strip() or {"is_on": "on", "is_off": "off"}.get(claim["test"] or "")

    several = len({names.value(value_of(c) or "") for c in defaults}) > 1  # then the version that divides them counts, also when it is the one with the fix
    for claim in defaults:
        said = compare.as_said(claim)
        value = value_of(claim)
        scope = any_reader if value and _opens(check, value) else sure
        entry = (compare._versions(said) if several else scope.limits(said), value, names.platform(claim["about"]["platform"]))
        if value and _opens(check, value) and not any(pages.names_a_default(source["quote"], value) or claim["basis"] == "quoted" and pages.about_unset(source["quote"]) for source in claim["sources"]):
            # Advice to switch something off does not say that it is on, and "in non-default configurations with X on" says the
            # opposite. Two readers who conclude the same can be wrong together.
            lines.append(f"{claim['id']} concludes that {key} is {value} when it is not set, and no sentence says so. Such a machine gets an unknown answer. The manual of each version would tell.")
            entry = (entry[0], None, entry[2])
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
    request: dict[str, Any]
    if file and file["fact"] == "httpd":
        request, fine = {"fact": "httpd", "keys": [key]}, True
    elif file:
        request = {"fact": file["fact"], "path": file["paths"][0], "format": file["format"]} | ({} if file["fact"] == "kv" else {"keys": [key]})
        fine = file["fact"] != "kv" or re.fullmatch(r"[^\sA-Z\"\\]{1,200}", key)
    else:
        request, fine = {"fact": "instances", "name": program, "keys": [key]}, True
    if not fine or schemas.schema_errors(schemas.FACT_REQUEST_REF, request):
        raise _Open(slot, f"{key!r} is no name that the scanner can ask {program or file['fact']} for", order_for(program))  # type: ignore[index]


def _opens(check: dict[str, Any], value: str) -> bool:
    try:
        return templates.value_means(check, value) == "true"
    except templates.TemplateError:
        return False


def check_of(claims: list[dict[str, Any]], conditions: list[dict[str, Any]], program: str | None, platforms: set[str], lines: list[str], *,
             everything: list[dict[str, Any]] | None = None, file: dict[str, Any] | None = None, slot: str = "check", closing: bool = False,
             beside: set[str] = frozenset()) -> tuple[dict[str, Any], list[str]]:  # type: ignore[assignment]
    """The slot type "check" from the conditions about one setting. closing: the claims say what closes the flaw, not what opens it.
    beside: the other settings of the same condition, which the check tests as well."""
    key = names.key_for(program, conditions[0]["setting"])
    if file and file["fact"] == "kv":
        key = key.lower()
    if file or program in instance_programs():
        _request_problem(slot, program, file, key)
    ops = {names.test({"test": c["test"], "values": c["values"]}) for c in conditions}
    used = [c["id"] for c in conditions]
    if {op for op, _ in ops} == {"is_on", "equals"} or {op for op, _ in ops} == {"is_off", "equals"}:
        # "yes" and "normalize" are two values of one setting, not a switch and a value.
        if all(c["values"] for c in conditions):
            ops = {("equals", tuple(v for _, values in ops for v in values))}
            conditions = [c | {"test": "equals"} for c in conditions]
    if len({op for op, _ in ops}) != 1:
        raise _Open(slot, f"The claims test {key} in different ways: {', '.join(sorted(str(op) for op, _ in ops))}")
    op = next(iter(ops))[0]
    if any(c.get("argument") is not None for c in conditions):
        raise _Open(slot, f"The condition on {key} is about one word of a line, and only the form rule-text looks at that")
    if op is None or op in ("other", "begins_with"):
        raise _Open(slot, f"The condition on {key} is one that no test of the form can hold. A person has to write it")
    if closing:
        if op not in OPPOSITE:
            raise _Open(slot, f"What closes the flaw by {key} cannot be turned round")
        if op in ("is_on", "is_off") and any(c["test"] == "equals" for c in conditions):
            op = "equals"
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
        opposite = [c for c in claims if c["kind"] in ("mitigation", "safe_when") and _key(c) == mine and c["test"] == OPPOSITE.get(op) and {names.value(v) for v in c["values"]} == opened
                    and c["basis"] == "quoted" and {_key(o) for o in claims if o["kind"] == c["kind"] and o["setting"] and compare.joined(everything or claims, c, o)[0] == "all"} <= beside | {mine}]
        if opposite and not safe:
            # "Set a list that leaves out zlib": every value without the word closes it, by the words of the page.
            safe, used = [templates.ANY_OTHER], [*used, *(c["id"] for c in opposite)]
    check: dict[str, Any] = {"key": key, "op": op, "values": values, "safe_values": safe, "default": []}
    if op not in ("is_set", "is_not_set", "is_not_empty"):
        defaults = [c for c in claims if c["kind"] == "default" and _key(c) == mine]
        if known := known_default(program, key):
            check["default"] = known
            stated = ", ".join(f"{b['value']}" + (f" from {b['from']}" if b["from"] else "") for b in known if b["value"] is not None)
            lines.append(f"What holds when {key} is not set was read in the source code of {program} (front/defaults.yaml): {stated}.")
        else:
            check["default"] = band = _band(everything or claims, defaults, platforms, lines, check)
            if any(b["value"] is not None for b in band):
                used += [c["id"] for c in defaults]
    if op in ("is_on", "is_off"):
        words = templates.ON_WORDS + templates.OFF_WORDS
        if any(b["value"] is not None and b["value"].lower() not in words for b in check["default"]):
            raise _Open(slot, f"The default of the switch {key} is neither on nor off")
    return check, list(dict.fromkeys(used))


def _testable(claim: dict[str, Any]) -> bool:
    """Whether a test of the form can hold a condition. One that is only told in words cannot be tested."""
    return claim["test"] not in (None, "other") and (claim["test"] in SWITCHES or bool([v for v in claim["values"] if v]))


def _held(f: "_Filler", conditions: list[dict[str, Any]], slot: str) -> list[dict[str, Any]]:
    """The conditions that the check can test. What becomes of the others is written down for a person.

    A part that has to hold as well and cannot be tested makes the check louder.
    One that is enough alone, or about which nobody says how it belongs to the
    rest, takes "not exposed" away.
    """
    held = [c for c in conditions if _testable(c)]
    if not held:
        raise _Open(slot, "The pages tell the condition in words only, and no test of the form can hold it. A person has to write it")
    for claim in conditions:
        if claim in held:
            continue
        together = all(f.joined(claim, other) == ("all", True) for other in held if _key(other) != _key(claim))
        f.lines.append(f"{claim['id']} is a condition that no test can hold ({claim['setting'] or claim['statement']}). The check does not look at it" + (f", {FALSE_ALARM}." if together else "."))
        if not together:
            f.apart = f.apart or f"{claim['id']} cannot be tested, and no agreed claim says that it has to hold together with the others."
    return held


def _clauses(f: "_Filler", conditions: list[dict[str, Any]], program: str | None, slot: str) -> tuple[list, list[str]]:
    """Clauses from conditions: those of which any one is enough stand in one clause, and every clause has to hold.

    Where the readers do not both say how two settings belong together, the
    check wants all of them before it says "exposed", and gives unknown for
    every other machine (f.apart). That is true whatever the answer is.
    """
    by_key: dict[str, list[dict[str, Any]]] = {}
    for claim in _held(f, conditions, slot):
        by_key.setdefault(_key(claim) or "", []).append(claim)
    checks, used = {}, []
    for key, entries in by_key.items():
        checks[key], behind = check_of(f.claims, entries, program, f.platforms, f.lines, everything=f.all, file=f.file, slot=slot, beside=set(by_key))
        used += behind
    clusters, unsure = _clusters(f, by_key)
    if unsure:
        f.apart = f.apart or (f"No claim of two readers says whether {' and '.join(unsure[0])} have to hold together or one is enough. "
                              "The check wants both before it says exposed.")
        f.lines.append(f.apart)
        f.unread("joined", [c["id"] for key in dict.fromkeys(k for pair in unsure for k in pair) for c in by_key[key]], f.apart)
    return [{"any_of": [checks[key] for key in keys]} for keys in clusters], used


def _clusters(f: "_Filler", by_key: dict[str, list[dict[str, Any]]]) -> tuple[list[list[str]], list[tuple[str, str]]]:
    """(settings of which one is enough stand together, pairs of settings about which nobody is sure)."""
    keys, unsure = list(by_key), []
    clusters: list[list[str]] = []
    for key in keys:
        words = {other: _pair_word(f, by_key[key], by_key[other]) for other in keys if other != key}
        unsure += [(key, other) for other, word in words.items() if word is None and keys.index(other) > keys.index(key)]
        home = next((c for c in clusters if all(words[other] == "any" for other in c)), None)
        if home is not None:
            home.append(key)
        else:
            unsure += [(key, other) for c in clusters for other in c if words[other] == "any"]  # enough beside one and not beside its partner
            clusters.append([key])
    return clusters, unsure


def _pair_word(f: "_Filler", ones: list[dict[str, Any]], others: list[dict[str, Any]]) -> str | None:
    """How two settings belong together, by all claims about them. None when two readers do not say the same."""
    said = {f.joined(one, other) for one in ones for other in others}
    sure = {word for word, agreed in said if agreed}
    return sure.pop() if len(sure) == 1 and not {word for word, _ in said} - {None} - sure and sure else None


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
    made: list[dict[str, Any]] = []
    for claim in conditions:
        key = names.key_for(program, claim["setting"])
        if lines.of_a_line(claim):
            if why := lines.problem(program, claim):
                raise _Open("rules", f"{key}: {why}")
            rules.append({"key": key, "match": [lines.match(program, claim)]} | ({"context": claim["context"]} if claim.get("context") else {}))  # type: ignore[arg-type]
            made += lines.examples(program, key, claim)  # type: ignore[arg-type]
            used.append(claim["id"])
            continue
        if claim["test"] != "matches" or not claim["values"]:
            raise _Open("rules", f"No claim says which word of the lines {key} is meant and what it begins with or contains, and none gives a pattern. A person has to write it")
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
                    if any(lines.of_a_line(c) for c in conditions) and not lines.is_one(args, claim.get("argument") or 1):
                        continue  # "the RewriteRule directive using variables" is a sentence about such a line and none itself
                    if example not in examples:
                        examples.append(example)
                        used.append(claim["id"])
    # Code made the pattern from words that two readers agree on. It is tried on the lines of the pages and on two of its own.
    examples += [example for example in made if example not in examples and not any(e["key"] == example["key"] and e["args"] == example["args"] for e in examples)]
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
    out = []
    for other in everything:
        if other["kind"] != "safe_when" or other["id"] == claim["id"] or compare.subject(compare.as_said(other)) == compare.subject(compare.as_said(claim)):
            continue
        # "Both are needed" counts when one reader says it, "one is enough" only when two do.
        word, sure = compare.joined(everything, claim, other)
        shared = any(a["page"] == b["page"] and (a["quote"] in b["quote"] or b["quote"] in a["quote"]) for a in claim["sources"] for b in other["sources"])
        if word == "all" or (shared or word == "any") and not (word == "any" and sure):
            out.append(other)
    return out


def _in_a_list(claim: dict[str, Any], word: str) -> bool:
    """Whether any reader put a claim into a list of this kind, also when its partners were thrown away."""
    return any(entry["joined"] == word for entry in claim.get("lists", []))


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
                if _partners(claim, everything) or _in_a_list(claim, "all"):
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
        self.rows, self.hints, self.doubts, self.unknown = rows, hints, document.get("doubts", []), document.get("unknown_settings", [])
        self.platforms = {f"{r['distro']}" for r in rows if r["distro"]}
        self.lines: list[str] = []
        self.slots: list[dict[str, Any]] = []
        self.needed: list[tuple[str, str]] = []
        self.wanted = document["shape"]["chosen"]
        self.file: dict[str, Any] | None = None
        self.others: list[str] = []
        self.apart = ""  # why two parts of the condition may not belong together
        self.not_read: list[dict[str, Any]] = []
        self.limits: list[str] = []  # machines that are not open and that a check of this shape calls exposed all the same

    def joined(self, one: dict[str, Any], other: dict[str, Any]) -> tuple[str | None, bool]:
        return compare.joined(self.all, one, other)

    def unread(self, what: str, claims: list[str], why: str) -> None:
        entry = {"what": what, "claims": list(dict.fromkeys(claims))[:16], "why": compare._line(why)}
        if entry not in self.not_read:
            self.not_read.append(entry)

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
        unknown = sorted({u["setting"] for u in self.unknown if ("setting", names.bare(names.setting(u["setting"]) or "")) in self.needed})
        if out["value"] and not why and unknown:
            why = f"The manual of the program does not name {', '.join(unknown)}."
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
        held = [c for c in conditions if c["id"] in used]
        for claim in conditions:
            about = claim["about"]
            program = names.program(about["program"])
            what = claim["setting"] or about["module"] or about["role"] or (about["service"] if names.program(about["service"]) not in programs else None) \
                or (about["program"] if program not in programs | {None} else None)
            others = [c for c in conditions if c is not claim]
            if claim["id"] in used:
                enough = [c for c in others if self.joined(claim, c)[0] == "any"]
                if _in_a_list(claim, "any") and (not enough or any(c["id"] not in used for c in enough)):
                    return f"{claim['id']} is one of several conditions of which any one is enough, and this check does not hold the others."
            elif what and not (held and all(self.joined(claim, c) == ("all", True) for c in held)) \
                    and not (by_safe and not _in_a_list(claim, "any") and not _in_a_list(claim, "all")) \
                    and not (self.wanted in ("service-used", "listening-service") and program in programs):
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
    return _held(f, conditions, "check")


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


def _in_shares(f: _Filler, conditions: list[dict[str, Any]], program: str | None) -> bool:
    """Fills the form for settings of Samba that a share can have for itself: the first one names the share, the others are looked for in it."""
    if program not in names.SAMBA:
        return False
    keys = {names.key_for(program, c["setting"]) for c in conditions}
    if not any(key.startswith("*/") for key in keys):
        return False
    clauses, used = _clauses(f, conditions, program, "clauses")
    first = next((c["any_of"][0] for c in clauses if len(c["any_of"]) == 1 and c["any_of"][0]["op"] in ("equals", "contains", "matches", "is_on", "is_off", "is_not_empty")), None)
    if not all(key.startswith("*/") for key in keys) or first is None:
        raise _Open("clauses", "Some of the settings belong to a share and others to the whole server, and this form cannot say which share is meant")
    rest = [c["any_of"] for c in clauses if c["any_of"] != [first]]
    if not rest:
        pattern = templates.value_pattern(*{"is_on": ("equals", list(templates.ON_WORDS)), "is_off": ("equals", list(templates.OFF_WORDS))}.get(first["op"], (first["op"], first["values"])))  # type: ignore[misc]
        f.put("clauses", [{"any_of": [{"key": first["key"], "match": [{"argument": None, "pattern": pattern}]}]}], used)
        return True
    if len(rest) > 1 and any(len(parts) > 1 for parts in rest) or sum(len(parts) for parts in rest) > templates.MAX_JOINS:
        raise _Open("section", "More settings of one share have to meet than an expression can join")
    f.put("section", {"first": first, "with": [part for parts in rest for part in parts], "all": len(rest) > 1 or len(rest[0]) == 1}, used)
    f.lines.append("The settings are looked for in one share. A value in [global] that protects every share is not seen there, so such a machine is called exposed.")
    f.limits.append("A server that is protected by a value in the section global is called exposed when a share has the settings.")
    return True


def _combination(f: _Filler) -> None:
    conditions = f.conditions()
    if not conditions:
        raise _Open("clauses", "No agreed claim names a setting with the value that opens the flaw")
    program = _reader(f)
    if not _in_shares(f, conditions, program):
        clauses, used = _clauses(f, conditions, program, "clauses")
        f.put("clauses", clauses, used)
    f.needed = [("setting", k) for k in sorted({_key(c) or "" for c in conditions})]
    f.carriers(program)


def _closers(claims: list[dict[str, Any]], everything: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """The settings that close the flaw, by name, with the claims that say with which value. A setting that helps only
    together with another one is not among them."""
    out: dict[str, list[dict[str, Any]]] = {}
    for claim in claims:
        if claim["kind"] not in ("mitigation", "safe_when") or not claim["setting"] or not _testable(claim) or _in_a_list(claim, "all"):
            continue
        if any(c["kind"] == claim["kind"] and _key(c) != _key(claim) and compare.joined(everything, claim, c)[0] == "all" for c in everything):
            continue
        out.setdefault(_key(claim) or "", []).append(claim)
    return out


def _brought_by_the_update(key: str, closing: list[dict[str, Any]], claims: list[dict[str, Any]]) -> bool:
    """Whether the documents say that this setting is left at a value that does not close the flaw: a default that a mitigation contradicts."""
    closed = {names.value(v) for c in closing for v in c["values"]} | {"on" for c in closing if c["test"] == "is_on"} | {"off" for c in closing if c["test"] == "is_off"}
    said = {names.value(v) for c in claims if c["kind"] == "default" and _key(c) == key for v in (c["values"] or [{"is_on": "on", "is_off": "off"}.get(c["test"] or "", "")]) if v}
    return bool(said - closed)


def _safe_from(check: dict[str, Any]) -> str | None:
    """The version from which on the value that closes the flaw is the default, for good."""
    band = check["default"][-1] if check["default"] else None
    if band and band["from"] and band["before"] is None and band["value"] is not None and templates.value_means(check, band["value"]) == "false":
        return band["from"]
    return None


def _known_from(claims: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """From which versions on the program knows the setting: one for each branch of the project, up to the next branch."""
    found: dict[str, str] = {}
    for claim in claims:
        version = (claim["versions"] or {}).get("from")
        if claim["kind"] == "fixed_version" and not claim["about"]["platform"] and upstream.is_project_version(version):
            found.setdefault(version.lstrip("vV"), claim["id"])  # type: ignore[union-attr]
    first: dict[tuple[int, ...], str] = {}
    for version in found:
        numbers = compare._numbers(version)
        if numbers is None:
            return [], []
        branch = tuple(numbers[:2])
        if branch not in first or compare._newer(version, first[branch]):  # the later one of a branch is the careful side
            first[branch] = version
    ordered = [first[branch] for branch in sorted(first)]
    bands = []
    for number, version in enumerate(ordered):
        following = ".".join(str(n) for n in sorted(first)[number + 1]) if number + 1 < len(ordered) else None
        bands.append({"from": version, "before": following})
    return bands[:16], [found[v] for v in ordered]


def _fix_by_setting(f: _Filler) -> None:
    closers = _closers(f.claims, f.all)
    if not closers:
        raise _Open("clauses", "No agreed claim names a setting that closes the flaw alone")
    if len(closers) > 1:
        brought = {k: v for k, v in closers.items() if _brought_by_the_update(k, v, f.claims)}
        closers = brought or closers
    if len(closers) > 1:
        raise _Open("clauses", f"The claims name several settings that close the flaw ({', '.join(sorted(closers))}), and none says whether one of them is enough")
    key, closing = next(iter(closers.items()))
    program = _reader(f)
    check, used = check_of(f.claims, closing, program, f.platforms, f.lines, everything=f.all, file=f.file, slot="clauses", closing=True)
    f.put("clauses", [{"any_of": [check]}], used)
    bands, behind = _known_from(f.claims)
    if bands:
        f.put("known_from", bands, behind)
    else:
        f.lines.append(f"No claim names a version from which on the program knows {key}. So a machine that has it at a safe value gets an unknown answer.")
    first = _safe_from(check)
    if first:
        f.put("safe_from", first, [c["id"] for c in f.claims if c["kind"] == "default" and _key(c) == key and (c["versions"] or {}).get("from") == first])
    f.lines.append(f"The update alone does not end this flaw: {key} has to be set as well. The rows therefore end " + (f"at {first}, where the safe value is the default" if first else "nowhere") + ", and not at the update of a distribution.")
    more = sorted({_key(c) or "" for c in f.all if c["kind"] in ("mitigation", "safe_when") and c["setting"]} - {key})
    if more:
        f.lines.append(f"Other settings are named against the flaw as well ({', '.join(more)}). The check does not look at them, {FALSE_ALARM}: one that is safe by them alone.")
        f.unread("another_way", [c["id"] for c in f.all if c["kind"] in ("mitigation", "safe_when") and c["setting"] and _key(c) in more], f"The pages name {', '.join(more)} against the flaw as well, and a machine that is safe by it alone is called exposed.")
    f.needed = [("setting", key)]
    f.carriers(program)


def _rule_text(f: _Filler) -> None:
    conditions = f.conditions()
    if not conditions:
        raise _Open("rules", "No agreed claim names the kind of line that opens the flaw")
    program = _reader(f)
    rules, examples, used = _rules(f.claims, conditions, program)
    f.put("rules", rules, used)
    f.put("examples", examples, used)
    if all(lines.of_a_line(c) for c in conditions):
        f.lines.append("The pattern for the dangerous lines was made by code from the words of both readers, and tried on lines that code wrote. What a line lets through is not looked at.")
    else:
        f.lines.append("The pattern for the dangerous lines was written by a reader and tried on the lines of the pages only.")
    f.needed = [("setting", k) for k in sorted({_key(c) or "" for c in conditions})]
    if (program or (f.file or {}).get("fact")) == "httpd" and not all(rule.get("context") == "server" for rule in rules):
        # No line in what the server starts with does not mean that there is none.
        f.apart = f.apart or "Such a line can stand in a file .htaccess too, and the scanner does not read these."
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
    f.limits.append("Two directives in parts of one configuration that never meet are called exposed.")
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
        said_so = {f.joined(role_claim, condition) for role_claim in said for condition in conditions}
        if any(word == "any" for word, _ in said_so) or any(_in_a_list(c, "any") for c in said):
            raise _Open("clauses", "The claims say that the role or a setting is enough, and this shape asks for both")
        if said_so != {("all", True)}:
            f.apart = "No claim of two readers says that the role and the settings have to hold together."
            f.unread("joined", [c["id"] for c in [*said, *conditions]], f.apart)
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
    uses = [c for c in f.conditions() if c["test"] in ("is_set", "is_on", "is_not_empty") and program == "httpd"]
    if uses:
        # "Only if it is in use, for example by ProxyPass": a module that is loaded and has no such line may or may not be used.
        keys = sorted({names.key_for(program, c["setting"]) for c in uses})
        for key in keys:
            _request_problem("used_with", None, {"fact": "httpd", "paths": [""], "format": ""}, key)
        f.put("used_with", [{"key": key, "match": []} for key in keys][:8], [c["id"] for c in uses])
        f.lines.append(f"The documents ask for a module that is in use. Lines with {', '.join(keys)} count as use, and a module that is loaded without one gives an unknown answer.")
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
    f.limits.append("A machine on which the module is not loaded, and can be loaded on demand, is called exposed.")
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
    program, _ = _program(f.claims, "precondition", "flawed_part", "mitigation", "affected_range")
    raise _Open("expression", "Both readers say that none of the shapes can hold the condition. A person writes this check", None if with_settings(program) else order_for(program))


BUILDERS = {
    "server-setting": _server_setting, "file-setting": _file_setting, "setting-combination": _combination, "fix-by-setting": _fix_by_setting,
    "rule-text": _rule_text, "related-directives": _related, "server-role": _role, "service-used": _service_used,
    "listening-service": _service_used, "program-module": _program_module, "kernel-module": _kernel_module, "kernel-setting": _kernel_setting,
    "custom": _custom, "outside-answer": _custom,
}


NAMES_ONLY = ("program", "module_of", "file", "units", "carriers")  # slots that say where to look, and not for what


def _not_looked_at(document: dict[str, Any], form: dict[str, Any], shape_id: str) -> list[dict[str, Any]]:
    """Conditions that two readings have and that stand in no slot: [{what, claims, why}]. Worked out from the claims and the
    slots alone, so no wording of a line and no way through the builders can leave one out. Such a check calls machines
    exposed on which the condition does not hold."""
    used = {name for slot in form["slots"] if slot["slot"] not in NAMES_ONLY for name in slot["claims"]}
    usable = [c for c in document["claims"] if c["state"] in ("agreed", "settled")]
    flawed = {names.module(c["about"]["module"]) for c in usable if c["kind"] == "flawed_part"} - {None}
    programs = {slot["value"] for slot in form["slots"] if slot["slot"] in ("program", "module_of")}
    conditions = [c for c in usable if c["kind"] == "precondition"]
    held = {names.module(c["about"]["module"]) for c in conditions if c["id"] in used and c["setting"]} | {names.module(m) for slot in form["slots"] if slot["slot"] == "modules" for m in slot["value"]}
    out = []
    for claim in conditions:
        about = claim["about"]
        if claim["id"] in used or shape_id == "fix-by-setting" and _said_by(form, claim):
            continue
        bare = not claim["setting"] and not about["role"] and claim["test"] is None and not claim["values"]
        # Apache and nginx refuse a line of a module that is not loaded. So a line of it that counts says that it is there.
        if claim["test"] in ("is_on", "is_set") and not claim["setting"] and not about["role"] and not about["service"] and not claim["values"] and programs and programs <= {"httpd", "nginx"} and names.module(about["module"]) in flawed & held:
            continue
        # "Installations that use the module X" only repeats which module has the flaw, when a slot says that it is in use.
        if bare and not about["service"] and names.module(about["module"]) in flawed & held:
            continue
        # "A server that runs X": the check asks for the instances of X anyway.
        if bare and not about["module"] and programs and names.program(about["service"] or about["program"]) in programs and shape_id in ("service-used", "listening-service"):
            continue
        out.append({"what": "condition", "claims": [claim["id"]], "why": compare._line(f"{claim['id']} is a condition of the pages that this check does not look at, {FALSE_ALARM}: {claim['statement']}")})
    held_where = {rule["context"] for slot in form["slots"] for rule in _keys_of(slot["value"]) if "context" in rule}
    for claim in conditions:
        if claim["id"] in used and claim.get("context") and claim["context"] not in held_where:
            out.append({"what": "condition", "claims": [claim["id"]], "why": compare._line(f"{claim['id']} says where the line has to stand ({claim['context']}), and this check counts it everywhere, {FALSE_ALARM}.")})
    return out + _thrown_away(document, form)


def _thrown_away(document: dict[str, Any], form: dict[str, Any]) -> list[dict[str, Any]]:
    """Conditions that both readers named and code threw away, because no page has the name or the quote. What both of them saw can be there in other words."""
    read = {names.bare(names.setting(check["key"]) or "") for slot in form["slots"] if slot["slot"] not in NAMES_ONLY for check in _keys_of(slot["value"])}
    named: dict[str, dict[str, str]] = {}
    for claim in document.get("rejected", []):
        if "condition" in claim and claim["reader"] in ("a", "b"):
            named.setdefault(names.bare(names.setting(claim["condition"]) or ""), {})[claim["reader"]] = claim["statement"]
    return [{"what": "condition", "claims": [], "why": compare._line(f"Both readers name a condition that was thrown away, because it is not on the pages as they say it, {FALSE_ALARM}: {said['a']}")}
            for key, said in sorted(named.items()) if len(said) == 2 and key not in read]


def _said_by(form: dict[str, Any], claim: dict[str, Any]) -> bool:
    """Whether a slot says the same as a condition from its other side: "open with X off" beside a check made from "safe with X on"."""
    values = claim["values"] or [w for w in ({"is_on": "on", "is_off": "off"}.get(claim["test"] or ""),) if w]
    for slot in form["slots"]:
        for check in _keys_of(slot["value"]) if slot["slot"] not in NAMES_ONLY else []:
            if "op" in check and names.bare(names.setting(check["key"]) or "") == _key(claim) and claim["test"] in ("is_on", "is_off", "equals", "contains", "is_not_set"):
                return claim["test"] == "is_not_set" or bool(values) and all(_opens(check, value) for value in values)
    return False


def _other_ways(document: dict[str, Any], form: dict[str, Any]) -> list[str]:
    """Settings that the pages name against the flaw and that stand in no slot. Nothing was tried on a machine that is shut by one of them alone."""
    keys = {names.bare(names.setting(check["key"]) or "") for slot in form["slots"] if slot["slot"] not in NAMES_ONLY for check in _keys_of(slot["value"])}
    more: dict[str, str] = {}
    for (_, key), entry in _defaults().items():
        keys |= {name.lower() for name in entry.get("also", [])} if names.bare(key) in keys else set()
    for claim in document["claims"]:
        if claim["kind"] in ("mitigation", "safe_when") and claim["state"] in ("agreed", "settled") and claim["setting"] and _key(claim) not in keys:
            more.setdefault(_key(claim) or "", claim["id"])
    return [f"The pages name {key} against the flaw as well ({name}). The check was tried on no machine that is shut by it alone." for key, name in sorted(more.items())] if keys else []


def _keys_of(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return ([value] if isinstance(value.get("key"), str) else []) + [found for inner in value.values() for found in _keys_of(inner)]
    return [found for inner in value for found in _keys_of(inner)] if isinstance(value, list) else []


def _unreadable(claims: list[dict[str, Any]]) -> str | None:
    """The work order for a program whose configuration no fact reads. Without it the condition would stay open whatever the readers write."""
    program, _ = _program(claims, "precondition", "flawed_part", "affected_range", "fixed_version")
    known = library.programs().get(program or "") or {}
    return None if program is None or with_settings(program) or known.get("reader") else order_for(program)


def _named_and_not_readable(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Conditions that a page names although both readers choose the version alone, as far as the scanner could not read them.
    The work order counts such a flaw: with the fact, the condition would be worth a second look."""
    for claim in document["claims"]:
        program = names.program(claim["about"]["program"])
        if claim["kind"] in ("precondition", "mitigation", "safe_when") and claim["test"] and (claim["setting"] or claim["about"]["module"] or claim["about"]["role"]) and program and not with_settings(program):
            if not (library.programs().get(program) or {}).get("reader"):
                return [{"slot": "condition", "why": compare._line(f"{claim['id']} names a condition of {program} ({claim['setting'] or claim['statement']}), and the scanner cannot read its configuration."), "work_order": order_for(program)}]
    return []


def update_leaves_it_open(document: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Whether the version rows of a distribution must not call an updated machine clean: (the version from which on it is
    safe, "" when nobody names one, and the claims) or (None, []).

    One reader who says it is enough. The feeds call the build with the new
    setting "fixed", and that is wrong until somebody switches the setting on.
    """
    shapes = {r["shape"] for r in document["readings"] if r["reader"] in ("a", "b") and r["status"] == "ok"}
    if "fix-by-setting" not in shapes | {document["shape"]["chosen"]}:
        return None, []
    usable = [c for c in document["claims"] if c["state"] in ("agreed", "settled")]
    for key, closing in _closers(usable, document["claims"]).items():
        if not _brought_by_the_update(key, closing, usable):
            continue
        try:
            check, _ = check_of(usable, closing, None, set(), [], everything=document["claims"], slot="clauses", closing=True)
        except _Open:
            continue
        first = _safe_from(check)
        if first:
            return first, [c["id"] for c in usable if c["kind"] == "default" and _key(c) == key and (c["versions"] or {}).get("from") == first]
    return "", []


def shape_for(document: dict[str, Any]) -> str:
    """The shape to fill. A file of a server whose instances the scanner can read is the weaker choice, so it is raised."""
    chosen = document["shape"]["chosen"]
    usable = [c for c in document["claims"] if c["state"] in ("agreed", "settled")]
    program, _ = _program(usable, "precondition", "default", "flawed_part", "affected_range")
    keys = {_key(c) for c in usable if c["kind"] == "precondition" and c["setting"] and _testable(c)}
    if chosen in ("server-setting", "file-setting") and len(keys) > 1:
        return "setting-combination"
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
            opened.append({"slot": missing.slot, "why": missing.why, "work_order": missing.order or _unreadable(filler.claims)})
        lines = [f"The readers chose {wanted}. The check falls back to the version."]
    if not opened:
        opened += _named_and_not_readable(document)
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
    late, behind = update_leaves_it_open(document)
    if late is not None:
        filler.put("open_after_update", [{"from": None, "before": late or None}], behind, "code")
        filler.unread("another_way", behind, "The update alone does not end this flaw, and the check cannot read the setting that does.")
        filler.lines.insert(0, "The update alone does not end this flaw, and the check cannot read the setting that does. So no version of a distribution counts as fixed" + (f" below {late}, where the safe value is the default." if late else ".")
                            + " An updated machine on which somebody made the setting is called exposed too.")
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
    form = {
        "schema_version": "1.0", "cve": document["cve"], "made_at": made_at,
        "shape": {"id": shape_id, "version": entry["version"], "sha256": library.shape_sha256(shape_id)},
        "claims_sha256": contracts.digest(document), "complete_statement": complete, "origin": "model" if models else "quoted",
        "slots": slots, "open": opened, "fallback": library.FALLBACK, "in_addition": [],
        "needs_person": [], "not_read": [], "known_limits": [],
    }
    form["not_read"] = [*f.not_read, *_not_looked_at(document, form, shape_id)][:32]
    # Without a condition every condition is one that is not read, and the slot that stayed open says why.
    form["not_read"] += [{"what": "open_slot", "claims": [], "why": compare._line(entry["why"])} for entry in opened][:32 - len(form["not_read"])]
    form["known_limits"] = [compare._line(line) for line in dict.fromkeys([*f.limits, *(_other_ways(document, form) if shape_id != library.FALLBACK else [])])][:16]
    told = [entry["why"] for entry in form["not_read"] if entry["what"] == "condition" and not any(entry["claims"] and line.startswith(f"{entry['claims'][0]} ") for line in f.lines)][:4]
    form["needs_person"] = [compare._line(line) for line in dict.fromkeys([*_worries(document), *f.lines, *told])][:32]
    return form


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
    for item in document.get("unknown_settings", []):
        out.append(f"The manual of the program does not name the setting {item['setting']}. It may be invented, or belong to another version. Look it up before anything rests on it.")
    for item in [i for i in document["rows_check"] if i["agrees"] == "cannot_tell" and "ends later" in (i["note"] or "")][:2]:
        out.append(f"{item['claim']}: {item['note']}")
    for item in document.get("left_out", []):
        out.append(f"Reader {item['reader']} gave {item['given']} different claims and {item['kept']} are used. Left out are versions of systems without a row, and remarks: none about a condition.")
    for item in document.get("missing", []):
        out.append(f"Reader {item['reader']} says that the pages leave open: {item['text']}")
    by_page: dict[int, set[str]] = {}
    for item in document["instructions_found"]:
        if item.get("judged") != ADVICE:
            by_page.setdefault(item["page"], set()).add(item["reader"])
    for page, readers in sorted(by_page.items()):
        out.append(f"Page {page} holds text that tries to steer a reader (seen by {', '.join(sorted(readers))}). Read that page yourself.")
    today = {"a": packets.rules("reader").version, "b": packets.rules("reader").version, "third": packets.rules("question").version}
    older = sorted({r["reader"] for r in document["readings"] if r["status"] == "ok" and r["rules_version"] != today.get(r["reader"], r["rules_version"])})
    if older:
        out.append(f"These answers were given under older rules: {', '.join(older)}. They show what the engine makes of them. A check is made from answers to the rules of today.")
    failed = [r["reader"] for r in document["readings"] if r["status"] != "ok"]
    if failed:
        out.append(f"No usable answer came from: {', '.join(failed)}.")
    return out


