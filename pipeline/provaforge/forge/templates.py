"""From a filled form to a CEL expression, its fact requests and its short texts.

The shape owns the expression (shapes/*.yaml, "expression"). This module knows
the pieces that stand in double braces there. No text of a model gets into an
expression except as a quoted literal: names, values and patterns.

Rules that hold for every shape, so no shape repeats them:

- What a setting that is not set means comes from the form, per version. When
  the form does not know it, the answer for that machine is unknown.
- A value that is neither open nor on the form's list of safe values is unknown.
- "always" bands are joined with "or" in front: in these versions the flaw is
  open whatever a setting says.
- "other_parts" are packages with the flaw that do not read the setting. While
  one of them is installed the check never says "not exposed".
- A shape or a form that may not say "not exposed" is wrapped, so that false
  becomes unknown: {true: true}[x] is true for true and an error for false,
  and an error is unknown (docs/SPEC.md section 5).
- A condition that is read from a file is asked once for each path and joined
  with "or". A path that is not there is unknown, which never hides a true one.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..util import PipelineError
from . import library, lines

UNKNOWN = "{true: true}[false]"

# The words that the engine reads as on and off (internal/eval/settings.go).
ON_WORDS = ("1", "on", "yes", "true", "t", "y", "enable", "enabled")
OFF_WORDS = ("0", "off", "no", "false", "f", "n", "disable", "disabled")

SCHEMES = {"dpkg": "deb", "rpm": "rpm", "apk": "apk"}

# A join over the blocks of two settings costs most of the budget of an
# expression (5,000,000). Measured with the lint on 2026-12-25: a pattern on the
# first setting and up to two more settings joined to it fit, as long as the
# joined ones are compared with whole words. A pattern or a loop over arguments
# inside the join exceeds the limit seven times.
MAX_JOINS = 2


class TemplateError(PipelineError):
    """A form cannot be turned into an expression."""


@dataclass
class Rendered:
    """What the form gives. expr is None for a shape without a condition."""

    expr: str | None
    requires: list[dict[str, Any]]
    may_say_not_exposed: bool
    texts: dict[str, str | None] = field(default_factory=dict)


def literal(text: str) -> str:
    """A CEL string literal. JSON's escapes are a part of those of CEL."""
    return json.dumps(text, ensure_ascii=True)


def _words(values: list[str]) -> str:
    return "|".join(re.escape(value).replace("\\ ", " ").replace("\\-", "-") for value in values)


# A character that the program replaces, %u in a command of Samba. It stands anywhere, also in quotes or behind "--user=",
# a capital is another one, and two percent signs are a plain one.
SUBSTITUTE = re.compile(r"^%[A-Za-z]$")


def value_pattern(op: str, values: list[str]) -> str:
    """The pattern for the operators that compare the value as a text, in the syntax of RE2."""
    if op in ("equals", "not_equals"):
        return f"(?i)^({_words(values)})$"
    if op in ("contains", "contains_not") and all(SUBSTITUTE.match(value) for value in values):
        return f"(^|[^%])(%%)*({'|'.join(values)})"
    if op in ("contains", "contains_not"):
        return f"(?i)(^|[,[:space:]])({_words(values)})($|[,[:space:]])"
    if op == "matches":
        return values[0] if len(values) == 1 else "|".join(f"({value})" for value in values)
    raise TemplateError(f"the operator {op!r} has no pattern")


NEGATED = ("not_equals", "contains_not")

# In "safe_values": every value that does not open the flaw is safe. Without it a
# value that is neither open nor listed as safe gives unknown, because a program
# may ignore a word that it does not know and keep the open one.
ANY_OTHER = "*"
TEXT_OPS = ("equals", "not_equals", "contains", "contains_not", "matches")


def value_means(check: dict[str, Any], value: str) -> str:
    """What one known value means: "true" (open), "false" (safe) or unknown.

    Decides what a default means, in Python and not on the machine. A value
    that is neither open nor on the list of safe ones is unknown.
    """
    op = check["op"]
    word = value.strip().lower()
    if op in ("is_on", "is_off"):
        if word not in ON_WORDS + OFF_WORDS:
            raise TemplateError(f"the default {value!r} of {check['key']} is neither on nor off")
        return "true" if (word in ON_WORDS) == (op == "is_on") else "false"
    if op == "is_set" or (op == "is_not_empty" and word):
        return "true"
    if op in ("is_not_set", "is_not_empty"):
        return "false"
    found = bool(re.search(value_pattern(op, check["values"]).replace("[:space:]", r"\s"), value))
    if op in NEGATED:
        return "false" if found else "true"
    if found:
        return "true"
    safe = check["safe_values"]
    return "false" if ANY_OTHER in safe or word in [v.lower() for v in safe] else UNKNOWN


# --- versions ---------------------------------------------------------------------


def _bound(carrier: dict[str, Any], version: str) -> str:
    epoch = carrier.get("epoch")
    return f"{epoch}:{version}" if epoch and ":" not in version else version


def _within(carrier: dict[str, Any], band: dict[str, Any]) -> str:
    """The comparison for one installed carrier. Empty when the band has no end."""
    name, scheme = literal(carrier["package"]), literal(SCHEMES[carrier["manager"]])
    parts = []
    for side, sign in (("from", ">= 0"), ("before", "< 0")):
        if band.get(side) is not None:
            parts.append(f"vercmp({scheme}, pkg[{name}].version, {literal(_bound(carrier, band[side]))}) {sign}")
    return " && ".join(parts)


def _by_carrier(carriers: list[dict[str, Any]], answers: list[str]) -> str:
    """The answer of the first carrier that is installed, and unknown when none is."""
    out = UNKNOWN
    for carrier, answer in reversed(list(zip(carriers, answers))):
        name = literal(carrier["package"])
        out = f"({name} in pkg && pkg[{name}].manager == {literal(carrier['manager'])} ? {answer} : {out})"
    return out


def in_bands(carriers: list[dict[str, Any]], bands: list[dict[str, Any]]) -> str:
    """Whether the installed version is in one of the bands of upstream versions."""
    if any(band.get("from") is None and band.get("before") is None for band in bands):
        return "true"
    return _by_carrier(carriers, [" || ".join(_within(carrier, band) for band in bands) for carrier in carriers])


def _is_a_chain(bands: list[dict[str, Any]]) -> bool:
    """Whether the bands follow each other without a gap and cover every version."""
    ends = [(band.get("from"), band.get("before")) for band in bands]
    return bool(ends) and ends[0][0] is None and ends[-1][1] is None and all(
        ends[i][1] is not None and ends[i][1] == ends[i + 1][0] for i in range(len(ends) - 1))


def _shorter(bands: list[dict[str, Any]], answers: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
    """The bands for an expression that never says "not exposed". Safe and not known are one answer there, because false becomes
    unknown, so only the versions in which the default opens the flaw have to be told from the others."""
    out: list[tuple[dict[str, Any], str]] = []
    for band, answer in zip(bands, ["true" if a == "true" else "false" for a in answers]):
        if out and out[-1][1] == answer and out[-1][0].get("before") == band.get("from"):
            out[-1] = ({**out[-1][0], "before": band.get("before")}, answer)
        else:
            out.append((dict(band), answer))
    return [band for band, _ in out], [answer for _, answer in out]


def when_not_set(check: dict[str, Any], carriers: list[dict[str, Any]], *, may: bool = True) -> str:
    """The answer for a machine where the setting is not there: true, false or unknown, per version. may: the check can say "not exposed"."""
    if check["op"] in ("is_set", "is_not_empty"):
        return "false"
    if check["op"] == "is_not_set":
        return "true"
    bands = check["default"]
    answers = [UNKNOWN if band["value"] is None else value_means(check, band["value"]) for band in bands]
    covered = _is_a_chain(bands)
    if not bands:
        return UNKNOWN
    if covered and len(set(answers)) == 1:
        return answers[0]
    if not may and "true" in answers:
        bands, answers = _shorter(bands, answers)
    per_carrier = []
    for carrier in carriers:
        out = answers[-1] if covered else UNKNOWN
        rest = list(zip(bands, answers))[: -1 if covered else None]
        for band, answer in reversed(rest):
            test = _within(carrier, band)
            if (answer, out) == ("true", "false"):
                out = test
            elif (answer, out) == ("false", "true"):
                out = f"!({test})"
            else:
                out = f"({test} ? {answer} : {out})"
        per_carrier.append(out)
    return _by_carrier(carriers, per_carrier)


# --- settings ---------------------------------------------------------------------


@dataclass
class Reader:
    """Where settings come from: the instances of a program, or one path of a file fact."""

    source: str
    tokens: bool = False  # the fact kv gives plain words and has no entry for a key that is not set

    def places(self, key: str) -> str:
        return f"{self.source}[{literal(key)}]"

    def is_set(self, key: str) -> str:
        return f"{literal(key)} in {self.source}"


def _instance_reader() -> Reader:
    return Reader("i.settings")


def _file_readers(file: dict[str, Any]) -> list[Reader]:
    return [Reader(f"{file['fact']}[{literal(path)}]", tokens=file["fact"] == "kv") for path in file["paths"]]


def render_check(check: dict[str, Any], reader: Reader, carriers: list[dict[str, Any]], *, may: bool = True) -> str:
    """One setting: true when it has a value that opens the flaw, or is not set and the default does."""
    op, key = check["op"], check["key"]
    places = reader.places(key)
    if reader.tokens:
        if op in ("is_set", "is_not_empty"):
            return f"({reader.is_set(key)})" if op == "is_set" else f"({reader.is_set(key)} && {places}.size() > 0)"
        if op == "is_not_set":
            return f"!({reader.is_set(key)})"
        words = {"is_on": ("equals", list(ON_WORDS)), "is_off": ("equals", list(OFF_WORDS))}
        text_op, values = words.get(op, (op, check["values"]))
        if text_op == "matches":
            raise TemplateError(f"{key}: the fact kv splits a value into words, so a pattern over the whole value cannot be asked")
        # A word that is neither open nor known to be safe must not pass as safe, so a negated test wants every word.
        found = f"{places}.exists(t, t.matches({literal(value_pattern('equals', values))}))"
        test = f"!{found}" if op in NEGATED else found
        safe = {"is_on": list(OFF_WORDS), "is_off": list(ON_WORDS)}.get(op, check["safe_values"])
        if op not in NEGATED and ANY_OTHER not in safe:
            all_safe = f"{places}.all(t, t.matches({literal(value_pattern('equals', safe))}))" if safe else "false"
            test = f"({test} || ({all_safe} ? false : {UNKNOWN}))"
        return f"({reader.is_set(key)} ? {test} : {when_not_set(check, carriers, may=may)})"
    if op == "is_set":
        return f"{places}.size() > 0"
    if op == "is_not_set":
        return f"{places}.size() == 0"
    if op == "is_not_empty":
        return f'{places}.exists(s, s.value != "")'
    if op in ("is_on", "is_off"):
        test = f"{'!' if op == 'is_off' else ''}setting_on({places}, true)"
    else:
        test = f'setting({places}, "").matches({literal(value_pattern(op, check["values"]))})'
        if op in NEGATED:
            test = "!" + test
        elif ANY_OTHER not in check["safe_values"]:
            safe = check["safe_values"]
            known = f'setting({places}, "").matches({literal(value_pattern("equals", safe))})' if safe else "false"
            test = f"({test} || ({known} ? false : {UNKNOWN}))"
    return f"({places}.size() > 0 ? {test} : {when_not_set(check, carriers, may=may)})"


def render_place(check: dict[str, Any], variable: str) -> str:
    """The same test for one place, where a loop goes over all places of a key."""
    op, value = check["op"], f"{variable}.value"
    if op == "is_on":
        return f"{value}.matches({literal(value_pattern('equals', list(ON_WORDS)))})"
    if op == "is_off":
        return f"{value}.matches({literal(value_pattern('equals', list(OFF_WORDS)))})"
    if op == "is_set":
        return "true"
    if op == "is_not_empty":
        return f'{value} != ""'
    test = f"{value}.matches({literal(value_pattern(op, check['values']))})"
    return f"!{test}" if op in NEGATED else test


def exact_place(check: dict[str, Any], variable: str) -> str:
    """The test for a place inside a join: whole words only, as the form writes them and in lower case.

    Another spelling is not recognised. The result is then unknown and never
    "not exposed", because a section may not say that at all.
    """
    op, value = check["op"], f"{variable}.value"
    if op in ("is_set", "is_not_set"):
        # The value is not read: that of a secret is hidden, and reading it gives unknown.
        return "true" if op == "is_set" else "false"
    if op == "is_not_empty":
        return f'{value} != ""'
    words = {"is_on": ON_WORDS, "is_off": OFF_WORDS}.get(op, check["values"])
    if op in ("contains", "contains_not", "matches"):
        raise TemplateError(f"{check['key']}: a pattern is only possible for the first setting of a section (cost limit)")
    spelled = sorted({form for word in words for form in (word, word.lower())})
    test = f"{value} in [{', '.join(literal(word) for word in spelled)}]"
    return f"!({test})" if op in NEGATED else test


def render_rule(rule: dict[str, Any], reader: Reader, program: str | None = None) -> str:
    """A kind of line that can stand many times: true when one of them has the form that opens the flaw. program: who reads it,
    for a rule that counts only where it stands for the whole server, or only where it does not."""
    tests = []
    if rule.get("context"):
        if program not in lines.table():
            raise TemplateError(f"{rule['key']}: nobody has written down in which blocks a line of {program} is one of the whole server")
        tests.append(f"{'!' if rule['context'] == 'server' else ''}r.context.matches({literal(lines.inside(program))})")
    for match in rule["match"]:
        pattern = literal(match["pattern"])
        if match["argument"] is None:
            tests.append(f"r.value.matches({pattern})")
        else:
            index = match["argument"]
            tests.append(f"r.args.size() > {index} && r.args[{index}].matches({pattern})")
    if not tests:
        return f"{reader.places(rule['key'])}.size() > 0"
    return f"{reader.places(rule['key'])}.exists(r, {' && '.join(tests)})"


def render_clauses(clauses: list[dict[str, Any]], reader: Reader, carriers: list[dict[str, Any]], *, may: bool = True) -> str:
    """Every clause has to hold, and in each clause one part is enough."""
    out = []
    for clause in clauses:
        parts = [render_rule(part, reader) if "match" in part else render_check(part, reader, carriers, may=may)
                 for part in clause["any_of"]]
        out.append(parts[0] if len(parts) == 1 else "(" + " || ".join(parts) + ")")
    return " && ".join(out)


def render_section(section: dict[str, Any], reader: Reader, carriers: list[dict[str, Any]], *, flat: bool = False) -> str:
    """Settings of one section: the first one names the section, the others are looked for in it.

    flat is the cheaper form for a section that exceeds the cost limit: a
    protecting value then counts wherever it stands. That turns some "exposed"
    into unknown. A joined setting that has to be set is reported when it
    stands anywhere, which can be a wrong "exposed".
    """
    if reader.tokens:
        raise TemplateError("the fact kv has no sections")
    if len(section["with"]) > MAX_JOINS:
        raise TemplateError(f"at most {MAX_JOINS} settings can be joined to the first one (cost limit)")
    joined = []
    for check in section["with"]:
        places, answer = reader.places(check["key"]), when_not_set(check, carriers)
        if answer not in ("true", "false"):
            raise TemplateError(f"{check['key']}: inside a section the default must be known and the same for all versions")
        test = exact_place(check, "m")
        if answer == "true":
            # Open unless this section sets a value that does not open the flaw.
            test = "" if test == "false" else f"!({test})"
        elif test == "true":
            test = ""
        tests = " && ".join(part for part in ("" if flat else "m.block == s.block", test) if part)
        found = f"{places}.exists(m, {tests})" if tests else f"{places}.size() > 0"
        joined.append(f"!({found})" if answer == "true" else found)
    tail = (" && " if section["all"] else " || ").join(joined)
    if len(joined) > 1 and not section["all"]:
        tail = f"({tail})"
    first = render_place(section["first"], "s")
    if flat:
        return f"{reader.places(section['first']['key'])}.exists(s, {first}) && {tail}"
    return f"{reader.places(section['first']['key'])}.exists(s, {first} && {tail})"


RELATIONS = {
    "same_block": ("{a}.block == {b}.block", "in the same block"),
    "same_or_nested": ("({a}.block in {b}.blocks || {b}.block in {a}.blocks)", "in the same block or one inside the block of the other"),
    "anywhere": ("true", "in one configuration"),
}


def _one_of(rules: list[dict[str, Any]], reader: Reader, program: str | None = None) -> str:
    tests = [render_rule(rule, reader, program) for rule in rules]
    return tests[0] if len(tests) == 1 else "(" + " || ".join(tests) + ")"


def _any_line(rules: list[dict[str, Any]], reader: Reader) -> str:
    return " || ".join(f"{reader.places(key)}.size() > 0" for key in sorted({rule["key"] for rule in rules}))


def render_pair(first: list[dict[str, Any]], second: list[dict[str, Any]], relation: str, reader: Reader) -> str:
    """Two kinds of lines that have to meet."""
    if relation == "anywhere":
        out = f"{_one_of(first, reader)} && {_one_of(second, reader)}"
        shared = {rule["key"] for rule in first} & {rule["key"] for rule in second}
        if shared:
            # One line must not count as both.
            keys = sorted({rule["key"] for rule in [*first, *second]})
            out += " && " + " + ".join(f"{reader.places(key)}.size()" for key in keys) + " > 1"
        return f"({out})"
    if len(first) != 1 or len(second) != 1:
        raise TemplateError("a pair that meets in a block has one directive on each side (cost limit)")
    outer, inner = first[0], second[0]
    if inner["match"]:
        outer, inner = inner, outer
    if inner["match"] or any(match["argument"] is not None for match in outer["match"]):
        raise TemplateError("a pair that meets in a block can test the whole value of one side only (cost limit)")
    tests = "".join(f"a.value.matches({literal(match['pattern'])}) && " for match in outer["match"])
    meets = RELATIONS[relation][0].format(a="a", b="b")
    return f"{reader.places(outer['key'])}.exists(a, {tests}{reader.places(inner['key'])}.exists(b, {meets}))"


# --- fact requests ----------------------------------------------------------------


def _keys(value: Any) -> set[str]:
    """Every key of a setting anywhere in the slots."""
    if isinstance(value, dict):
        found = {value["key"]} if isinstance(value.get("key"), str) and ("op" in value or "match" in value) else set()
        for inner in value.values():
            found |= _keys(inner)
        return found
    if isinstance(value, list):
        return set().union(*[_keys(inner) for inner in value]) if value else set()
    return set()


def _requires(shape_id: str, slots: dict[str, Any], extra: Any) -> list[dict[str, Any]]:
    keys = sorted(_keys({**slots, "extra": extra}))
    out: list[dict[str, Any]] = []
    if slots.get("program"):
        request = {"fact": "instances", "name": slots["program"]}
        if keys:
            request["keys"] = keys
        out.append(request)
    elif slots.get("file"):
        for path in slots["file"]["paths"]:
            request = {"fact": slots["file"]["fact"], "path": path, "format": slots["file"]["format"]}
            if slots["file"]["fact"] != "kv":
                request["keys"] = keys
            out.append(request)
        out += [{"fact": "unit", "name": unit} for unit in slots.get("units") or []]
    elif shape_id == "program-module":
        # The fact httpd wants at least one key. The modules come with every request.
        out.append({"fact": "httpd", "keys": sorted({"loadmodule", *keys})} if slots["module_of"] == "httpd" else {"fact": "nginx"})
    elif shape_id == "kernel-module":
        out += [{"fact": "kmod", "name": name} for name in [*slots["modules"], *(slots.get("also_blocked") or [])]]
        if slots.get("boot_functions"):
            out.append({"fact": "kernel"})
    elif shape_id == "kernel-setting":
        out.append({"fact": "sysctl", "key": slots["key"]})
    elif shape_id == "custom":
        out += slots["expression"]["requires"]
    return out


# --- kernel -----------------------------------------------------------------------


def _module_usable(slots: dict[str, Any]) -> str:
    modules, extra = slots["modules"], slots.get("also_blocked") or []
    if slots["reach"] == "loaded":
        loaded = " || ".join(f"kmod[{literal(m)}].loaded" for m in modules)
        gone = " && ".join(f"!kmod_usable({literal(m)})" for m in [*modules, *extra])
        core = f"({loaded} || ({gone} ? false : {UNKNOWN}))"
    else:
        core = " || ".join(f"kmod_usable({literal(m)})" for m in modules)
        if extra:
            core = f"({core} || ({' || '.join(f'kmod_usable({literal(m)})' for m in extra)} ? {UNKNOWN} : false))"
        elif len(modules) > 1:
            core = f"({core})"
    functions = slots.get("boot_functions") or []
    if functions:
        given = " || ".join(f'{literal(name)} in kernel.args["initcall_blacklist"]' for name in functions)
        core = f'({core} && ("initcall_blacklist" in kernel.args && ({given}) ? {UNKNOWN} : true))'
    return core


def _port(port: dict[str, Any] | None) -> str:
    # An address that only the machine itself can use. Everything else counts as open to others.
    local = 'l.address.matches("^(127[.]|::1$|localhost$|[[]::1[]]$)")'
    tests = [f"!{local}"]
    if port:
        tests.insert(0, f"l.proto == {literal(port['proto'])} && l.port == {port['port']}")
    return f"i.listen.exists(l, {' && '.join(tests)})"


# --- texts ------------------------------------------------------------------------


def _check_text(check: dict[str, Any]) -> str:
    names = ", ".join(check.get("values") or [])
    return {
        "is_on": "on", "is_off": "off", "is_set": "at any value", "is_not_set": "not set", "is_not_empty": "with a value",
        "equals": f"at {names}", "not_equals": f"at another value than {names}", "contains": f"with {names} in its list",
        "contains_not": f"without {names} in its list", "matches": "in the form that opens the flaw",
    }[check["op"]]


def _default_text(check: dict[str, Any]) -> str:
    values = {band["value"] for band in check["default"]}
    if check["op"] in ("is_set", "is_not_set", "is_not_empty") or not values:
        return ""
    if values == {None}:
        return "What holds when it is not set is not known."
    if len(values) == 1:
        return f"When it is not set, {values.pop()} holds."
    return "What holds when it is not set depends on the version."


def _part_text(part: dict[str, Any]) -> str:
    return f"a line {part['key']} of the form that opens the flaw" if "match" in part else f"{part['key']} {_check_text(part)}"


def _clauses_text(clauses: list[dict[str, Any]]) -> str:
    return ", and ".join(" or ".join(_part_text(part) for part in clause["any_of"]) for clause in clauses)


def _names(rules: list[dict[str, Any]]) -> str:
    return " or ".join(sorted({rule["key"] for rule in rules}))


def _fill(template: str | None, words: dict[str, str]) -> str | None:
    if template is None:
        return None

    def replace(match: re.Match[str]) -> str:
        if match.group(1) not in words:
            raise TemplateError(f"nothing is known for {match.group(0)}")
        return words[match.group(1)]

    return " ".join(re.sub(r"\{\{([a-z_]+)\}\}", replace, template).split())


# --- the whole form ---------------------------------------------------------------


def _role(entry: dict[str, Any], slots: dict[str, Any]) -> dict[str, Any] | None:
    name = slots.get("role")
    if name is None:
        return None
    role = entry.get("roles", {}).get(name)
    if role is None or slots["program"] not in role["of"]:
        raise TemplateError(f"no role {name!r} is known for {slots['program']!r}")
    return role


def render(shape_id: str, slots: dict[str, Any], *, complete_statement: bool, flat: bool = False) -> Rendered:
    """The expression of a form.

    complete_statement says whether the vendor's words cover every machine
    ("only if", "all others are not vulnerable") or give an example. Without
    a complete statement no check says "not exposed". flat: see render_section.
    The caller tries without it first and asks the lint about the cost.
    """
    entry = library.shape(shape_id)
    if entry["status"] == "planned":
        raise TemplateError(f"the shape {shape_id!r} is only planned")
    if entry["expression"] is None:
        # Without a condition the check still asks for its server program: the engine
        # then notices a process from before the update (internal/eval/running.go).
        asks = [{"fact": "instances", "name": slots["program"]}] if slots.get("program") else []
        return Rendered(None, asks, False, {"met": None, "not_met": None, "description": None})
    slots = {name: value for name, value in slots.items() if value is not None}
    carriers = slots.get("carriers") or []
    role = _role(entry, slots)
    variant = "of_program" if slots.get("program") else ("of_kernel" if "of_kernel" in entry["expression"] else "of_file")
    if variant not in entry["expression"]:
        raise TemplateError(f"{shape_id}: the form names neither a program nor a file that this shape can read")

    wanted = entry["not_exposed"]
    allowed = wanted["allowed"]
    if "complete_statement" in wanted["needs"] and not complete_statement:
        allowed = False
    if "of_program" in wanted["needs"] and not slots.get("program"):
        allowed = False
    if "no_section" in wanted["needs"] and "section" in slots:
        allowed = False

    def pieces(reader: Reader | None) -> dict[str, str]:
        out = {"unknown": UNKNOWN}
        if slots.get("program"):
            out["program"] = literal(slots["program"])
        if "known_from" in slots:
            out["known_from"] = in_bands(carriers, slots["known_from"])
        elif shape_id == "fix-by-setting":
            out["known_from"] = "false"  # nobody says it, so the setting never makes a machine safe
        if reader is not None:
            if "check" in slots:
                out["check"] = render_check(slots["check"], reader, carriers, may=allowed)
            if "section" in slots:
                out["parts"] = render_section(slots["section"], reader, carriers, flat=flat)
            elif "clauses" in slots:
                out["parts"] = render_clauses(slots["clauses"], reader, carriers, may=allowed)
            if "rules" in slots:
                out["rules"] = _one_of(slots["rules"], reader, slots.get("program") or (slots.get("file") or {}).get("fact"))
                out["any_rule"] = _any_line(slots["rules"], reader)
            if "first" in slots:
                out["pair"] = render_pair(slots["first"], slots["second"], slots["relation"], reader)
                out["any_first"] = _any_line(slots["first"], reader)
                out["any_second"] = _any_line(slots["second"], reader)
            if role is not None:
                out["role"] = render_clauses(role["clauses"], reader, carriers)
        out["and_clauses"] = f" && {out['parts']}" if "parts" in out else ""
        units = slots.get("units") or []
        if units:
            enabled = " || ".join(f"unit[{literal(unit)}].enabled" for unit in units)
            out["units"] = f"({enabled}) && " if len(units) > 1 else f"{enabled} && "
        else:
            out["units"] = ""
        if shape_id == "listening-service":
            out["port"] = _port(slots.get("port"))
        if shape_id == "program-module":
            fact = {"httpd": "httpd.modules", "nginx": "nginx.modules"}[slots["module_of"]]
            out["modules_loaded"] = " || ".join(f"{literal(name)} in {fact}" for name in slots["modules"])
            uses = slots.get("used_with") or []
            if uses and slots["module_of"] != "httpd":
                raise TemplateError("the lines that bring a module into use can be read for httpd only")
            # Loaded is not used: many packages load a module that nobody has given a task.
            out["and_used"] = f" && ({_one_of(uses, Reader('httpd.directives'))} || {UNKNOWN})" if uses else ""
        if shape_id == "kernel-module":
            out["module_usable"] = _module_usable(slots)
        if shape_id == "kernel-setting":
            out["kernel_value"] = f"sysctl[{literal(slots['key'])}].matches({literal(value_pattern('equals', slots['open_values']))})"
        if shape_id == "custom":
            out["expression"] = slots["expression"]["expr"]
        return out

    template = entry["expression"][variant]
    if slots.get("program"):
        cores = [_fill_expression(template, pieces(_instance_reader()))]
    elif slots.get("file"):
        cores = [_fill_expression(template, pieces(reader)) for reader in _file_readers(slots["file"])]
    else:
        cores = [_fill_expression(template, pieces(None))]
    core = cores[0] if len(cores) == 1 else " || ".join(f"({c})" for c in cores)

    if not allowed and shape_id != "custom":
        core = f"{{true: true}}[{core}]"
    elif slots.get("other_parts"):
        there = " || ".join(f"{literal(name)} in pkg" for name in slots["other_parts"])
        core = f"{core} || ({there} ? {UNKNOWN} : false)"
    if slots.get("always"):
        core = f"{in_bands(carriers, slots['always'])} || ({core})"

    return Rendered(core, _requires(shape_id, slots, role), allowed, _texts(entry, slots, role, allowed))


def _fill_expression(template: str, pieces: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.group(1) not in pieces:
            raise TemplateError(f"the form has nothing for {match.group(0)}")
        return pieces[match.group(1)]

    return re.sub(r"\{\{([a-z_]+)\}\}", replace, template)


def _texts(entry: dict[str, Any], slots: dict[str, Any], role: dict[str, Any] | None, allowed: bool) -> dict[str, str | None]:
    check = slots.get("check")
    clauses = slots.get("clauses") or []
    section = slots.get("section")
    joined = _clauses_text(clauses)
    if section:
        joined = " and ".join(_part_text(part) for part in [section["first"], *section["with"]]) + " in one section"
    words = {
        "program_name": slots.get("program") or slots.get("module_of") or "the program",
        "clauses_text": joined,
        "and_clauses_text": f", with {joined}" if joined else "",
        "role_text": role["text"] if role else "",
        "module_names": " or ".join(slots.get("modules") or []),
        "and_used_text": f" and uses it by {_names(slots['used_with'])}" if slots.get("used_with") else "",
        "rule_names": _names(slots.get("rules") or []),
    }
    if check:
        words |= {"setting": check["key"], "values": _check_text(check), "default_text": _default_text(check)}
    if "first" in slots:
        words |= {"first_name": _names(slots["first"]), "second_name": _names(slots["second"]),
                  "relation_text": RELATIONS[slots["relation"]][1]}
    if "open_values" in slots:
        words |= {"key_name": slots["key"], "value_names": ", ".join(slots["open_values"])}
    out = {name: _fill(entry["texts"][name], words) for name in ("met", "not_met", "description")}
    if not allowed:
        out["not_met"] = None
    return out
