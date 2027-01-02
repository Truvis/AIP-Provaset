"""What a form means as text and as settings: the lines that open a flaw, the lines that close it, and what holds without.

This is a second reading of the form, made apart from templates.py. The
expression of a check is compared with it, so a mistake in one of the two
shows up as a wrong answer in the table of states.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

try:  # the parser of the standard library, whose name changed in 3.11
    from re import _constants as _c, _parser as _p
except ImportError:  # pragma: no cover
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p  # type: ignore[no-redef]

from ...util import PipelineError
from ...versions import VersionError, compare
from .. import library, lines, templates

OTHER = "provaset-other"
ECOSYSTEM = {"dpkg": "deb", "rpm": "rpm", "apk": "apk"}

Settings = dict[str, list[dict[str, Any]]]


class MaterialError(PipelineError):
    """The form does not say enough to write a line of configuration."""


class NoSafeValue(MaterialError):
    """Nobody named a value that closes the flaw. No machine is known to be safe then, and the check never calls one so."""


# --- a line for a pattern ----------------------------------------------------------


def _sample(tokens: Any) -> str:
    out = ""
    for op, arg in tokens:
        if op is _c.LITERAL:
            out += chr(arg)
        elif op is _c.NOT_LITERAL:
            out += "x" if arg != ord("x") else "y"
        elif op is _c.ANY:
            out += "x"
        elif op is _c.IN:
            out += _one_of(arg)
        elif op is _c.BRANCH:
            out += _sample(arg[1][0])
        elif op is _c.SUBPATTERN:
            out += _sample(arg[3])
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
            out += _sample(arg[2]) * max(arg[0], 1 if arg[1] == 1 and arg[0] else arg[0])
        elif op is not _c.AT:
            raise MaterialError(f"no line can be made for a pattern with {op}")
    return out


def _one_of(items: Any) -> str:
    if items and items[0][0] is _c.NEGATE:
        return next(ch for ch in "x1/ -" if not re.match(r"[" + "".join(_class_text(i) for i in items[1:]) + "]", ch))
    op, arg = items[0]
    if op is _c.LITERAL:
        return chr(arg)
    if op is _c.RANGE:
        return chr(arg[0])
    return {_c.CATEGORY_DIGIT: "1", _c.CATEGORY_SPACE: " ", _c.CATEGORY_WORD: "x"}.get(arg, "x")


def _class_text(item: Any) -> str:
    op, arg = item
    if op is _c.LITERAL:
        return re.escape(chr(arg))
    if op is _c.RANGE:
        return f"{re.escape(chr(arg[0]))}-{re.escape(chr(arg[1]))}"
    return {_c.CATEGORY_DIGIT: r"\d", _c.CATEGORY_SPACE: r"\s", _c.CATEGORY_WORD: r"\w"}.get(arg, "")


def python_pattern(pattern: str) -> str:
    return pattern.replace("[:space:]", r"\s")


def matching(pattern: str) -> str:
    """The shortest plain text that a pattern takes, checked with the pattern itself."""
    text = python_pattern(pattern)
    try:
        out = _sample(_p.parse(text))
    except (re.error, StopIteration) as exc:
        raise MaterialError(f"no line can be made for {pattern!r}: {exc}") from None
    if not re.search(text, out):
        raise MaterialError(f"no line can be made for {pattern!r}")
    return out


# --- one setting -------------------------------------------------------------------


ON_OFF, YES_NO = ("on", "off"), ("yes", "no")
SAYS_YES = ("sshd", "smbd", "nmbd", "winbindd", "samba", "postfix", "redis-server", "ini", "samba-file")


def open_value(check: dict[str, Any], words: tuple[str, str] = ON_OFF) -> str | None:
    """A value that opens the flaw, or None when the setting has to be missing. words: how the program writes on and off."""
    op = check["op"]
    if op in ("is_on", "is_off"):
        return words[op == "is_off"]
    if op == "contains" and templates.SUBSTITUTE.match(check["values"][0]):
        return f"/bin/true '{check['values'][0]}'"
    if op in ("equals", "contains"):
        return check["values"][0]
    if op in ("matches", "not_equals"):
        for band in check["default"]:  # a default that opens the flaw is a value the program knows
            if band["value"] and templates.value_means(check, band["value"]) == "true":
                return band["value"]
    if op == "matches":
        return matching(check["values"][0])
    if op in ("not_equals", "contains_not"):
        return OTHER
    return {"is_set": "1", "is_not_empty": "1", "is_not_set": None}[op]


def safe_value(check: dict[str, Any], words: tuple[str, str] = ON_OFF) -> str | None:
    """A value that somebody calls safe, or None when the safe state is that nothing is set.

    Raises MaterialError when nobody named a safe value: then no machine can be
    built that is known to be safe.
    """
    op = check["op"]
    if op in ("is_on", "is_off"):
        return words[op == "is_on"]
    if op in ("not_equals", "contains_not"):
        return check["values"][0]
    if op in ("is_set", "is_not_empty"):
        return None
    if op == "is_not_set":
        return "1"
    named = [value for value in check["safe_values"] if value != templates.ANY_OTHER]
    if named:
        return named[0]
    if templates.ANY_OTHER in check["safe_values"]:
        return OTHER
    for band in check["default"]:
        if band["value"] and templates.value_means(check, band["value"]) == "false":
            return band["value"]
    raise NoSafeValue(f"nobody named a safe value of {check['key']}")


def default_means(check: dict[str, Any], version: str, scheme: str) -> str:
    """What a missing setting means in this version: open, safe or unknown."""
    if check["op"] in ("is_set", "is_not_empty"):
        return "safe"
    if check["op"] == "is_not_set":
        return "open"
    plain = version.split(":", 1)[-1]
    for band in check["default"]:
        try:
            low = band["from"] is None or compare(scheme, plain, band["from"]) >= 0
            high = band["before"] is None or compare(scheme, plain, band["before"]) < 0
        except VersionError:
            return "unknown"
        if low and high:
            return _word(templates.value_means(check, band["value"])) if band["value"] is not None else "unknown"
    return "unknown"


def _word(means: str) -> str:
    return {"true": "open", "false": "safe"}.get(means, "unknown")


# --- the whole form ----------------------------------------------------------------


@dataclass
class Material:
    """The clauses of a form in one shape: every clause has to hold, in each one part is enough."""

    clauses: list[list[dict[str, Any]]]
    together: bool = False  # the parts have to stand in one block
    any_with: bool = False  # of the joined settings of a section one is enough
    always: list[dict[str, Any]] = field(default_factory=list)
    known_from: list[dict[str, Any]] | None = None  # None: every version knows its settings
    examples: list[dict[str, Any]] = field(default_factory=list)
    prefer: dict[str, str] = field(default_factory=dict)  # which of several open values the lab takes, by key
    shut: dict[str, str] = field(default_factory=dict)  # and which of several safe ones, where a program refuses a word that it does not know
    words: tuple[str, str] = ON_OFF
    program: str = ""  # who reads the lines: each program has its own names for the blocks in which a line stands

    @property
    def keys(self) -> list[str]:
        return sorted({part["key"] for clause in self.clauses for part in clause})

    # lines are (key, value, args). A value of None means that the line is not there.

    def open_part(self, part: dict[str, Any]) -> tuple[str, str | None, list[str] | None]:
        if "match" not in part:
            value = self.prefer.get(part["key"], open_value(part, self.words))
            if value is not None and _word(templates.value_means(part, value)) != "open":
                raise MaterialError(f"{value!r} does not open the flaw")
            return part["key"], value, None
        for example in self.examples:
            if example["open"] and example["key"] == part["key"] and _rule_takes(part, example["args"]):
                return part["key"], " ".join(example["args"]), example["args"]
        if (line := self.prefer.get(part["key"])) and _rule_takes(part, line.split(" ")):  # the program takes only so many words
            return part["key"], line, line.split(" ")
        whole = [m for m in part["match"] if m["argument"] is None]
        args = ["x"] * (1 + max([m["argument"] for m in part["match"] if m["argument"] is not None], default=0))
        for match in part["match"]:
            if match["argument"] is not None:
                args[match["argument"]] = matching(match["pattern"])
        if whole:
            args = [matching(whole[0]["pattern"])]
        if not _rule_takes(part, args):
            raise MaterialError(f"no line of the kind {part['key']} fits all patterns")
        return part["key"], " ".join(args), args

    def open_lines(self) -> list[tuple[str, str | None, list[str] | None]]:
        out = []
        for clause in self.clauses:
            out.append(self.open_part(clause[0]))
        return out

    def safe_lines(self) -> list[tuple[str, str | None, list[str] | None]]:
        """The open lines with the last clause that can be closed turned to its safe value."""
        lines = self.open_lines()
        last_error: Exception | None = None
        for number in range(len(self.clauses) - 1, -1, -1):
            closed = []
            try:
                for part in self.clauses[number]:
                    if "match" in part:
                        closed.append((part["key"], None, None))
                    else:
                        value = self.shut.get(part["key"])
                        known = value is not None and _word(templates.value_means(part, value)) == "safe"
                        closed.append((part["key"], value if known else safe_value(part, self.words), None))
            except MaterialError as exc:
                last_error = exc
                continue
            keys = {key for key, _, _ in closed}
            rest = [line for n, line in enumerate(lines) if n != number and line[0] not in keys]
            return rest + closed
        raise type(last_error or MaterialError())(str(last_error or "nothing in the form can be closed"))

    def unset_lines(self) -> list[tuple[str, str | None, list[str] | None]]:
        """The open lines without those of the last clause: what a machine has when nobody touched that setting."""
        keys = {part["key"] for part in self.clauses[-1]}
        return [line for line in self.open_lines() if line[0] not in keys]

    def harmless_lines(self) -> list[tuple[str, str | None, list[str] | None]]:
        """A line of the same kind that does not open the flaw, from the examples of the form."""
        for example in self.examples:
            if not example["open"]:
                return [(example["key"], " ".join(example["args"]), example["args"])]
        raise MaterialError("the form has no example of a harmless line")

    def settings(self, lines: list[tuple[str, str | None, list[str] | None]], *, apart: bool = False) -> Settings:
        """The lines as the scanner reports them: one place for each key, in one block or each in its own."""
        out: Settings = {key: [] for key in self.keys}
        for number, (key, value, args) in enumerate(lines):
            if value is None:
                continue
            block = number + 2 if apart else 1
            place: dict[str, Any] = {"value": value, "block": block, "blocks": [block]}
            if args is not None:
                place["args"] = args
            out.setdefault(key, []).append(place)
        return out

    def means(self, settings: Settings, version: str, scheme: str) -> str:
        """open, safe or unknown for one instance with these settings. The meaning of the form, worked out here."""
        plain = version.split(":", 1)[-1]

        def within(bands: list[dict[str, Any]]) -> bool:
            return any((b["from"] is None or compare(scheme, plain, b["from"]) >= 0)
                       and (b["before"] is None or compare(scheme, plain, b["before"]) < 0) for b in bands)

        if within(self.always):
            return "open"
        answers = []
        for clause in self.clauses:
            parts = [self._part_means(part, settings, version, scheme) for part in clause]
            answers.append("open" if "open" in parts else "unknown" if "unknown" in parts else "safe")
        if self.together and "safe" not in answers:
            blocks = [{p["block"] for part in clause for p in settings.get(part["key"], [])} for clause in self.clauses]
            filled = [b for b in blocks if b]
            if len(filled) > 1 and not set.intersection(*filled):
                return "unknown"
        out = "safe" if "safe" in answers else "unknown" if "unknown" in answers else "open"
        # A build from before the setting does not know it, unless a distribution added it.
        return "unknown" if out == "safe" and self.known_from is not None and not within(self.known_from) else out

    def _part_means(self, part: dict[str, Any], settings: Settings, version: str, scheme: str) -> str:
        places = settings.get(part["key"], [])
        if "match" in part:
            if any(_rule_takes(part, p.get("args") or p["value"].split(" ")) and _stands(part, p.get("context", ""), self.program) for p in places):
                return "open"
            return "unknown" if places else "safe"
        if not places:
            return default_means(part, version, scheme)
        value = places[-1]["value"]
        op = part["op"]
        if op in ("is_set", "is_not_empty", "is_not_set"):
            return {"is_set": "open", "is_not_set": "safe", "is_not_empty": "open" if value else "safe"}[op]
        if op in ("is_on", "is_off") and value.lower() not in templates.ON_WORDS + templates.OFF_WORDS:
            return "unknown"
        return _word(templates.value_means(part, value))


def _rule_takes(rule: dict[str, Any], args: list[str]) -> bool:
    return all(re.search(python_pattern(m["pattern"]), " ".join(args) if m["argument"] is None else (args + [""] * 16)[m["argument"]])
               for m in rule["match"])


def _stands(rule: dict[str, Any], context: str, program: str) -> bool:
    """Whether a line stands where the form wants it: for the whole server, or in a section about a directory."""
    return not rule.get("context") or lines.stands(program, rule["context"], context)


def of_rules(rules: list[dict[str, Any]]) -> Material:
    """Lines of which one is enough."""
    return Material([rules])


def of_form(shape_id: str, slots: dict[str, Any]) -> Material | None:
    """The clauses of a form, or None for a shape that reads no setting."""
    reader = slots.get("program") or (slots.get("file") or {}).get("fact")
    more: dict[str, Any] = {"always": slots.get("always") or [], "known_from": slots.get("known_from") or [] if shape_id == "fix-by-setting" else None, "examples": slots.get("examples") or [],
                            "words": YES_NO if reader in SAYS_YES else ON_OFF, "program": reader or ""}
    if "check" in slots:
        return Material([[slots["check"]]], **more)
    if "section" in slots:
        section = slots["section"]
        rest = [[c] for c in section["with"]] if section["all"] else [section["with"]]
        return Material([[section["first"]], *rest], together=True, **more)
    if "role" in slots:
        role = library.shape("server-role")["roles"][slots["role"]]
        return Material([clause["any_of"] for clause in [*role["clauses"], *(slots.get("clauses") or [])]], **more)
    if "clauses" in slots:
        return Material([clause["any_of"] for clause in slots["clauses"]], **more)
    if "rules" in slots:
        return Material([slots["rules"]], **more)
    if "first" in slots:
        return Material([slots["first"], slots["second"]], together=slots["relation"] != "anywhere", **more)
    return None


def for_the_lab(shape_id: str, slots: dict[str, Any]) -> Material | None:
    """What the lab writes into the files of a program. A module of Apache is a setting there: the line that loads it."""
    if "modules" in slots and slots.get("module_of") == "httpd":
        loaded = [{"key": f"module/{name}", "op": "is_on", "values": [], "safe_values": ["off"], "default": [{"from": None, "before": None, "value": "off"}]} for name in slots["modules"]]
        return Material([loaded, *([slots["used_with"]] if slots.get("used_with") else [])], examples=slots.get("examples") or [])
    return of_form(shape_id, slots)
