"""What the pages say about a machine, by the claims that two readings share, and never by the form (docs/DETECTION_ENGINE.md section 7).

The lab asks a program what holds on a machine: "gssapikeyexchange yes". Whether that machine
is open is not for the form to say, because the form is what the lab tries. So it is worked
out here a second time, from the claims alone:

    open      every condition of the pages holds, by the words of the program
    safe      one that has to hold does not, and the pages call this value safe or it is the other side of a switch
    unknown   nobody has said it: a value that no page names, a condition that is told in words only, a default that
              neither the program nor a sentence states, two conditions about which nobody says how they belong together

Nothing here reads a form, a slot, an expression or an answer of the scanner.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .. import library, lines, templates
from . import compare, names, pages

Places = dict[str, list[dict[str, Any]]]
SWITCHES = ("is_on", "is_off", "is_set", "is_not_set", "is_not_empty")


@dataclass
class Part:
    """One condition: what is looked at, and with which values the flaw is open. key is None when no program can be asked about it."""

    claims: list[str]
    key: str | None
    tests: list[tuple[str, list[str]]]  # any of them opens the flaw
    shuts: list[tuple[str, list[str]]] = field(default_factory=list)  # what the pages call safe, or advise
    default: str | None = None  # what a sentence says about a machine without the setting
    words: str = ""
    role: str | None = None
    argument: int | None = None  # of a kind of line that can stand many times: the word behind its name that the tests are about


@dataclass
class Word:
    """The answer about one machine, with the reason in one line."""

    means: str  # open, safe or unknown
    why: str


def holds(op: str, values: list[str], value: str) -> bool | None:
    """Whether a test of a claim holds for a value that the program shows. None when the value is no word for it."""
    word = value.strip().lower()
    if op in ("is_on", "is_off"):
        if word not in templates.ON_WORDS + templates.OFF_WORDS:
            return None
        return (word in templates.ON_WORDS) == (op == "is_on")
    if op in ("is_set", "is_not_set"):
        return op == "is_set"
    if op == "is_not_empty":
        return bool(word)
    if op in ("equals", "not_equals"):
        found = names.value(value) in {names.value(v) for v in values}
        return found if op == "equals" else not found
    if op in ("contains", "contains_not"):
        if values and all(templates.SUBSTITUTE.match(v) for v in values):
            plain = value.replace("%%", "")  # two percent signs are one that stands for nothing
            found = any(v in plain for v in values)
        else:
            parts = [names.value(p) for p in re.split(r"[,\s]+", word) if p]
            found = any(names.value(v) in parts for v in values)
        return found if op == "contains" else not found
    if op in lines.TESTS:
        return None  # it is about one word of a line (_in_a_line)
    if op == "matches":
        try:
            return any(re.search(v.replace("[:space:]", r"\s"), value) is not None for v in values)
        except re.error:
            return None
    return None


class Said:
    """The conditions of one flaw as its pages tell them."""

    def __init__(self, document: dict[str, Any]) -> None:
        self.all = document["claims"]
        self.claims = [c for c in self.all if c["state"] in ("agreed", "settled")]
        self.shape = document["shape"]["chosen"]
        self.program = self._program()
        self.parts = self._parts()
        self.unsure = self._unsure()

    # who and what

    def _program(self) -> str | None:
        for kinds in (("precondition",), ("default", "safe_when", "mitigation"), ("flawed_part", "affected_range", "fixed_version")):
            found = {names.program(c["about"]["program"]) for c in self.claims if c["kind"] in kinds} - {None}
            if len(found) == 1:
                return found.pop()
            if found:
                return None
        return None

    def _bare(self, claim: dict[str, Any]) -> str | None:
        key = names.setting(claim["setting"])
        return names.bare(key) if key else None

    def _said_about(self, kinds: tuple[str, ...], bare: str) -> list[dict[str, Any]]:
        return [c for c in self.claims if c["kind"] in kinds and self._bare(c) == bare]

    def _alone(self, claim: dict[str, Any]) -> bool:
        """Advice that helps only together with something else says nothing about this setting alone."""
        return not any(entry["joined"] == "all" for entry in claim.get("lists", []))

    def _default(self, bare: str) -> str | None:
        """The one value that sentences give for a machine without the setting, for every version and platform."""
        found = set()
        for claim in self._said_about(("default",), bare):
            value = " ".join(claim["values"]).strip() or {"is_on": "on", "is_off": "off"}.get(claim["test"] or "")
            if not value or claim["versions"] or claim["about"]["platform"] or claim["basis"] != "quoted":
                return None
            if not any(pages.about_unset(s["quote"]) for s in claim["sources"]):
                return None
            found.add(value)
        return found.pop() if len(found) == 1 else None

    def _setting(self, bare: str, conditions: list[dict[str, Any]], *, closing: bool = False) -> Part:
        key = names.key_for(self.program, conditions[0]["setting"])
        usable = [c for c in conditions if c["test"] not in (None, "other") and (c["test"] in SWITCHES or any(c["values"]))]
        words = " ".join(dict.fromkeys(c["statement"] for c in conditions if c not in usable))
        tests = [(c["test"], [v for v in c["values"] if v]) for c in usable]
        # Several conditions with several patterns are ways to open it. With a condition in words only nobody can say that it holds.
        part = Part([c["id"] for c in conditions], key if usable else None, [] if closing else tests, words=words)
        if any(lines.of_a_line(c) for c in conditions):
            return self._line(part, conditions)
        for claim in [] if closing else self._said_about(("safe_when", "mitigation"), bare):
            if self._alone(claim) and claim["test"] not in (None, "other") and (claim["test"] in SWITCHES or any(claim["values"])):
                part.shuts.append((claim["test"], [v for v in claim["values"] if v]))
        if closing:
            part.shuts = tests
        part.default = self._default(bare)
        return part

    def _line(self, part: Part, conditions: list[dict[str, Any]]) -> Part:
        """A kind of line of which one word decides. Conditions about two words of it, or about a word and the whole line, are beyond this."""
        words = {c["argument"] for c in conditions if lines.of_a_line(c)}
        if len(words) != 1 or not all(lines.of_a_line(c) for c in conditions) or any(lines.problem(self.program, c) for c in conditions):
            return Part(part.claims, None, [], words=" ".join(c["statement"] for c in conditions))
        part.tests = [("matches", [lines.match(self.program, c)["pattern"]]) for c in conditions]  # type: ignore[arg-type]
        part.argument, part.shuts = words.pop(), []
        return part

    def _parts(self) -> list[Part]:
        out, seen = [], set()
        conditions = [c for c in self.claims if c["kind"] == "precondition"]
        flawed = {names.module(c["about"]["module"]) for c in self.claims if c["kind"] == "flawed_part"} - {None}
        held = {names.module(c["about"]["module"]) for c in conditions if c["setting"]} - {None}
        for claim in conditions:
            about, bare = claim["about"], self._bare(claim)
            if bare:
                if bare not in seen:
                    seen.add(bare)
                    out.append(self._setting(bare, [c for c in conditions if self._bare(c) == bare]))
            elif about["role"]:
                out.append(Part([claim["id"]], None, [], words=claim["statement"], role=role_of(about["role"], self.program)))
            elif about["module"] and self.program in ("httpd", "nginx"):
                key = f"module/{names.module(about['module'])}"
                if claim["test"] in (None, "is_on", "is_set") and not claim["values"]:
                    if key not in seen and not names.module(about["module"]) in held:
                        seen.add(key)
                        out.append(Part([claim["id"]], key, [("is_on", [])], default="off"))
                else:
                    out.append(Part([claim["id"]], None, [], words=claim["statement"]))
            elif claim["test"] is None and not claim["values"] and not about["service"] and names.module(about["module"]) in flawed & held:
                continue  # it only repeats which module has the flaw, and a setting says that the module is in use
            elif claim["test"] is None and not claim["values"] and not about["module"] and names.program(about["program"] or about["service"]) == self.program and self.shape in ("service-used", "listening-service"):
                continue  # that the program runs is asked by its process
            else:
                out.append(Part([claim["id"]], None, [], words=claim["statement"]))
        if not out and self.shape == "program-module":
            for module in sorted(flawed):  # type: ignore[type-var]
                out.append(Part([c["id"] for c in self.claims if names.module(c["about"]["module"]) == module], f"module/{module}", [("is_on", [])], default="off"))
        if not out and self.shape == "fix-by-setting":
            closers: dict[str, list[dict[str, Any]]] = {}
            for claim in self.claims:
                if claim["kind"] in ("mitigation", "safe_when") and claim["setting"] and self._alone(claim):
                    closers.setdefault(self._bare(claim) or "", []).append(claim)
            out = [self._setting(bare, claims, closing=True) for bare, claims in closers.items()]
        return out

    def _unsure(self) -> list[tuple[Part, Part]]:
        by_id = {c["id"]: c for c in self.all}
        out = []
        for number, one in enumerate(self.parts):
            for other in self.parts[number + 1:]:
                said = {compare.joined(self.all, by_id[a], by_id[b]) for a in one.claims for b in other.claims}
                if not any(sure for _, sure in said) or len({word for word, sure in said if sure}) != 1:
                    out.append((one, other))
        return out

    def _together(self, one: Part, other: Part) -> str | None:
        by_id = {c["id"]: c for c in self.all}
        said = {compare.joined(self.all, by_id[a], by_id[b]) for a in one.claims for b in other.claims}
        sure = {word for word, agreed in said if agreed}
        return sure.pop() if len(sure) == 1 else None

    @property
    def keys(self) -> tuple[str, ...]:
        """The settings that a program has to be asked about, as its own reader calls them."""
        out = [p.key for p in self.parts if p.key]
        for part in self.parts:
            if part.role:
                out += [check["key"] for clause in library.shape("server-role")["roles"][part.role]["clauses"] for check in clause["any_of"]]
        return tuple(dict.fromkeys(out))

    @property
    def modules(self) -> set[str]:
        """The modules in which the pages put the flaw, or which have to be there."""
        return {names.module(c["about"]["module"]) for c in self.claims if c["kind"] in ("flawed_part", "precondition")} - {None}  # type: ignore[return-value]

    def of_the_kernel(self, key: str, value: str) -> str:
        """open, safe or unknown for one value of a kernel setting. A setting that the pages do not name says nothing."""
        for part in self.parts:
            if part.key and re.sub(r"^/?proc/sys/", "", part.key.lower()).replace("/", ".") == key:
                return self.means({part.key: [{"value": value}]}).means
        return "unknown"

    # the answer

    def _about(self, part: Part, places: Places, shown: dict[str, str]) -> Word:
        """One condition on one machine. shown: what the program says about a machine without the setting."""
        if part.role:
            return self._role(part, places)
        if part.key is None or part.words and part.tests:
            return Word("unknown", f"a page tells {', '.join(part.claims)} in words only, and no program can be asked about it")
        found = [p["value"] for p in places.get(part.key, [])]
        name = names.bare(part.key)
        if part.argument is not None:
            return self._in_a_line(part, places.get(part.key, []), name)
        if not found:
            switches = {op for op, _ in part.tests} & {"is_set", "is_not_set", "is_not_empty"}
            if switches:
                return Word("open" if switches == {"is_not_set"} else "safe", f"{name} is not set")
            given = shown.get(part.key, part.default)
            if given is None:
                return Word("unknown", f"neither the program nor a page says what holds without {name}")
            found = [given]
        # A rule can stand many times, and one line that opens the flaw is enough. Of a plain setting the program shows the value that holds.
        rules = any(op == "matches" for op, _ in part.tests) and len(found) > 1
        answers = [self._value(part, value) for value in (found if rules else found[-1:])]
        means = "open" if "open" in answers else "unknown" if "unknown" in answers else "safe"
        return Word(means, f"{name} is {', '.join(found)[:120]}")

    @staticmethod
    def _in_a_line(part: Part, places: list[dict[str, Any]], name: str) -> Word:
        """One line with the form is enough. A machine without such a line does not have the condition: a line has the form or it does not.
        Where the line stands is not shown by every program, so a line in a place that does not count is called open here too."""
        if not places:
            return Word("safe", f"no line {name} is there")
        for place in places:
            args = place.get("args") or place["value"].split()
            if len(args) >= part.argument and any(holds(op, values, args[part.argument - 1]) for op, values in part.tests):  # type: ignore[operator]
                return Word("open", f"{name} {place['value']}"[:120])
        return Word("safe", f"no line {name} has the form: {places[-1]['value']}"[:160])

    @staticmethod
    def _value(part: Part, value: str) -> str:
        opened = [holds(op, values, value) for op, values in part.tests]
        shut = [holds(op, values, value) for op, values in part.shuts]
        if not part.tests:  # only what closes the flaw is known
            return "safe" if True in shut else "open" if shut and None not in shut else "unknown"
        if True in opened:
            return "open" if True not in shut else "unknown"  # the pages contradict each other
        if True in shut:
            return "safe"
        # The other side of a switch, and the value that "not X" leaves out, are no third thing.
        if None not in opened and all(op in ("is_on", "is_off", "not_equals", "contains_not", "is_set", "is_not_set", "is_not_empty") for op, _ in part.tests):
            return "safe"
        return "unknown"

    def _role(self, part: Part, places: Places) -> Word:
        answers = []
        for clause in library.shape("server-role")["roles"][part.role]["clauses"]:  # type: ignore[index]
            words = []
            for check in clause["any_of"]:
                found = places.get(check["key"], [])
                value = found[-1]["value"] if found else check["default"][0]["value"]
                try:
                    words.append({"true": "open", "false": "safe"}.get(templates.value_means(check, value), "unknown"))
                except templates.TemplateError:
                    words.append("unknown")
            answers.append("open" if "open" in words else "unknown" if "unknown" in words else "safe")
        means = "safe" if "safe" in answers else "unknown" if "unknown" in answers else "open"
        return Word(means, f"the role is {'' if means == 'open' else 'not '}{library.shape('server-role')['roles'][part.role]['text']}" if means != "unknown" else "the role is not known")

    def means(self, places: Places, shown: dict[str, str] | None = None) -> Word:
        """What the pages say about a machine with these settings. places: what the program itself shows."""
        if not self.parts:
            return Word("unknown", "no condition of the pages is agreed")
        answers = [(part, self._about(part, places, shown or {})) for part in self.parts]
        clauses: list[list[tuple[Part, Word]]] = []
        for entry in answers:
            home = next((c for c in clauses if all(self._together(entry[0], other[0]) == "any" for other in c)), None)
            if home is None:
                clauses.append([entry])
            else:
                home.append(entry)
        words = []
        for clause in clauses:
            said = [word.means for _, word in clause]
            words.append("open" if "open" in said else "unknown" if "unknown" in said else "safe")
        why = ", ".join(dict.fromkeys(word.why for _, word in answers))[:300]
        if all(word == "open" for word in words):
            return Word("open", why)
        if all(word == "safe" for word in words) or "safe" in words and not self.unsure:
            return Word("safe", why)
        reason = [word.why for _, word in answers if word.means == "unknown"]
        return Word("unknown", (", ".join(dict.fromkeys(reason)) or "no page says whether both conditions have to hold, or one is enough")[:300])


def role_of(text: str | None, program: str | None) -> str | None:
    """The role of the catalogue that the words of a page mean, or None."""
    said = names.plain(text) or ""
    fitting = [name for name, role in library.shape("server-role")["roles"].items() if program in role["of"]]
    if "domain controller" in said or re.search(r"\bad[- ]?dc\b|\bdc\b", said):
        narrow = bool(re.search(r"active directory|\bad\b", said)) and "classic" not in said and "nt4" not in said
        return next((n for n in fitting if n == ("samba-ad-domain-controller" if narrow else "samba-domain-controller")), None)
    return None


__all__ = ["Part", "Said", "Word", "holds", "role_of"]
