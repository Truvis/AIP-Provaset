"""Two readings, claim by claim (F2, F3).

    compare     both readings into one list of claims, with every difference named
    questions   a packet for each difference that a slot of the form depends on
    settle      the answers of the third readings, and the decisions of a person

Nothing here asks a model, and nothing takes the word of one: a claim gets into
the list only after its quote was found again on its page and the passage around
it was looked at (contracts.claim_problem, pages.quote_is_bad).

Two claims are the same when what they say is the same: the thing, the setting,
the test, the values, the versions and the platform, each brought into one form
(names.py). The wording does not count. A name that only one of them gives, such
as the program, does not make them differ.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from ...util import PipelineError, normalize_ws
from .. import contracts, library, packets
from ..packets import Answer, Packet
from . import names, pages
from .other_builds import is_second

KINDS = ("affected_range", "fixed_version", "flawed_part", "precondition", "default", "safe_when", "how_to_see", "place", "mitigation", "reach")
WEAKER = ("example", "unclear", "complete")  # the weakest first
MAX_QUESTIONS = 8

ASK_DEFAULT = "What holds on a machine where nobody has written this setting, and in which versions is that so? Give one claim of kind default for each different answer."
ASK_COMPLETE = "Which machines do the documents call not affected or not vulnerable, and does the passage cover every machine or only some?"
ASK_CONDITION = "Do the documents say that something on the machine decides besides the version: a setting with its values, a module, a role or a service? Name each one that has to be true for the flaw to be open."


class CompareError(PipelineError):
    """The readings cannot be compared."""


@dataclass
class Got:
    """What came back for one packet, and by which way."""

    packet: Packet
    answer: Answer
    way: str


@dataclass
class _Said:
    """One claim with who said it."""

    claim: dict[str, Any]
    readers: list[str]
    sources: list[dict[str, Any]]
    state: str = "one_reader"
    id: str = ""


# --- what a claim says, in one form -----------------------------------------------


def _versions(claim: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    return tuple((claim[f].strip().lstrip("vV").strip() or None) if claim[f] else None for f in ("from_version", "before_version", "through_version"))  # type: ignore[return-value]


@dataclass
class _Scope:
    """The bounds of the affected versions that the readings name. A claim "through 7.1" about a flaw that ends with 7.1 holds for all of them."""

    first: set[str] = field(default_factory=set)
    last: set[str] = field(default_factory=set)
    fixed: set[str] = field(default_factory=set)

    @classmethod
    def of(cls, claims: list[dict[str, Any]]) -> "_Scope":
        out = cls()
        for claim in claims:
            low, high, through = _versions(claim)
            if claim["kind"] == "affected_range":
                out.first |= {low} - {None}
                out.last |= {through} - {None}
                out.fixed |= {high} - {None}
            elif claim["kind"] == "fixed_version":
                out.fixed |= {low, high} - {None}
        return out

    def limits(self, claim: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
        """The versions of a claim without the bounds that only repeat where the flaw begins and ends."""
        low, high, through = _versions(claim)
        return (None if low in self.first else low, None if high in self.fixed else high, None if through in self.last else through)


def _thing(claim: dict[str, Any]) -> tuple[str | None, ...]:
    """What a condition is about when it names no setting."""
    return (names.module(claim["module"]), names.plain(claim["role"]), names.plain(claim["service"]))


def _bare(claim: dict[str, Any]) -> str | None:
    key = names.setting(claim["setting"])
    return names.bare(key) if key else None


def subject(claim: dict[str, Any]) -> tuple[Any, ...]:
    """What a claim talks about, without what it says of it. Claims with one subject and another content differ."""
    kind = claim["kind"]
    if kind in ("affected_range", "fixed_version"):
        return kind, names.platform(claim["platform"])
    if kind in ("precondition", "safe_when", "mitigation"):
        if claim["setting"]:
            return kind, _bare(claim)
        return kind, None, *_thing(claim)
    if kind == "default":
        return kind, _bare(claim)
    if kind == "flawed_part":
        # Who names the module may leave the package out.
        return kind, None if claim["module"] else names.plain(claim["package"]), names.module(claim["module"])
    if kind == "place":
        return kind, _bare(claim), names.plain(claim["place"])
    return kind, _bare(claim), normalize_ws(claim["quote"]).lower()


def content(claim: dict[str, Any], scope: _Scope) -> tuple[Any, ...]:
    """What it says of its subject."""
    kind, platform = claim["kind"], names.platform(claim["platform"])
    if kind in ("affected_range", "fixed_version"):
        return (_versions(claim),)
    if kind in ("precondition", "safe_when"):
        return names.test(claim), claim["joined"], platform, scope.limits(claim)
    if kind == "mitigation":
        return names.test(claim), platform
    if kind == "default":
        return tuple(sorted({names.value(v) for v in claim["values"]})), platform, scope.limits(claim)
    return ()


def _no_conflict(one: str | None, other: str | None) -> bool:
    return one is None or other is None or one == other


def same(one: dict[str, Any], other: dict[str, Any], scope: _Scope) -> bool:
    if subject(one) != subject(other) or content(one, scope) != content(other, scope):
        return False
    sections = [names.setting(c["setting"]) for c in (one, other)]
    if all(sections) and all("/" in s for s in sections) and sections[0] != sections[1]:  # type: ignore[operator]
        return False
    return _no_conflict(names.program(one["program"]), names.program(other["program"])) and (
        _no_conflict(names.plain(one["package"]), names.plain(other["package"])))


def _merge(into: _Said, other: _Said) -> None:
    into.readers += [r for r in other.readers if r not in into.readers]
    seen = {(s["page"], normalize_ws(s["quote"])) for s in into.sources}
    into.sources += [s for s in other.sources if (s["page"], normalize_ws(s["quote"])) not in seen]
    claim = into.claim
    claim["completeness"] = min(claim["completeness"], other.claim["completeness"], key=WEAKER.index)
    if other.claim["basis"] == "model":
        claim["basis"] = "model"
    for name in ("program", "package", "module", "role", "service", "place", "group", "joined"):
        if claim[name] is None and other.claim[name] is not None:
            claim[name] = other.claim[name]
    if names.setting(other.claim["setting"]) and "/" in names.setting(other.claim["setting"]) and "/" not in (names.setting(claim["setting"]) or "/"):  # type: ignore[operator]
        claim["setting"] = other.claim["setting"]


# --- one reading ------------------------------------------------------------------


def _line(text: str) -> str:
    """One plain line of at most 300 characters, for fields that a person reads."""
    out = normalize_ws("".join(ch if ch.isprintable() else " " for ch in text))
    return (out if len(out) <= 300 else out[:297] + "...") or "(no text)"


def _record(got: Got, reader: str, status: str) -> dict[str, Any]:
    output = got.answer.output or {}
    return {
        "reader": reader, "order": list(got.packet.order), "rules_version": got.packet.rules_version, "packet_sha256": got.packet.key(),
        "way": got.way, "model": got.answer.model or "unknown", "shape": output.get("shape") or "package-only", "status": status,
    }


def _claims_of(got: Got, reader: str, given: list[dict[str, Any]], rejected: list[dict[str, Any]], kinds: set[str] | None = None) -> list[_Said]:
    """The claims that stand, each with its quote at its page. The others go to the list of rejected ones with the reason."""
    out = []
    for claim in (got.answer.output or {})["claims"][: contracts.MAX_CLAIMS]:
        why = contracts.claim_problem(claim, given) or pages.value_problem(claim, given) or pages.quote_is_bad(claim, given, got.packet.cve)
        if why:
            rejected.append({"reader": reader, "statement": _line(claim["statement"]), "why": _line(why)})
            continue
        if kinds is not None and claim["kind"] not in kinds:
            continue
        claim = copy.deepcopy(claim)
        claim["completeness"] = pages.weakened(claim, given)
        if pages.concluded(claim):
            claim["basis"] = "model"
        source = {"page": claim["document"], "quote": claim["quote"]}
        out.append(_Said(claim, [reader], [source]))
    return out


def _instructions(got: Got, reader: str, given: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for item in (got.answer.output or {}).get("instructions_found", []):
        if 1 <= item["document"] <= len(given):
            out.append({"page": item["document"], "reader": reader, "what": _line(item["what"])})
    return out


# --- both readings ----------------------------------------------------------------


def compare(cve: str, given: list[dict[str, Any]], readings: list[Got], *, made_at: str, unread: list[dict[str, str]] = (),
            rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """claims.json before any question is answered. given holds the pages in the order of their numbers."""
    given = pages.kept(given)
    records, rejected, said, choices, instructions = [], [], [], {}, []
    for got in readings:
        reader, status = got.packet.label, got.answer.status
        if status == "ok":
            problems = contracts.reading_problems(got.answer.output or {})
            if problems:
                status = "rejected"
                rejected.append({"reader": reader, "statement": "The whole reading.", "why": _line("; ".join(problems))})
        records.append(_record(got, reader, status))
        if status != "ok":
            continue
        choices[reader] = got.answer.output["shape"]  # type: ignore[index]
        instructions += _instructions(got, reader, given)
        mine: list[_Said] = []
        scope = _Scope.of([c for c in got.answer.output["claims"] if c["kind"] in ("affected_range", "fixed_version")])  # type: ignore[index]
        for new in _claims_of(got, reader, given, rejected):
            old = next((s for s in mine if same(s.claim, new.claim, scope)), None)
            if old:
                _merge(old, new)
            else:
                mine.append(new)
        said.append(mine)
    for number, document in enumerate(given, start=1):
        for _, why in pages.orders(document["text"]):
            instructions.append({"page": number, "reader": "code", "what": _line(f"A passage of this page {why}.")})
    both = _pair(said)
    _number(both)
    document = {
        "schema_version": "1.0", "cve": cve, "made_at": made_at, "evidence": pages.described(given, unread), "readings": records,
        "claims": [], "differences": [], "rejected": rejected[:400], "rows_check": [], "instructions_found": instructions[:64],
        "shape": _shape(choices, both),
    }
    doubts = _doubts([s.claim for s in both], given)
    if doubts:
        document["doubts"] = doubts
    _differences(document, both, choices)
    document["claims"] = [_claim_out(s) for s in both]
    if rows is not None:
        document["rows_check"] = check_rows(document["claims"], rows)
    return contracts.require("claims", document)


def _doubts(claims: list[dict[str, Any]], given: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the pages say against the settings, modules and roles of the claims, each sentence once."""
    out: list[dict[str, Any]] = []
    for claim in claims:
        if claim["kind"] in ("precondition", "safe_when", "mitigation", "default"):
            about = _short(claim["setting"] or claim["module"] or claim["role"])
            found = pages.other_defaults(claim, given) if claim["kind"] == "default" else pages.doubts(claim, given)
            out += [entry for doubt in found if (entry := {"about": about, **doubt}) not in out]
    return out[:32]


def _pair(said: list[list[_Said]]) -> list[_Said]:
    if not said:
        return []
    out = said[0]
    scope = _Scope.of([s.claim for mine in said for s in mine])
    for others in said[1:]:
        for new in others:
            old = next((s for s in out if same(s.claim, new.claim, scope)), None)
            if old:
                _merge(old, new)
                old.state = "agreed"
            else:
                out.append(new)
    return out


def _number(both: list[_Said]) -> None:
    both.sort(key=lambda s: KINDS.index(s.claim["kind"]))  # stable: the first reader's come first
    del both[200:]
    for number, entry in enumerate(both, start=1):
        entry.id = f"c{number:02d}"


def _claim_out(entry: _Said) -> dict[str, Any]:
    claim = entry.claim
    versions = _versions(claim)
    return {
        "id": entry.id, "kind": claim["kind"], "statement": _line(claim["statement"]),
        "about": {name: _short(claim[name]) for name in ("program", "package", "module", "role", "service", "platform")},
        "setting": _short(claim["setting"]), "place": _short(claim["place"], 300), "test": claim["test"],
        "values": [v[:500] for v in claim["values"] if v][:64],
        "group": {"name": claim["group"], "joined": claim["joined"]} if claim["group"] and claim["group"] in "abcdefghijklmnopqrstuvwxyz" else None,
        "versions": dict(zip(("from", "before", "through"), versions)) if any(versions) else None,
        "completeness": claim["completeness"], "basis": claim["basis"], "sources": entry.sources[:16], "readers": entry.readers, "state": entry.state,
    }


def _short(text: str | None, limit: int = 200) -> str | None:
    return (normalize_ws(text)[:limit] or None) if text else None


def as_said(claim: dict[str, Any]) -> dict[str, Any]:
    """A claim of claims.json in the form in which a reader gives it, so that both can be compared."""
    versions = claim["versions"] or {}
    return {
        **claim["about"], "kind": claim["kind"], "statement": claim["statement"], "document": claim["sources"][0]["page"], "quote": claim["sources"][0]["quote"],
        "basis": claim["basis"], "completeness": claim["completeness"], "setting": claim["setting"], "place": claim["place"], "test": claim["test"],
        "values": claim["values"], "group": (claim["group"] or {}).get("name"), "joined": (claim["group"] or {}).get("joined"),
        "from_version": versions.get("from"), "before_version": versions.get("before"), "through_version": versions.get("through"),
    }


# --- the shape --------------------------------------------------------------------


def _conditions(both: list[_Said]) -> list[_Said]:
    return [s for s in both if s.claim["kind"] == "precondition"]


def by_claims(both: list[_Said], choices: list[str]) -> str:
    """The shape that fits the conditions that somebody named, when the readers chose different ones."""
    wanted = [c for c in choices if c not in (library.FALLBACK, "outside-answer")]
    if not wanted or not _conditions(both):
        return library.FALLBACK
    if len(set(wanted)) == 1:
        return wanted[0]
    keys = {_bare(s.claim) for s in _conditions(both)} - {None}
    if len(keys) > 1 and "setting-combination" in wanted:
        return "setting-combination"
    if len(keys) == 1:
        for name in ("server-setting", "file-setting", "fix-by-setting"):
            if name in wanted:
                return name
    return wanted[0]


def _shape(choices: dict[str, str], both: list[_Said]) -> dict[str, str]:
    chosen = set(choices.values())
    if not chosen:
        return {"chosen": library.FALLBACK, "by": "code", "reason": "No reader gave an answer, so only the version is left."}
    if len(choices) > 1 and len(chosen) == 1:
        return {"chosen": chosen.pop(), "by": "agreed", "reason": "Both readers chose it."}
    out = by_claims(both, list(choices.values()))
    said = ", ".join(f"{reader}: {shape}" for reader, shape in sorted(choices.items()))
    return {"chosen": out, "by": "code", "reason": f"The readers chose different ones ({said}). This one holds the conditions that were named."}


# --- differences ------------------------------------------------------------------


def _slots_from(shape_id: str) -> dict[str, list[str]]:
    """Kind of claim to the slots that cannot stay empty and are filled from it. What code fills from rows is not among them."""
    out: dict[str, list[str]] = {}
    for slot in library.shape(shape_id)["form"]:
        if slot["type"] in ("carriers", "file") or not (slot["required"] or slot.get("one_of")):
            continue
        for source in slot["from"]:
            kind = source.split(".", 1)[0]
            if slot["slot"] not in out.setdefault(kind, []):
                out[kind].append(slot["slot"])
    if library.shape(shape_id)["not_exposed"]["allowed"]:
        out.setdefault("safe_when", []).append("complete_statement")
    return out


def _differences(document: dict[str, Any], both: list[_Said], choices: dict[str, str]) -> None:
    slots = _slots_from(document["shape"]["chosen"])
    scope = _Scope.of([s.claim for s in both])
    groups: dict[tuple[Any, ...], list[_Said]] = {}
    for entry in both:
        groups.setdefault(subject(entry.claim), []).append(entry)
    keys = {_bare(s.claim) for s in _conditions(both)} - {None}
    out: list[dict[str, Any]] = []
    asked: dict[tuple[str, str | None], str] = {}

    def add(kind: str, field_name: str, members: list[_Said], matters: bool, *, ask: bool = True) -> None:
        question = None
        if matters:
            for entry in members:
                entry.state = "open"
            if ask:
                question = asked.setdefault((_ask(kind), _about(both, kind, members)), f"q{len(asked) + 1:02d}")
        out.append({"id": f"d{len(out) + 1:02d}", "field": field_name, "claims": [m.id for m in members][:8], "slots": slots.get(kind, []) if matters else [],
                    "matters": matters, "question": question, "settled_by": "nobody" if matters else "not_needed", "result": None})

    for key, members in groups.items():
        kind = key[0]
        single = [m for m in members if m.state == "one_reader"]
        agreed = [m for m in members if m.state == "agreed"]
        if kind in ("affected_range", "fixed_version"):
            if single and len(members) > 1 or (single and kind in slots):
                add(kind, "versions", members if len(members) > 1 else single, kind in slots)
        elif kind == "default":
            relevant = key[1] in keys and "default" in slots
            values = {content(m.claim, scope)[0] for m in members}
            if relevant and agreed and len(values) > 1 and _overlap(members, scope):
                # Both readers found both answers, or one found another one: the pages do not agree with each other.
                add(kind, "default", members, True, ask=bool(single))
            elif relevant and single and not agreed:
                add(kind, "default", members, True)
        elif kind == "precondition":
            if single and "precondition" in slots:
                add(kind, "precondition", members, True)
        elif kind == "safe_when" and "complete_statement" in slots.get("safe_when", []):
            covered = any(s.state == "agreed" and s.claim["completeness"] == "complete" and _bare(s.claim) == _bare(m.claim)
                          for m in single for s in both if s.claim["kind"] in ("safe_when", "precondition"))
            if any(m.claim["completeness"] == "complete" for m in single) and not covered:
                add(kind, "safe_when", single, True)
        elif kind == "flawed_part" and "modules" in slots.get(kind, []) and single and key[2] is not None:
            # A module that one reader left out would stay open while the check calls the machine safe.
            add(kind, "flawed_part", members, True)
        elif kind == "mitigation" and "mitigation" in slots and single and (key[1] is not None):
            add(kind, "mitigation", members, True)
    for entry in both:
        # The same value cannot open the flaw and close it.
        if entry.claim["kind"] == "safe_when" and entry.claim["setting"] and entry.claim["test"]:
            against = [s for s in _conditions(both) if _bare(s.claim) == _bare(entry.claim) and names.test(s.claim) == names.test(entry.claim)
                       and names.platform(s.claim["platform"]) == names.platform(entry.claim["platform"])]
            if against:
                add("precondition", "contradiction", [*against, entry], True, ask=False)
    if len(set(choices.values())) > 1 and not any(d["matters"] and d["field"] == "precondition" for d in out):
        add("precondition", "shape", _conditions(both)[:8] or both[:1], bool(_conditions(both)) and document["shape"]["chosen"] != library.FALLBACK)
    document["differences"] = [d for d in out if d["claims"]][:200]


def _overlap(members: list[_Said], scope: _Scope) -> bool:
    """Whether two claims with different values speak about the same versions and the same platform."""
    for number, one in enumerate(members):
        for other in members[number + 1:]:
            a, b = content(one.claim, scope), content(other.claim, scope)
            if a[0] != b[0] and _no_conflict(a[1], b[1]) and _bounds_meet(a[2], b[2]):
                return True
    return False


def _bounds_meet(one: tuple[str | None, ...], other: tuple[str | None, ...]) -> bool:
    """Two ranges that follow each other do not meet. Anything that is not clearly so counts as meeting."""
    for low, high in ((one, other), (other, one)):
        if high[0] is not None and (low[1] == high[0]):
            return False
        if high[0] is not None and low[2] is not None and _newer(high[0], low[2]):
            return False
    return True


def _newer(one: str, other: str) -> bool:
    """Whether one upstream version is above another, for numbers with dots only."""
    parts = [[int(p) if p.isdigit() else -1 for p in v.replace("p", ".").split(".")] for v in (one, other)]
    return -1 not in parts[0] + parts[1] and parts[0] > parts[1]


def _ask(kind: str) -> str:
    return {"default": ASK_DEFAULT, "safe_when": ASK_COMPLETE, "shape": ASK_CONDITION, "precondition": ASK_CONDITION}.get(kind, kind)


def _about(both: list[_Said], kind: str, members: list[_Said]) -> str | None:
    """A program and a setting that both readers name. Nothing that only one of them said, and no answer."""
    agreed = [s for s in both if s.state == "agreed" or len(s.readers) > 1]
    programs = {names.program(s.claim["program"]) for s in agreed} - {None}
    out = [programs.pop()] if len(programs) == 1 else []
    key = _bare(members[0].claim) if kind in ("default", "safe_when", "mitigation") else None
    readers = {reader for s in both if key and _bare(s.claim) == key for reader in s.readers}
    if key and len(readers) > 1:
        out.append(f"the setting {names.setting(members[0].claim['setting'])}")
    return ", ".join(out) or None  # type: ignore[arg-type]


# --- questions --------------------------------------------------------------------


def questions(claims: dict[str, Any], given: list[dict[str, Any]], *, model: str | None = None) -> list[Packet]:
    """A packet for each question that is still open, in the order of their ids."""
    both = [_Said(as_said(c), list(c["readers"]), c["sources"], c["state"], c["id"]) for c in claims["claims"]]
    by_id = {s.id: s for s in both}
    open_ones: dict[str, tuple[str, str | None]] = {}
    for difference in claims["differences"]:
        if difference["question"] and difference["settled_by"] == "nobody":
            members = [by_id[name] for name in difference["claims"]]
            kind = members[0].claim["kind"] if difference["field"] != "shape" else "precondition"
            text = _ask(kind)
            if text == kind:
                text = next(slot["ask"] for slot in library.shape(claims["shape"]["chosen"])["form"] if slot["slot"] == difference["slots"][0])
            open_ones[difference["question"]] = (text, _about(both, kind, members))
    more = {"model": model} if model else {}
    return [packets.question(claims["cve"], given, name, text, about=about, several=len(open_ones) > 1, **more)
            for name, (text, about) in sorted(open_ones.items())[:MAX_QUESTIONS]]


# --- answers ----------------------------------------------------------------------


def settle(claims: dict[str, Any], given: list[dict[str, Any]], answers: list[Got], decisions: list[dict[str, Any]] = ()) -> dict[str, Any]:
    """claims.json after the third readings and after a person. A difference that nobody could settle stays open.

    An answer settles a difference only when it says the same as one of the two
    readers. "Not stated" is an answer too: nothing is filled in then. Anything
    else waits for a person, whose decisions are {difference, result}.
    """
    out = copy.deepcopy(claims)
    given = pages.kept(given)
    by_id = {c["id"]: c for c in out["claims"]}
    scope = _Scope.of([as_said(c) for c in out["claims"]])
    for got in answers:
        question = got.packet.label
        waiting = [d for d in out["differences"] if d["question"] == question and d["settled_by"] == "nobody"]
        if not waiting:
            continue
        status = got.answer.status
        if status == "ok" and contracts.errors("answer", got.answer.output):
            status = "rejected"
        out["readings"].append(_record(got, "third", status) | {"shape": out["shape"]["chosen"]})
        if status != "ok":
            continue
        output = got.answer.output or {}
        out["instructions_found"] += _instructions(got, "third", given)
        heard = _claims_of(got, "third", given, out["rejected"])
        for difference in waiting:
            members = [by_id[name] for name in difference["claims"]]
            kinds = {m["kind"] for m in members}
            matched = [(m, h) for m in members for h in heard if same(as_said(m), h.claim, scope)]
            if output["found"] == "not_stated" or output["found"] == "stated" and not [h for h in heard if h.claim["kind"] in kinds]:
                difference |= {"settled_by": "third_reading", "result": None}
                for member in members:
                    member["state"] = "agreed" if {"a", "b"} <= set(member["readers"]) else "one_reader"
            elif output["found"] == "stated" and matched and _one_answer(members, [m["id"] for m, _ in matched], scope):
                for member, heard_one in matched:
                    _hear(member, heard_one)
                chosen = {m["id"] for m, _ in matched}
                for member in members:
                    if member["id"] not in chosen:
                        member["state"] = "one_reader"
                difference |= {"settled_by": "third_reading", "result": matched[0][0]["id"]}
    out["instructions_found"], out["rejected"], out["readings"] = out["instructions_found"][:64], out["rejected"][:400], out["readings"][:16]
    for decision in decisions:
        _decide(out, by_id, decision)
    _settle_shape(out)
    return contracts.require("claims", out)


def _one_answer(members: list[dict[str, Any]], chosen: list[str], scope: _Scope) -> bool:
    """Whether the claims that a third reading confirms can all be true at once."""
    picked = [_Said(as_said(m), [], []) for m in members if m["id"] in chosen]
    return not (picked and picked[0].claim["kind"] == "default" and _overlap(picked, scope))


def _hear(member: dict[str, Any], heard: _Said) -> None:
    member["readers"] = [*member["readers"], "third"] if "third" not in member["readers"] else member["readers"]
    known = {(s["page"], normalize_ws(s["quote"])) for s in member["sources"]}
    member["sources"] = (member["sources"] + [s for s in heard.sources if (s["page"], normalize_ws(s["quote"])) not in known])[:16]
    member["completeness"] = min(member["completeness"], heard.claim["completeness"], key=WEAKER.index)
    if heard.claim["basis"] == "model":
        member["basis"] = "model"
    member["state"] = "settled"


def _decide(out: dict[str, Any], by_id: dict[str, dict[str, Any]], decision: dict[str, Any]) -> None:
    difference = next((d for d in out["differences"] if d["id"] == decision["difference"]), None)
    if difference is None or not difference["matters"]:
        raise CompareError(f"there is no open difference {decision['difference']!r}")
    result = decision["result"]
    if result is not None and result not in difference["claims"]:
        raise CompareError(f"{result} is not one of the claims of {difference['id']}: {', '.join(difference['claims'])}")
    for name in difference["claims"]:
        by_id[name]["state"] = "one_reader"
    if result is not None:
        by_id[result]["readers"] = [*[r for r in by_id[result]["readers"] if r != "person"], "person"]
        by_id[result]["state"] = "settled"
    difference |= {"settled_by": "person", "result": result}


def _settle_shape(out: dict[str, Any]) -> None:
    """The shape after the answers. Without a condition that stands, the version decides."""
    if out["shape"]["by"] == "agreed" or out["shape"]["chosen"] == library.FALLBACK:
        return
    standing = [c for c in out["claims"] if c["kind"] in ("precondition", "mitigation") and c["state"] in ("agreed", "settled")]
    third = any("third" in c["readers"] for c in standing)
    if standing:
        out["shape"] |= {"by": "third_reading" if third else out["shape"]["by"], "reason": out["shape"]["reason"]}
    elif not any(c["state"] == "open" for c in out["claims"]):
        out["shape"] = {"chosen": library.FALLBACK, "by": "code", "reason": "No condition stands after the third reading, so only the version is left."}


def open_differences(claims: dict[str, Any]) -> list[dict[str, Any]]:
    return [d for d in claims["differences"] if d["matters"] and d["settled_by"] == "nobody"]


# --- claims and rows ---------------------------------------------------------------


def check_rows(claims: list[dict[str, Any]], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each fixed version of the claims next to the rows. The rows decide, and a contradiction goes to a person."""
    out = []
    for claim in claims:
        if claim["kind"] != "fixed_version" or not claim["versions"]:
            continue
        version = claim["versions"]["from"] or claim["versions"]["before"]
        if version:
            out.append({"claim": claim["id"], **_against(version, names.platform(claim["about"]["platform"]), rows)})
    return out[:200]


def upstream(version: str) -> str:
    """The part of a package version that the project gave it."""
    out = version.split(":", 1)[-1]
    out = out.rsplit("-", 1)[0] if "-" in out else out
    return out.replace("_p", "p").split("+dfsg")[0].split("+ds")[0]


def _numbers(version: str) -> list[int] | None:
    parts = version.lower().replace("p", ".").replace("-", ".").split(".")
    return [int(p) for p in parts] if all(p.isdigit() for p in parts) else None


def _against(version: str, platform: str | None, rows: list[dict[str, Any]]) -> dict[str, Any]:
    fixed = [r for r in rows if r["status"] == "fixed" and r["fixed"] and not is_second(r)]
    if platform:
        distro, _, release = platform.partition("-")
        mine = [r for r in fixed if r["distro"] == distro and (not release or r["release"] == release or r["release"].split(".")[0] == release)]
        if not mine or "-" not in version and not any(r["fixed"] == version for r in mine):
            return {"rows": [r["id"] for r in mine][:64], "agrees": "cannot_tell", "note": "No row has a version that can be compared with this one."}
        good = [r["id"] for r in mine if r["fixed"].split(":", 1)[-1] == version.split(":", 1)[-1]]
        if good:
            return {"rows": good[:64], "agrees": "yes", "note": "The row has the version that the page names."}
        return {"rows": [r["id"] for r in mine][:64], "agrees": "no", "note": _line(f"The page names {version}, the rows of this platform name {', '.join(sorted({r['fixed'] for r in mine})[:4])}.")}
    products = [r for r in fixed if r["ecosystem"] == "product"]
    if products:
        good = [r["id"] for r in products if r["fixed"] == version]
        if good:
            return {"rows": good[:64], "agrees": "yes", "note": "The row for the project has this version."}
        return {"rows": [r["id"] for r in products][:64], "agrees": "no", "note": _line(f"The page names {version}, the rows for the project name {', '.join(sorted({r['fixed'] for r in products})[:4])}.")}
    wanted = _numbers(version)
    below, unclear = [], []
    for row in fixed:
        have = _numbers(upstream(row["fixed"]))
        if wanted is None or have is None:
            unclear.append(row["id"])
        elif have < wanted or have[: len(wanted)] == wanted:
            below.append(row["id"])
        else:
            unclear.append(row["id"])
    if below and not unclear:
        return {"rows": below[:64], "agrees": "yes", "note": "Every row ends at this version or below it with a repaired build of the release."}
    if unclear and wanted is not None:
        return {"rows": unclear[:64], "agrees": "cannot_tell", "note": _line(f"These rows end above {version}. A project can repair several branches.")}
    return {"rows": [r["id"] for r in fixed][:64], "agrees": "cannot_tell", "note": "The versions cannot be compared."}
