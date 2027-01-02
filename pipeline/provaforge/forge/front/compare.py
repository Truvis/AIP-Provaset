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
import re
from dataclasses import dataclass, field
from typing import Any

from ... import versions
from ...util import PipelineError, normalize_ws
from .. import contracts, library, packets, upstream
from ..packets import Answer, Packet
from . import names, pages, steering
from .other_builds import is_second

KINDS = ("affected_range", "fixed_version", "flawed_part", "precondition", "default", "safe_when", "how_to_see", "place", "mitigation", "reach")
WEAKER = ("example", "unclear", "complete")  # the weakest first
MAX_QUESTIONS = 8

ASK_DEFAULT = "What holds on a machine where nobody has written this setting, and in which versions is that so? Give one claim of kind default for each different answer."
ASK_COMPLETE = "Which machines do the documents call not affected or not vulnerable, and does the passage cover every machine or only some?"
ASK_JOINED = ("Which conditions have to hold at the same time for the flaw to be open, and of which is any one enough? Give each condition as a claim of kind "
              "precondition, with one letter in group for the conditions of one list and joined for how they belong together.")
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
    lists: list[dict[str, str]] = field(default_factory=list)  # {reader, name, joined}: the lists of conditions in which a reader put it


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


def _test(claim: dict[str, Any]) -> tuple[str | None, tuple[str, ...]]:
    """What a condition tests. "The module has to be loaded" is the same with is_on and without a test, as long as it names nothing else."""
    op, given = names.test(claim)
    return (None, ()) if not claim["setting"] and claim["module"] and not given and op in ("is_on", "is_set") else (op, given)


def content(claim: dict[str, Any], scope: _Scope) -> tuple[Any, ...]:
    """What it says of its subject."""
    kind, platform = claim["kind"], names.platform(claim["platform"])
    if kind in ("affected_range", "fixed_version"):
        return (_versions(claim),)
    if kind in ("precondition", "safe_when"):
        # How it belongs to other conditions is no part of what it says: the readers draw their lists differently (joined).
        return _test(claim), claim.get("context"), platform, scope.limits(claim)
    if kind == "mitigation":
        return (names.test(claim),)  # advice of one distribution and the same advice of the project are one
    if kind == "default":
        said = claim["values"] or [w for w in ({"is_on": "on", "is_off": "off"}.get(claim["test"] or ""),) if w]
        return tuple(sorted({names.value(v) for v in said})), platform, scope.limits(claim)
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
    into.lists += [entry for entry in other.lists if entry not in into.lists]
    seen = {(s["page"], normalize_ws(s["quote"])) for s in into.sources}
    into.sources += [s for s in other.sources if (s["page"], normalize_ws(s["quote"])) not in seen]
    claim = into.claim
    claim["completeness"] = min(claim["completeness"], other.claim["completeness"], key=WEAKER.index)
    if other.claim["basis"] == "model":
        claim["basis"] = "model"
    for name in ("program", "package", "module", "role", "service", "place"):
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
        "reader": reader, "order": list(got.packet.order), "rules_version": (got.answer.older or {}).get("rules_version") or got.packet.rules_version,
        "packet_sha256": (got.answer.older or {}).get("key") or got.packet.key(),
        "way": got.way, "model": got.answer.model or "unknown", "shape": output.get("shape") or "package-only", "status": status,
    }


def _claims_of(got: Got, reader: str, given: list[dict[str, Any]], rejected: list[dict[str, Any]], kinds: set[str] | None = None) -> list[_Said]:
    """The claims that stand, each with its quote at its page. The others go to the list of rejected ones with the reason."""
    out = []
    for claim in (got.answer.output or {})["claims"]:
        why = contracts.claim_problem(claim, given) or pages.value_problem(claim, given) or pages.quote_is_bad(claim, given, got.packet.cve)
        if why:
            # A condition that was thrown away is still one that a reader named. When both did, the form says that the check does not read it.
            rejected.append({"reader": reader, "statement": _line(claim["statement"]), "why": _line(why)} | ({"condition": _line(claim["setting"] or "")} if claim["kind"] == "precondition" else {}))
            continue
        if kinds is not None and claim["kind"] not in kinds:
            continue
        claim = copy.deepcopy(claim)
        claim["completeness"] = pages.weakened(claim, given)
        if pages.concluded(claim):
            claim["basis"] = "model"
        source = {"page": claim["document"], "quote": claim["quote"]}
        name = names.letter(claim["group"])
        out.append(_Said(claim, [reader], [source], lists=[{"reader": reader, "name": name, "joined": claim["joined"]}] if name and claim["joined"] else []))
    return out


def _instructions(got: Got, reader: str, given: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What a reader took for an order, with what code makes of the sentence. Advice to administrators costs a page nothing."""
    out = []
    for item in (got.answer.output or {}).get("instructions_found", []):
        if 1 <= item["document"] <= len(given):
            sentence = normalize_ws(item.get("sentence") or "")[:600]
            out.append({"page": item["document"], "reader": reader, "what": _line(item["what"]), **({"sentence": sentence} if sentence else {}), "judged": steering.judged(item, given[item["document"] - 1])})
    return out


# --- more claims than can be used ---------------------------------------------------

# What a check is made from, and what the rows are compared with, is never cut.
_NEVER_CUT = ("precondition", "default", "safe_when", "mitigation", "flawed_part", "place")
_SYSTEMS = ("debian", "ubuntu", "rhel", "alpine", "suse", "amazon", "almalinux", "rocky", "azure", "oracle")  # when no row says which ones count


def _goes(claim: dict[str, Any], rows: list[dict[str, Any]] | None) -> int:
    """How early a claim is left out when there are too many: 0 never, 3 first."""
    if claim["kind"] in _NEVER_CUT:
        return 0
    if claim["kind"] in ("how_to_see", "reach"):
        return 0 if claim["setting"] else 2
    platform = names.platform(claim["platform"])
    if platform is None:
        return 0
    distros = {str(r["distro"]) for r in rows or [] if r["distro"]} or set(_SYSTEMS)
    if not any(platform.startswith(d.split("_")[0]) for d in distros):
        return 3
    releases = {str(r["release"]).split(".")[0] for r in rows or [] if r["distro"] and platform.startswith(str(r["distro"]))}
    release = platform.partition("-")[2].split(".")[0]
    return 1 if releases and release and release not in releases else 0


def _cut(mine: list[_Said], rows: list[dict[str, Any]] | None) -> tuple[list[_Said], list[_Said]]:
    """(the different claims of one reading that are used, those that are left out). More than the limit stay when none of them may go."""
    gone: list[_Said] = []
    for word in (3, 2, 1):
        for entry in reversed([s for s in mine if _goes(s.claim, rows) == word]):
            if len(mine) - len(gone) <= contracts.MAX_CLAIMS:
                break
            gone.append(entry)
    return [s for s in mine if s not in gone], gone[::-1]


def _different(claims: list[_Said]) -> list[_Said]:
    """The claims of one reader, each thing said once with all its quotes."""
    scope, mine = _Scope.of([s.claim for s in claims if s.claim["kind"] in ("affected_range", "fixed_version")]), []
    for new in claims:
        old = next((s for s in mine if same(s.claim, new.claim, scope)), None)
        if old:
            _merge(old, new)
        else:
            mine.append(new)
    return mine


def too_many(output: dict[str, Any], rows: list[dict[str, Any]] | None = None) -> str | None:
    """Why a reading has to be given again: more claims about conditions and about our systems than can be used. Nothing of these is left out
    by code, because a condition would be gone without a word."""
    mine, _ = _cut(_different([_Said(copy.deepcopy(c), ["a"], [{"page": c["document"], "quote": c["quote"]}]) for c in output["claims"]]), rows)
    if len(mine) <= contracts.MAX_CLAIMS:
        return None
    return f"it has {len(mine)} different claims, and {contracts.MAX_CLAIMS} can be used. None of them may be left out by code"


# --- both readings ----------------------------------------------------------------


def compare(cve: str, given: list[dict[str, Any]], readings: list[Got], *, made_at: str, unread: list[dict[str, str]] = (),
            rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """claims.json before any question is answered. given holds the pages in the order of their numbers."""
    given = pages.kept(given)
    records, rejected, said, choices, instructions, left_out = [], [], [], {}, [], []
    for got in readings:
        reader, status = got.packet.label, got.answer.status
        if status == "ok":
            problems = contracts.reading_problems(got.answer.output or {})
            if not problems and (why := too_many(got.answer.output or {}, rows)):
                problems = [why]
            if problems:
                status = "rejected"
                rejected.append({"reader": reader, "statement": "The whole reading.", "why": _line("; ".join(problems))})
        records.append(_record(got, reader, status))
        if status != "ok":
            continue
        choices[reader] = got.answer.output["shape"]  # type: ignore[index]
        instructions += _instructions(got, reader, given)
        everything = _different(_claims_of(got, reader, given, rejected))
        mine, gone = _cut(everything, rows)
        if gone:
            lines = [_line(f"{s.claim['kind'].replace('_', ' ')}{', ' + s.claim['platform'] if s.claim['platform'] else ''}: {s.claim['statement']}") for s in gone]
            left_out.append({"reader": reader, "given": len(everything), "kept": len(mine), "what": lines if len(lines) <= 64 else [*lines[:63], f"and {len(lines) - 63} more of these kinds"]})
        said.append(mine)
    for number, document in enumerate(given, start=1):
        for _, why in pages.orders(document["text"]):
            instructions.append({"page": number, "reader": "code", "what": _line(f"A passage of this page {why}."), "judged": steering.ORDER})
    both = _pair(said)
    _number(both)
    document = {
        "schema_version": "1.0", "cve": cve, "made_at": made_at, "evidence": pages.described(given, unread), "readings": records,
        "claims": [], "differences": [], "rejected": rejected[:400], "rows_check": [], "instructions_found": _orders_first(instructions),
        "shape": _shape(choices, both),
    }
    if left_out:
        document["left_out"] = left_out
    doubts = _doubts([s.claim for s in both], given)
    if doubts:
        document["doubts"] = doubts
    _differences(document, both, choices)
    document["claims"] = [_claim_out(s) for s in both]
    _joined_difference(document)
    _groups(document["claims"])
    left_open = [{"reader": got.packet.label, "text": _line(got.answer.output["missing"])} for got in readings  # type: ignore[index]
                 if got.answer.status == "ok" and (got.answer.output or {}).get("missing", "").strip()]
    if left_open:
        document["missing"] = left_open
    if rows is not None:
        document["rows_check"] = check_rows(document["claims"], rows)
    return contracts.require("claims", document)


def _orders_first(instructions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """At most as many as the document holds. Advice goes first when there are more: an order that is left out would give its page back."""
    return sorted(instructions, key=lambda one: one["judged"] == steering.ADVICE)[:64]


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
    both.sort(key=lambda s: KINDS.index(s.claim["kind"]))  # stable: the first reader's come first. Two readings at their limit fit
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
        **{name: claim[name] for name in ("argument", "context") if claim.get(name) is not None},
        "group": None, **({"lists": entry.lists[:16]} if entry.lists else {}),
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
        "values": claim["values"], "argument": claim.get("argument"), "context": claim.get("context"), "group": None, "joined": None,
        "from_version": versions.get("from"), "before_version": versions.get("before"), "through_version": versions.get("through"),
    }


# --- how conditions belong together ------------------------------------------------


def _by_reader(claim: dict[str, Any], reader: str) -> dict[str, str]:
    return {entry["name"]: entry["joined"] for entry in claim.get("lists", []) if entry["reader"] == reader}


def _said_joined(claims: list[dict[str, Any]], one: dict[str, Any], other: dict[str, Any], reader: str) -> str | None:
    """What one reader says about two claims: "all" (both have to hold), "any" (one is enough) or nothing.

    A list can be an entry of another one: with X in "A" (all) and Y and Z in
    "A.1" (any) the flaw needs X, and Y or Z. A list "all" with one entry only
    points at the conditions beside it, because there is nothing else that
    could have to hold as well.
    """
    a, b = _by_reader(one, reader), _by_reader(other, reader)
    words = {a[name] for name in a.keys() & b.keys()}
    if not words:
        for x in a:
            for y in b:
                shared = _outer(x, y)
                words |= {entry["joined"] for claim in claims for entry in claim.get("lists", []) if shared and entry["reader"] == reader and entry["name"] == shared}
    if not words:
        for mine, claim in ((a, one), (b, other)):
            for name, word in mine.items():
                if word == "all" and not any(name in _by_reader(c, reader) for c in claims if c["kind"] == claim["kind"] and c["id"] != claim["id"]):
                    words.add("all")
    return words.pop() if len(words) == 1 else None


def _outer(one: str, other: str) -> str | None:
    """The list that holds both: "a" for "a" and "a.1", and for "a.1" and "a.2"."""
    x, y = one.split("."), other.split(".")
    shared = []
    for p, q in zip(x, y):
        if p != q:
            break
        shared.append(p)
    return ".".join(shared) or None


def joined(claims: list[dict[str, Any]], one: dict[str, Any], other: dict[str, Any]) -> tuple[str | None, bool]:
    """(all, any or None, whether two readers say it and nobody says the opposite without being outvoted by a third reading)."""
    votes = [word for reader in ("a", "b", "third") if reader in one["readers"] and reader in other["readers"] and (word := _said_joined(claims, one, other, reader))]
    if not votes:
        return None, False
    word = max(sorted(set(votes)), key=votes.count)
    if len(set(votes)) > 1 and votes.count(word) < 2:
        return None, False
    return word, votes.count(word) > 1


def _joined_difference(document: dict[str, Any]) -> None:
    """A question about conditions that both readers have and do not join in the same way.

    It matters. A form that does not know it asks for all of them, says "only if" about a machine on which one
    of them would have been enough, and names a condition that is not true (fill._clauses).
    """
    slots = {slot["slot"] for slot in library.shape(document["shape"]["chosen"])["form"]}
    if not slots & {"clauses", "section"}:
        return
    members = [c for c in document["claims"] if c["kind"] == "precondition" and c["state"] == "agreed" and c["setting"]]
    keys = {names.bare(names.setting(c["setting"]) or "") for c in members}
    if len(keys) < 2 or _all_sure(document["claims"], members):
        return
    known = [int(d["question"][1:]) for d in document["differences"] if d["question"]]
    document["differences"].append({
        "id": f"d{len(document['differences']) + 1:02d}", "field": "joined", "claims": [m["id"] for m in members][:8], "slots": sorted(slots & {"clauses"}), "matters": True,
        "question": f"q{max(known, default=0) + 1:02d}", "settled_by": "nobody", "result": None})


def _all_sure(claims: list[dict[str, Any]], members: list[dict[str, Any]]) -> bool:
    return all(joined(claims, one, other)[1] for n, one in enumerate(members) for other in members[n + 1:]
               if names.bare(names.setting(one["setting"]) or "") != names.bare(names.setting(other["setting"]) or ""))


def _groups(claims: list[dict[str, Any]]) -> None:
    """The lists on which two readings agree, each with a letter of its own. For the person who reads: code asks joined()."""
    for claim in claims:
        claim["group"] = None
    letters = iter("abcdefghijklmnopqrstuvwxyz")
    for word in ("any", "all"):
        for claim in claims:
            mine = [c for c in claims if c is not claim and c["group"] is None and c["kind"] == claim["kind"] and joined(claims, claim, c) == (word, True)]
            if claim["group"] is None and mine and (name := next(letters, None)):
                for entry in [claim, *mine]:
                    entry["group"] = {"name": name, "joined": word}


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
            kind, field_name = source.split(".", 1)
            if slot["type"] == "program" and field_name == "program" and shape_id not in ("service-used", "listening-service"):
                continue  # which program it is follows from every claim. A condition of one reader changes nothing about it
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
            known = {content(m.claim, scope)[0] for m in agreed}
            # A vaguer sentence of one reader that gives the value of an agreed one adds nothing.
            members = [m for m in members if m in agreed or content(m.claim, scope)[0] not in known or any(content(m.claim, scope)[2])]
            single = [m for m in single if m in members]
            values = {content(m.claim, scope)[0] for m in members}
            if relevant and agreed and len(values) > 1 and _overlap(members, scope):
                # Both readers found both answers, or one found another one: the pages do not agree with each other.
                add(kind, "default", members, True, ask=bool(single))
            elif relevant and single and not agreed:
                add(kind, "default", members, True)
        elif kind == "precondition":
            if single and "precondition" in slots:
                add(kind, "precondition", members, not _says_no_more(members, both))
            for member in agreed if "precondition" in slots and not single else []:
                # Two readers can turn the same sentence round. The words near the setting then speak against the claim of both.
                if member.claim["setting"] and all(pages.turned_round(source["quote"], [names.bare(names.setting(member.claim["setting"]) or "")], names.test(member.claim)[0] or "") for source in member.sources):
                    add(kind, "direction", [member], True)
        elif kind == "safe_when" and "complete_statement" in slots.get("safe_when", []):
            covered = any(s.state == "agreed" and s.claim["completeness"] == "complete" and _bare(s.claim) == _bare(m.claim)
                          for m in single for s in both if s.claim["kind"] in ("safe_when", "precondition"))
            if any(m.claim["completeness"] == "complete" for m in single) and not covered:
                add(kind, "safe_when", single, True)
        elif kind == "flawed_part" and "modules" in slots.get(kind, []) and single and key[2] is not None:
            # A module that one reader left out would stay open while the check calls the machine safe.
            add(kind, "flawed_part", members, True)
        elif kind == "mitigation" and "mitigation" in slots and key[1] is not None:
            alone = [m for m in single if not any(entry["joined"] == "all" for entry in m.lists)]  # one that needs a second setting closes nothing alone
            if alone and not agreed:
                add(kind, "mitigation", alone, True)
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


def _says_no_more(members: list[_Said], both: list[_Said]) -> bool:
    """Whether a condition that names no setting only repeats which module has the flaw ("installations that use the module
    vfs_fruit"), while both readers name the settings that bring that module into use."""
    flawed = {names.module(s.claim["module"]) for s in both if s.claim["kind"] == "flawed_part" and s.state == "agreed"} - {None}
    held = {names.module(s.claim["module"]) for s in _conditions(both) if s.claim["setting"] and s.state == "agreed"}
    return all(not m.claim["setting"] and not m.claim["role"] and not m.claim["service"] and _test(m.claim)[0] is None and not m.claim["values"]
               and names.module(m.claim["module"]) in flawed & held for m in members)


def _overlap(members: list[_Said], scope: _Scope) -> bool:
    """Whether two claims with different values speak about the same versions and the same platform."""
    for number, one in enumerate(members):
        for other in members[number + 1:]:
            a, b = content(one.claim, scope), content(other.claim, scope)
            # Bounds as the claims write them count as well: 3.9 can be the version with the fix and the one with another default.
            if a[0] != b[0] and _no_conflict(a[1], b[1]) and _bounds_meet(a[2], b[2]) and _bounds_meet(_versions(one.claim), _versions(other.claim)):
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
    both = [_Said(as_said(c), list(c["readers"]), c["sources"], c["state"], c["id"], list(c.get("lists", []))) for c in claims["claims"]]
    by_id = {s.id: s for s in both}
    open_ones: dict[str, tuple[str, str | None]] = {}
    for difference in claims["differences"]:
        if difference["question"] and difference["settled_by"] == "nobody":
            members = [by_id[name] for name in difference["claims"]]
            kind = members[0].claim["kind"] if difference["field"] != "shape" else "precondition"
            text = ASK_JOINED if difference["field"] == "joined" else _ask(kind)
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
            if difference["field"] == "joined":
                for member, heard_one in matched:
                    member["readers"] = [*member["readers"], *(["third"] if "third" not in member["readers"] else [])]
                    member["lists"] = [*member.get("lists", []), *heard_one.lists][:16]
                # "The pages do not say it" is an answer too. The form then has an entry under not_read, which keeps the check back.
                if output["found"] == "not_stated" or _all_sure(out["claims"], members):
                    difference["settled_by"] = "third_reading"
                continue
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
    out["instructions_found"], out["rejected"], out["readings"] = _orders_first(out["instructions_found"]), out["rejected"][:400], out["readings"][:16]
    for decision in decisions:
        _decide(out, by_id, decision)
    _settle_shape(out)
    _groups(out["claims"])
    return contracts.require("claims", out)


def _one_answer(members: list[dict[str, Any]], chosen: list[str], scope: _Scope) -> bool:
    """Whether the claims that a third reading confirms can all be true at once."""
    picked = [_Said(as_said(m), [], []) for m in members if m["id"] in chosen]
    return not (picked and picked[0].claim["kind"] == "default" and _overlap(picked, scope))


def _hear(member: dict[str, Any], heard: _Said) -> None:
    member["readers"] = [*member["readers"], "third"] if "third" not in member["readers"] else member["readers"]
    known = {(s["page"], normalize_ws(s["quote"])) for s in member["sources"]}
    member["sources"] = (member["sources"] + [s for s in heard.sources if (s["page"], normalize_ws(s["quote"])) not in known])[:16]
    if heard.lists:
        member["lists"] = [*member.get("lists", []), *heard.lists][:16]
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
    if difference["field"] == "joined":  # the conditions stand, and only how they belong together was open
        difference |= {"settled_by": "person", "result": None}
        return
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


def optional(claims: dict[str, Any]) -> set[str]:
    """Questions that no slot depends on. A form can be filled before they are answered."""
    asked = [d for d in claims["differences"] if d["question"]]
    return {d["question"] for d in asked} - {d["question"] for d in asked if d["matters"]}


def open_differences(claims: dict[str, Any]) -> list[dict[str, Any]]:
    return [d for d in claims["differences"] if d["matters"] and d["settled_by"] == "nobody"]


# --- claims and rows ---------------------------------------------------------------


def check_rows(claims: list[dict[str, Any]], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each fixed version of the claims next to the rows. The rows decide, and a contradiction goes to a person.

    A contradiction is a row that ends before the version that a page calls the
    first one with the fix: it calls builds without the fix clean. A row that
    ends later is on the careful side, and a later update is mostly the reason.
    A page that speaks of another package, flavour or release says nothing
    about a row.
    """
    out = []
    for claim in claims:
        if claim["kind"] != "fixed_version" or not claim["versions"]:
            continue
        version = claim["versions"]["from"] or claim["versions"]["before"]
        if version:
            out.append({"claim": claim["id"], **_against(version, claim["about"], rows)})
    return out[:200]


def _numbers(version: str) -> list[int] | None:
    parts = version.lower().replace("p", ".").replace("-", ".").split(".")
    return [int(p) for p in parts] if all(p.isdigit() for p in parts) else None


def _said(rows: list[dict[str, Any]], agrees: str, note: str) -> dict[str, Any]:
    return {"rows": [r["id"] for r in rows][:64], "agrees": agrees, "note": _line(note)}


_MARK = re.compile(r"(?:[+~]deb([0-9]+)u|ubuntu[0-9.]*[~.]((?:1[4-9]|2[0-9])\.(?:04|10))\b|[.]el([0-9]+))")


def _release_of(version: str) -> str | None:
    """The release that a build names itself: 8 for +deb8u6, 24.04 for ubuntu1~24.04.1, 9 for .el9_1."""
    found = _MARK.search(version)
    return next((g for g in found.groups() if g), None) if found else None


def _same_package(row: dict[str, Any], about: dict[str, Any], version: str) -> bool:
    """Whether a page and a row speak of one package. Without a name in the claim the numbers have to look like the same software."""
    package, name = names.plain(about["package"]), row["package"].lower()
    if library.is_kernel(row["ecosystem"], row["package"]):
        # Each flavour of a kernel has numbers of its own, and pages call many of them "linux".
        return package == name and _first(version, 2) == _first(row["fixed"], 2)
    if package:
        mine = {name, *(b.lower() for b in row.get("binaries") or [])}
        family = package in mine or name.startswith(f"{package}-") or upstream.of_source([package], name) == [package] and name in package
        if not family and names.program(package) != names.program(name):
            return False
    return _first(version, 1) == _first(row["fixed"], 1)


def _first(version: str, count: int) -> tuple[str, ...]:
    """Epoch and first numbers: 5:6.0.16 and 5.1.5 are not the same software."""
    epoch, colon, rest = version.rpartition(":")
    return (epoch if colon and epoch != "0" else "", *re.findall(r"[0-9]+", rest)[:count])


def _against(version: str, about: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    platform = names.platform(about["platform"])
    fixed = [r for r in rows if r["status"] == "fixed" and r["fixed"] and not is_second(r)]
    if platform:
        distro, _, release = platform.partition("-")
        own = _release_of(version)
        if own and (not release or release.split(".")[0] != own.split(".")[0]):
            release = own if not release else release
        mine = [r for r in fixed if r["distro"] == distro and (r["release"] == release or r["release"].split(".")[0] == release)] if release else []
        near = [r for r in mine if _same_package(r, about, version)]
        if not release:
            return _said([], "cannot_tell", "Neither the claim nor its version names the release, so no row can be put next to it.")
        if not near or "-" not in version and not any(r["fixed"] == version for r in near):
            return _said(near, "cannot_tell", "No row for this package on this release has a version that can be compared with this one.")
        good = [r for r in near if r["fixed"].split(":", 1)[-1] == version.split(":", 1)[-1] or re.findall(r"[0-9]+|[a-z]+", r["fixed"]) == re.findall(r"[0-9]+|[a-z]+", version)]
        if good:
            return _said(good, "yes", "The row has the version that the page names.")
        lower = [r for r in near if _ends_before(r, version)]
        ends = ", ".join(sorted({r["fixed"] for r in near})[:4])
        if lower and len(lower) == len(near):
            return _said(near, "no", f"The page names {version} as the first version with the fix, and the rows of this release end before it: {ends}.")
        return _said(near, "cannot_tell", f"The row ends later than the page says: {ends} and not {version}. That is the careful side. A later update or an outdated page can be the reason.")
    if not upstream.is_project_version(version):
        return _said([], "cannot_tell", "This is a build of a distribution, and the claim does not say of which one.")
    products = [r for r in fixed if r["ecosystem"] == "product"]
    if products:
        good = [r for r in products if r["fixed"] == version]
        if good:
            return _said(good, "yes", "The row for the project has this version.")
        branch = [r for r in products if (_numbers(r["fixed"]) or [None])[:2] == (_numbers(version) or [0])[:2]]
        if branch and all(_newer(version, r["fixed"]) for r in branch):
            return _said(branch, "no", f"The page names {version}, and the row for this branch of the project ends before it: {', '.join(sorted({r['fixed'] for r in branch})[:4])}.")
        return _said(products, "cannot_tell", f"The rows for the project name {', '.join(sorted({r['fixed'] for r in products})[:4])}. The page may speak of another branch.")
    wanted = _numbers(version)
    branch, others = [], []
    for row in fixed:
        have = _numbers(upstream.of_package(row["fixed"]))
        # A project repairs each of its branches, and a build of 3.6 says nothing about the fix of 7.0.
        (branch if wanted is not None and have is not None and have[:2] == wanted[:2] else others).append(row)
    if wanted is None or not branch:
        return _said(others, "cannot_tell", f"No row is of the branch of {version}. A project can repair several branches." if wanted is not None else "The versions cannot be compared.")
    above = [r for r in branch if (_numbers(upstream.of_package(r["fixed"])) or []) > wanted and (_numbers(upstream.of_package(r["fixed"])) or [])[: len(wanted)] != wanted]
    if above:
        return _said(above, "cannot_tell", f"These rows end above {version}. A later update can be the reason.")
    return _said(branch, "yes", "The rows of this branch end at this version or below it with a repaired build of the release.")


def _ends_before(row: dict[str, Any], version: str) -> bool:
    """Whether a row ends before a version. Pages leave out the epoch, so it is put back."""
    epoch, colon, _ = row["fixed"].partition(":")
    whole = version if ":" in version or not colon else f"{epoch}:{version}"
    try:
        return versions.compare(row["ecosystem"], row["fixed"], whole) < 0
    except versions.VersionError:
        return False
