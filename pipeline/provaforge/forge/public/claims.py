"""Two readings of public research into claims and ways to see the flaw. Nothing here asks a model.

A claim is thrown away when its quote is not in the text it names, when the
passage speaks to a reader or hides, when a value or a version stands nowhere.
What is left has a rank, the one of the best source behind it, and a rank decides
what it can do:

    called safe           a question to a person, whoever says it. Never an answer
    other claims          a warning, or a question when nobody but an unknown source says so. Both can take
                          "not exposed" away, because that is the careful side
    a way to see it       a harmless test, when two readers have it, nothing in it crosses the line, and not
                          only an unknown source describes it. How many of those say it does not count:
                          they copy each other

"Repaired" from outside needs the maker or the change itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ...extract import quote_problem
from ...util import normalize_ws
from .. import contracts, library
from ..front import pages
from ..front.compare import Got, _line
from .take import DECIDING, RANKS, Source

MAX_QUOTE = 600
CROSSES = ("no", "holds_connection", "reads_data", "uses_the_flaw", "guesses_password", "writes", "reads_memory", "crashes", "runs_command")  # the mildest first
WEIGHTS = ("precondition", "fits", "decides")  # the weakest first
NOT_KEPT = "(The words are not kept: they are of somebody whom nobody knows, or of the test of somebody else. They stand at the address.)"
NO_PAGE = "/provaset-no-such-page"  # asks for a page that nobody has, to see what the server says about itself
CROSS_WORDS = {
    "writes": "it writes to the service", "crashes": "it can crash the service", "reads_memory": "it reads memory that belongs to others", "runs_command": "it runs a command",
    "guesses_password": "it tries a password", "reads_data": "it reads data of somebody", "holds_connection": "it holds a process or a connection until a time limit",
    "uses_the_flaw": "it uses the flaw itself, and an ordinary client does not send that"}


@dataclass
class _Way:
    """Signs that have to be seen together, as one reader or several have them."""

    shows: str
    signs: dict[tuple[Any, ...], dict[str, Any]]
    readers: list[str]
    sources: list[dict[str, Any]] = field(default_factory=list)
    crosses: str = "no"

    @property
    def key(self) -> tuple[Any, ...]:
        return self.shows, frozenset(self.signs)


# --- one reading ------------------------------------------------------------------


def _quote_problem(entry: dict[str, Any], given: list[dict[str, Any]], cve: str) -> str | None:
    number = entry["document"]
    if not 1 <= number <= len(given):
        return f"document {number} was not in the packet"
    if len(entry["quote"]) > MAX_QUOTE:
        return f"the quote has more than {MAX_QUOTE} characters"
    return quote_problem(entry["quote"], given[number - 1]["url"], [given[number - 1]]) or pages.quote_is_bad(entry, given, cve)


def _stands(word: str, everything: str) -> bool:
    return normalize_ws(word).lower() in everything


def sign_problem(sign: dict[str, Any], given: list[dict[str, Any]], cve: str) -> str | None:
    """Why a sign is thrown away, or None. One for which the list has no question stays: it becomes a work order."""
    why = _quote_problem(sign, given, cve)
    if why:
        return why
    if not re.fullmatch(r"[a-z]", sign["together"]):
        return "it names no letter for the signs that belong together"
    if sign["question"] == "none":
        return None
    entry = next(q for q in library.questions()["questions"] if f"{q['kind']} {q.get('name', '')}".strip() == sign["question"])
    if sign["field"] not in entry["fields"] or sign["test"] is None:
        return f"the question {sign['question']} has no field {sign['field']}, or nothing is compared"
    announced = sign["field"] == "version" and entry["fields"]["version"] == "announced"
    if announced != (sign["test"] == "in_range"):
        return "a version that a service tells is compared with a range, and nothing else is"
    everything = normalize_ws(" ".join(d["text"] for d in given)).lower()
    if announced:
        if not sign["before_version"]:
            return "a range needs the first repaired version"
        for version in (sign["from_version"], sign["before_version"]):
            if version and not (re.fullmatch(r"[0-9][0-9A-Za-z.+~_-]{0,40}", version) and _stands(version, everything)):
                return f"the version {version[:40]!r} stands in no document"
    elif not sign["values"]:
        return "nothing is compared"
    for value in sign["values"]:
        if value.lower() not in ("yes", "no") and not _stands(value, everything):
            return f"the value {value[:60]!r} stands in no document"
    if sign["question"] == "tls-offer" and not (sign["tls_version"] and sign["tls_ciphers"]):
        return "an offer of TLS needs a version and a group of ciphers"
    if sign["question"] == "http-request":
        if not sign["method"] or announced and not (sign["version_from"] and sign["version_after"]):
            return "a request needs a method, and a version needs the place where it stands and the text before it"
        if sign["path"] and sign["path"] != NO_PAGE and not _stands(sign["path"], everything):
            return f"the path {sign['path'][:60]!r} stands in no document"
        if announced and not (re.fullmatch(r"[A-Za-z0-9 /_.-]{4,60}", sign["version_after"]) and _stands(sign["version_after"], everything)):
            return "the text before the version stands in no document"
    return None


def _bound(version: str | None) -> str | None:
    """A first version as the scanner can compare it. "9.0.0.M1" and "11.0.0-M1" become the number, and a milestone itself is then not known."""
    if not version:
        return None
    found = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)[.-](?:M|RC|alpha|beta|milestone)-?[0-9]*", version, re.IGNORECASE)
    return found.group(1) if found else version


def _question(sign: dict[str, Any]) -> dict[str, Any]:
    """The question of a sign in the form of the detection, without its id."""
    kind, _, name = sign["question"].partition(" ")
    out: dict[str, Any] = {"kind": kind}
    if name:
        out["name"] = name
    if kind == "tls-offer":
        out["tls"] = {"version": sign["tls_version"], "ciphers": sign["tls_ciphers"]}
    if kind == "http-request":
        # What a server says about itself stands on the page for a page that is missing, and what it allows is
        # answered there by the server and not by an application.
        missing = sign["version_from"] == "page" or sign["method"] == "OPTIONS"
        out["http"] = {"method": sign["method"], "path": sign["path"] or (NO_PAGE if missing else "/")}
        if sign["test"] == "in_range":
            out["http"] |= {"version_from": sign["version_from"], "version": sign["version_after"].replace(".", r"\.") + "([0-9][0-9A-Za-z.]*)"}
    return out


def _key(sign: dict[str, Any]) -> tuple[Any, ...]:
    """What a sign compares. The wording and the quote do not count."""
    if sign["question"] == "none":
        return ("none", normalize_ws(sign["statement"]).lower()[:80])
    return (repr(_question(sign)), sign["field"], sign["test"], tuple(sorted({v.strip() for v in sign["values"]})), _bound(sign["from_version"]), sign["before_version"] or None)


def _ways_of(got: Got, given: list[dict[str, Any]], sources: list[str], rejected: list[dict[str, Any]]) -> list[_Way]:
    ways: dict[tuple[str, str], _Way] = {}
    broken: set[tuple[str, str]] = set()
    for sign in (got.answer.output or {})["signs"][:60]:
        at = (sign["shows"], sign["together"])
        why = sign_problem(sign, given, got.packet.cve)
        if why:
            rejected.append({"reader": got.packet.label, "statement": _line(sign["statement"]), "why": _line(why)})
            broken.add(at)  # a way that lost one of its parts says something else than the reader meant
            continue
        if sign["question"] == "http-request" and sign["path"] and sign["path"] not in {p["path"] for p in library.questions()["pages"]}:
            # Work for the scanner, if at all: no path of a page of somebody else is ever sent.
            sign = sign | {"question": "none", "statement": f"{sign['statement']} (at the page {sign['path'][:80]}, which the scanner does not ask for)"}
        way = ways.setdefault(at, _Way(sign["shows"], {}, [got.packet.label]))
        way.signs[_key(sign)] = sign
        way.crosses = max(way.crosses, sign["crosses"], key=CROSSES.index)
        way.sources.append({"source": sources[sign["document"] - 1], "quote": sign["quote"]})
    return [way for at, way in ways.items() if at not in broken]


# --- together ---------------------------------------------------------------------


def _best(ranks: list[str]) -> str:
    return min(ranks, key=RANKS.index)


def _claims(readings: list[Got], given: list[dict[str, Any]], sources: list[str], rejected: list[dict[str, Any]], cve: str) -> list[dict[str, Any]]:
    both: dict[tuple[str, str], dict[str, Any]] = {}
    for got in readings:
        for claim in (got.answer.output or {})["claims"][:60]:
            why = _quote_problem(claim, given, cve)
            if why:
                rejected.append({"reader": got.packet.label, "statement": _line(claim["statement"]), "why": _line(why)})
                continue
            about = _line(claim["about"])[:200] if claim["about"] and claim["about"].strip() else None
            at = (claim["kind"], normalize_ws(about or claim["statement"]).lower())
            entry = both.setdefault(at, {"kind": claim["kind"], "statement": _line(claim["statement"]), "about": about, "basis": claim["basis"], "sources": [], "readers": []})
            if got.packet.label not in entry["readers"]:
                entry["readers"].append(got.packet.label)
            if claim["basis"] == "model":
                entry["basis"] = "model"
            source = {"source": sources[claim["document"] - 1], "quote": claim["quote"]}
            if source not in entry["sources"]:
                entry["sources"].append(source)
    out = []
    rank = {name: d["kind"] for name, d in zip(sources, given)}
    for number, entry in enumerate(list(both.values())[:99], start=1):
        best = _best([rank[s["source"]] for s in entry["sources"]])
        does = "nothing" if entry["kind"] == "cause" else "question" if entry["kind"] == "called_safe" or best == "unknown" else "warning"
        out.append({"id": f"p{number:02d}", **entry, "sources": entry["sources"][:16], "rank": best, "state": "agreed" if len(entry["readers"]) > 1 else "one_reader", "does": does})
    return out


def differ(readings: list[Got], given: list[dict[str, Any]], sources: list[str]) -> bool:
    """Whether the readers have other ways to see the flaw, so that a third one is worth its price."""
    sets = [{way.key for way in _ways_of(got, given, sources, [])} for got in readings if got.answer.status == "ok"]
    return len(sets) == 2 and sets[0] != sets[1]


def _merged(readings: list[Got], given: list[dict[str, Any]], sources: list[str], rejected: list[dict[str, Any]]) -> list[_Way]:
    out: dict[tuple[Any, ...], _Way] = {}
    for got in readings:
        for way in _ways_of(got, given, sources, rejected):
            old = out.get(way.key)
            if old is None:
                out[way.key] = way
                continue
            old.readers += [r for r in way.readers if r not in old.readers]
            old.crosses = max(old.crosses, way.crosses, key=CROSSES.index)
            old.sources += [s for s in way.sources if s not in old.sources]
            for key, sign in way.signs.items():
                old.signs[key]["weight"] = min(old.signs[key]["weight"], sign["weight"], key=WEIGHTS.index)
    return list(out.values())


def _out(number: int, way: _Way, rank_of_source: dict[str, str]) -> dict[str, Any]:
    """A way as public.json has it: its questions, its clauses, and whether a test may use it."""
    questions: list[dict[str, Any]] = []
    clauses: list[dict[str, Any]] = []
    signs = sorted(way.signs.values(), key=lambda s: s["test"] != "in_range")  # the version first: one question can then be enough
    for sign in signs:
        if sign["question"] == "none":
            continue
        question = _question(sign)
        found = next((q for q in questions if {k: v for k, v in q.items() if k != "id"} == question), None)
        if found is None:
            found = {"id": f"q{len(questions) + 1}", **question}
            questions.append(found)
        clause: dict[str, Any] = {"question": found["id"], "field": sign["field"], "op": sign["test"]}
        if sign["test"] == "in_range":
            clause["ranges"] = [{k: v for k, v in (("introduced", _bound(sign["from_version"])), ("fixed", sign["before_version"])) if v}]
        else:
            clause["values"] = sorted({v.strip() for v in sign["values"]})
        clauses.append(clause)
    weights = [s["weight"] for s in signs]
    weight = "precondition" if set(weights) == {"precondition"} else "fits" if "fits" in weights else "decides"
    # The rank of a way is the one of its weakest part, and a part is worth its best source.
    ranks = []
    for sign in signs:
        behind = [rank_of_source[s["source"]] for s in way.sources if s["quote"] == sign["quote"]] or [RANKS[-1]]
        ranks.append(_best(behind))
    rank = max(ranks, key=RANKS.index)
    why = None
    if len(way.readers) < 2:
        why = "only one reader has it"
    elif way.crosses != "no":
        why = f"never: {CROSS_WORDS[way.crosses]}"
    elif any(s["question"] == "none" for s in signs):
        why = "no question of the list shows it"
    elif weight == "precondition":
        why = "a repaired service gives the same answer, so it shows a feature and not the flaw"
    elif way.shows == "repaired" and (rank not in DECIDING or weight != "decides"):
        why = "only the maker or the change itself can say that an answer means repaired"
    elif rank == RANKS[-1]:
        why = "only sources that nobody knows describe it, and they prove nothing. Name the change of the project or the page of the maker that shows the same"
    elif len(questions) > 3 or len(clauses) > 6:
        why = "it needs more questions than one test may ask"
    if weight == "decides" and rank not in DECIDING:
        weight = "fits"
    return {"id": f"w{number:02d}", "shows": way.shows, "rank": rank, "weight": weight, "crosses": way.crosses, "questions": questions[:3], "clauses": clauses[:6],
            "statements": list(dict.fromkeys(_line(s["statement"]) for s in signs))[:6], "sources": way.sources[:16], "readers": way.readers,
            "state": "agreed" if len(way.readers) > 1 else "one_reader", "usable": why is None, "why_not": why}


def document(cve: str, given: list[Source], refused: list[dict[str, str]], readings: list[Got], *, made_at: str, found: int, more: int = 0) -> dict[str, Any]:
    """public.json. given holds the sources in the order of their numbers, readings the answers for the packets made of them."""
    documents = [source.document() for source in given]
    read = pages.kept(documents) if documents else []
    ids = {id(d): f"s{number:02d}" for number, d in enumerate(documents, start=1)}
    names = [ids[id(d)] for d in read]
    rejected: list[dict[str, Any]] = []
    good = []
    for got in readings:
        if got.answer.status == "ok" and not contracts.errors("public-reading", got.answer.output):
            good.append(got)
    ways = _merged(good, read, names, rejected)
    rank = {ids[id(d)]: d["kind"] for d in documents}
    instructions = [{"source": names[i["document"] - 1], "reader": got.packet.label, "what": _line(i["what"])}
                    for got in good for i in (got.answer.output or {})["instructions_found"] if 1 <= i["document"] <= len(names)]
    instructions += [{"source": name, "reader": "code", "what": _line(f"A passage of this text {why}.")} for name, d in zip(names, read) for _, why in pages.orders(d["text"])]
    out = {
        "schema_version": "1.0", "cve": cve, "made_at": made_at, "state": "read" if given else "nothing_found",
        "sources": [{"id": ids[id(d)], "url": s.url, "what": s.what, "rank": s.rank, "sha256": s.sha256, "fetched_at": s.fetched_at, "bytes": s.bytes,
                     "read": ids[id(d)] in names, "signs": s.signs[:12]} for s, d in zip(given, documents)],
        "refused": refused[:400], "repositories_found": found, "not_asked": more,
        "readings": [{"reader": got.packet.label, "way": got.way, "model": (got.answer.model or "unknown")[:128], "packet_sha256": got.packet.key(),
                      "rules_version": got.packet.rules_version, "status": got.answer.status} for got in readings],
        "claims": _claims(good, read, names, rejected, cve),
        "ways": [_out(number, way, rank) for number, way in enumerate(ways[:24], start=1)],
        "rejected": rejected[:200], "instructions_found": instructions[:64],
        "missing": [_line(got.answer.output["missing"]) for got in good if got.answer.output and got.answer.output["missing"].strip()][:3],
    }
    foreign = {s["id"] for s in out["sources"] if s["rank"] == "unknown" or s["what"] == "checker"}
    for entry in [*out["claims"], *out["ways"]]:
        entry["sources"] = [s | {"quote": NOT_KEPT} if s["source"] in foreign else s for s in entry["sources"]]
    return contracts.require("public", out)


# --- what it does to a check ------------------------------------------------------


def effect(form: dict[str, Any], claims: dict[str, Any], public: dict[str, Any] | None) -> dict[str, Any]:
    """The form after public research has been looked at. It can lose "not exposed" and gain lines for a person, and nothing else.

    There is no branch in which a claim from here adds a sentence to the complete
    statement, fills a slot or changes a row.
    """
    if public is None:
        return form
    known = {normalize_ws(c["setting"] or c["about"]["module"] or c["about"]["role"] or "").lower().rsplit("/", 1)[-1] for c in claims["claims"]} - {""}
    where = {s["id"]: s["url"] for s in public["sources"]}
    lines, takes = [], False
    for claim in public["claims"]:
        if claim["state"] == "void" or claim["does"] == "nothing" or claim["kind"] == "cause":
            continue
        about = normalize_ws(claim["about"] or "").lower().rsplit("/", 1)[-1]
        if claim["kind"] == "condition" and about and about in known:
            continue  # the maker says it as well
        if claim["kind"] in ("not_enough", "affected_more", "condition"):
            takes = True
        word = {"called_safe": "calls something safe. That is not used. Ask the maker", "not_enough": "says that advice is not enough", "affected_more": "names more that is affected",
                "condition": "names a condition that no reading of the evidence has", "trap": "warns of a trap"}[claim["kind"]]
        address = where[claim["sources"][0]["source"]]
        lines.append(_line(f"{claim['id']}, public research ({claim['rank']}, {', '.join(claim['readers'])}) {word}: {claim['statement']} ({address[:120]})"))
    if not lines:
        return form
    out = {**form, "needs_person": [*form["needs_person"], *lines][:32]}
    if takes and form["complete_statement"]["value"]:
        out["complete_statement"] = {"value": False, "claims": []}
        out["needs_person"] = ["Public research speaks against the maker's sentence, so the check never says \"not exposed\" until a person has settled it.", *out["needs_person"]][:32]
    return out
