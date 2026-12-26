"""safetest.json: the harmless test that public research allows, or the reason why there is none."""

from __future__ import annotations

from typing import Any

from ... import schemas
from .. import contracts, library
from ..front.compare import _line
from ..public.claims import CROSS_WORDS
from ..public.take import DECIDING

SHAPE = "safe-test"
SERVICE = {"ssh-offer": "ssh", "tls-offer": "tls", "http-request": "web", "greeting smtp": "smtp", "greeting openwire": "openwire",
           "database-question mongodb-hello": "mongodb", "database-question mongodb-version": "mongodb"}

WHY_NONE = {
    "no_sign": "Nobody describes an answer that a repaired service gives in another way. The version and the settings are all there is.",
    "only_crossing": "What tells a flawed service from a repaired one is not harmless, so there is no test and there will be none.",
    "only_feature": "What can be asked shows that a feature is on. A repaired service answers the same, so a test would call it flawed.",
    "no_question": "An answer differs, and the list of questions has none that shows it. That is work for the scanner.",
    "readers_differ": "The readers do not agree on a way to see it.",
    "only_strangers": "Only sources that nobody knows, or programs of others, describe an answer that differs. They prove nothing. The change of the project or the page of the maker has to show the same.",
}

ANNOUNCED = "Whether a distribution has repaired the program without another version."
BEHAVIOUR = "What other programs of the same package on the device do, such as the client."
IN_FRONT = "Whether something in front of the service has answered in its place."


def _question_key(q: dict[str, Any]) -> str:
    return repr(sorted((k, repr(v)) for k, v in q.items() if k != "id"))


def _service(way: dict[str, Any]) -> str | None:
    found = {SERVICE[f"{q['kind']} {q.get('name', '')}".strip()] for q in way["questions"]}
    return found.pop() if len(found) == 1 else None


def _merge_ranges(ways: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ways that differ only in the range of versions are one way with several ranges."""
    out: dict[str, dict[str, Any]] = {}
    for way in ways:
        rest = repr([_question_key(q) for q in way["questions"]]) + repr([{k: v for k, v in c.items() if k != "ranges"} for c in way["clauses"]]) + way["weight"] + str(way["rank"] in DECIDING)
        old = out.setdefault(rest, {**way, "clauses": [{**c, "ranges": []} if "ranges" in c else dict(c) for c in way["clauses"]], "sources": [], "ids": []})
        for mine, theirs in zip(old["clauses"], way["clauses"]):
            mine_ranges = mine.get("ranges")
            if mine_ranges is not None:
                mine_ranges += [r for r in theirs["ranges"] if r not in mine_ranges]
        old["sources"] = old["sources"] + [s for s in way["sources"] if s not in old["sources"]]
        old["ids"].append(way["id"])
    return list(out.values())


class _Test:
    """Puts ways together. A question has one id in the whole test."""

    def __init__(self) -> None:
        self.questions: list[dict[str, Any]] = []

    def alternative(self, way: dict[str, Any]) -> dict[str, Any] | None:
        names: dict[str, str] = {}
        new: list[dict[str, Any]] = []
        for q in way["questions"]:
            known = next((k for k in [*self.questions, *new] if _question_key(k) == _question_key(q)), None)
            if known is None:
                known = {**q, "id": f"q{len(self.questions) + len(new) + 1}"}
                new.append(known)
            names[q["id"]] = known["id"]
        if len(self.questions) + len(new) > 3:
            return None
        self.questions += new
        out: dict[str, Any] = {"all": [{**c, "question": names[c["question"]]} for c in way["clauses"]]}
        if way["weight"] == "decides" and way["rank"] in DECIDING:
            out["decides"] = "repair" if way["rank"] == "repair" else "vendor"
        return out


def quotable(public: dict[str, Any]) -> dict[str, str]:
    """The sources whose sentences may stand in a detection, by id. Code and words of a test of somebody else, and of
    sources that nobody knows, never get into ours."""
    return {s["id"]: s["url"] for s in public["sources"] if s["rank"] != "unknown" and s["what"] != "checker"}


def _quotes(ways: list[dict[str, Any]], where: dict[str, str]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for way in ways:
        for source in way["sources"]:
            entry = {"quote": source["quote"], "url": where.get(source["source"], "")}
            if entry["url"] and entry not in out:
                out.append(entry)
    return out[:16]


def _cannot_tell(test: dict[str, Any], public: dict[str, Any]) -> list[str]:
    fields = {c["field"] for part in ("flawed", "repaired") if part in test for way in test[part]["any"] for c in way["all"]}
    announced = "version" in fields and test["service"] != "tls"
    out = [ANNOUNCED] if announced else [BEHAVIOUR]
    out += [IN_FRONT]
    known = [c for c in public["claims"] if c["state"] == "agreed" and c["rank"] != "unknown"]
    # A condition that nobody can see from outside, such as the kind of file system, decides as well.
    out += [f"Whether this holds too: {c['statement']}" for c in known if c["kind"] == "condition"][:3]
    out += [c["statement"] for c in known if c["kind"] == "trap"][:3]
    return [line[:300] for line in out]


def why_none(ways: list[dict[str, Any]]) -> str:
    """One word of WHY_NONE for the ways of flawed services that are left out."""
    flawed = [w for w in ways if w["shows"] == "flawed"]
    if not flawed:
        return "no_sign"
    agreed = [w for w in flawed if w["state"] == "agreed"]
    if not agreed:
        return "readers_differ"
    if any(w["crosses"] == "no" and not w["questions"] for w in agreed):
        return "no_question"
    if any(w["crosses"] == "no" and w["weight"] == "precondition" for w in agreed):
        return "only_feature"
    if any(w["crosses"] == "no" and (w["usable"] or w["rank"] == "unknown") for w in agreed):
        return "only_strangers"
    return "only_crossing" if any(w["crosses"] != "no" for w in agreed) else "no_question"


def make(public: dict[str, Any], *, made_at: str) -> dict[str, Any]:
    """The test and its states, before anybody has asked a service."""
    contracts.require("public", public)
    where = quotable(public)
    lines: list[str] = []
    usable = []
    for way in public["ways"]:
        if way["usable"] and not _quotes([way], where):
            lines.append(f"{way['id']} is left out: only the program of somebody else shows it, and its words do not go into ours. Name the change or the page of the maker that shows the same.")
        elif way["usable"]:
            usable.append(way)
    flawed = _merge_ranges([w for w in usable if w["shows"] == "flawed"])
    # The way whose word is worth the most comes first and says which service is asked.
    flawed.sort(key=lambda w: (w["weight"] != "decides", ("repair", "vendor", "research", "unknown").index(w["rank"]), len(w["questions"])))
    service = next((s for s in map(_service, flawed) if s), None)
    builder, test, used = _Test(), None, []
    if service:
        chosen = []
        for way in flawed:
            alternative = builder.alternative(way) if _service(way) == service and len(chosen) < 6 else None
            if alternative is None:
                lines.append(f"{', '.join(way['ids'])} is left out: a test asks one service at most three questions.")
                continue
            chosen.append((way, alternative))
        repaired = []
        for way in usable:
            if way["shows"] == "repaired" and _service(way) == service and len(way["questions"]) == 1:
                alternative = builder.alternative(way)
                if alternative is not None and "decides" in alternative:
                    repaired.append(({**way, "ids": [way["id"]]}, alternative))
        test = {"service": service, "questions": builder.questions, "flawed": {"any": [a for _, a in chosen], "evidence": _quotes([w for w, _ in chosen], where)}}
        if repaired:
            test["repaired"] = {"any": [a for _, a in repaired[:6]], "evidence": _quotes([w for w, _ in repaired], where)}
        test["cannot_tell"] = _cannot_tell(test, public)
        used = [i for w, _ in [*chosen, *repaired] for i in w["ids"]]
        problems = schemas.schema_errors("https://provaset.example/schema/detection.schema.json#/$defs/safe_test", test)
        if problems:
            raise contracts.ContractError("the test cannot be used: " + "; ".join(problems[:3]))
        if not any("decides" in a for _, a in chosen):
            lines.append("No source that counts says that these answers decide, so the test says \"potential\" and never \"exposed\".")
        if len({w["rank"] for w, _ in chosen} & set(DECIDING)) == 0:
            lines.append("No page that only the project can write describes this way. Read what stands there and the change of the project yourself.")
    never = [{"way": w["id"], "why": _line(f"{'; '.join(w['statements'])}: {CROSS_WORDS[w['crosses']]}")} for w in public["ways"] if w["crosses"] != "no"]
    entry = library.shape(SHAPE)
    document = {
        "schema_version": "1.0", "cve": public["cve"], "made_at": made_at, "public_sha256": contracts.digest(public),
        "shape": {"id": SHAPE, "version": entry["version"], "sha256": library.shape_sha256(SHAPE)},
        "test": test, "why_none": None if test else (word := why_none(public["ways"])), "why": None if test else WHY_NONE[word],
        "ways": used, "never": never[:24], "states": states(test) if test else [], "needs_person": [_line(line) for line in lines][:16],
    }
    return contracts.require("safetest", document)


# --- states -----------------------------------------------------------------------

OUTCOMES = {"E": "seen", "P": "seen", "none": "quiet"}


def states(test: dict[str, Any]) -> list[dict[str, Any]]:
    """What machines have to be built, with what the test may say about each. Written before the lab knows them.

    quiet stands for not_seen, no_answer and, on a repaired service only, service_repaired.
    """
    out = []
    for template in library.state_templates(SHAPE):
        wanted = sorted({OUTCOMES[code] for code in template["answers"]["outside"]})
        out.append({
            "id": template["id"], "truth": {"exposed": "flawed", "not_affected": "repaired", "not_exposed": "switched_off", "absent": "another_program"}[template["truth"]],
            "may_say": wanted, "never_exposed": "exposed" in template["never"], "never_seen": {"exposed", "potential"} <= set(template["never"]),
            "never_repaired": template["truth"] == "exposed", "limit": bool(template.get("limit")),
        })
    return out
