"""The attacked flaws of earlier years, and what the lane beside the daily agent works on (docs/BACKLOG.md).

    python -m provaforge.daily worklist --run backlog --write     what this lane takes now, claimed
    python -m provaforge.daily backlog                            makes backlog.jsonl again with CISA's list of today

backlog.jsonl has one line for each attacked flaw about which more than the version can be said: a setting, a part or a
switch of the kernel decides, or its door can be tried without harm. Two things stand in it, and they come from two places:

- **From public lists, by code:** whether CISA lists it, since when, whether with ransomware, and how common its program is.
- **What somebody has read:** what decides, how it comes, where the door is, and what the engine or the lab lacks for it.
  One reader has read this, mostly from the record of the flaw. So it says what to look at, and nothing of it is content.
  "page": "to be found" means that no page with the sentence is known yet, and no check is written before there is one.

The first line names the lists and their days. The last ones have the other attacked flaws, by the reason why nothing is to be added.

**The unit is a program and a condition, and not a flaw.** One machine and one proof serve all flaws behind it. Each
flaw still gets a reading of its own, and none takes the answer of its group.

**What the daily agent has on its own list is its work** (worklist.make, "own"). It takes what is left here when its list is short.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import date
from pathlib import Path
from typing import Any, Callable, Iterable

from .. import ledger
from ..onlyadds import NEW, OF_LANES
from ..util import PipelineError, parse_json, read_json, write_bytes_atomic
from . import doors, worklist

PATH = Path(__file__).resolve().parent / "backlog.jsonl"
LIST = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
DECIDES = {"set": "a setting", "part": "an optional part or a role", "kern": "a switch of the kernel"}
# What a flaw waits for. "no:" and "never:" are not to be had. A recipe and a phrase are looked up by code. Whoever builds one
# of the others for the engine or the lab writes its name into OPEN, and this lane takes what waited for it.
KINDS = ("engine", "lab", "reader", "recipe", "phrase", "person", "no", "never")
OPEN: frozenset[str] = frozenset()

# The score of a batch: what its flaws count, times 1.5 when the program is common, times the chance that it holds, for each hour.
# The chance and the hours are those of the first runs (two of 14 checks held on 1 and 2 January 2027), so they are guesses.
ATTACKED, RANSOMWARE, NEW_ON_THE_LIST, COMES_SHUT, COMMON = 20, 40, 10, 10, 1.5
HOURS, HOURS_TEST, HOURS_RECIPE = 1.55, 0.2, 0.6
CHANCE, CHANCE_WITHOUT_RECIPE = 1 / 3, 0.2


def read(path: Path = PATH) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """(the head, the flaws, the other attacked flaws by the reason why nothing is to be added)"""
    lines = [parse_json(text) for text in Path(path).read_bytes().splitlines()]
    return lines[0], [line for line in lines[1:] if "id" in line], {line["rest"]: line["flaws"] for line in lines[1:] if "rest" in line}


# --- making the list ----------------------------------------------------------------------------


def _needs(text: str) -> list[str] | str | None:
    """What stands in the way, from the words of the table in which a reader has written it down."""
    if text.startswith(("nothing to add", "no harmless test", "how an application", "no public text")):
        return None
    if text == "there" or text.startswith("the engine decides"):
        return "there"
    return [] if text.startswith("nothing:") else text.split(", ")


def _judged(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """What somebody has read: of this file as it is, or of a table with one line for each attacked flaw."""
    first = parse_json(Path(path).read_bytes().splitlines()[0])
    if "made" in first:
        return read(path)
    flaws, rest = [], {}
    for text in Path(path).read_bytes().splitlines():
        one = parse_json(text)
        check, test = _needs(one["L3_stops"]), _needs(one["L4_stops"])
        if check is None and test is None:
            rest.setdefault(one["L3_stops"].removeprefix("nothing to add: "), []).append(one["id"])
            continue
        door = one["test"].split(":", 2)[-1] if test is not None else ""
        line = {"id": one["id"], "list": one["list"], "added": one["added"], "ransomware": one["ransomware"], "maker": one["vendor"], "product": one["product"], "place": one["place"], "program": one["lab"],
                "decides": one["decides"], "condition": one["condition"], "comes": one["as_it_comes"], "row": one["L1_state"] == "found", "check": check, "test": test}  # fmt: skip
        flaws.append(line | ({"door": door} if door else {}) | ({"page": "to be found"} if "page" in one["read"] else {}))
    return {"common": {}}, flaws, rest


def build(judged: Path, kev: Path | None, day: date, out: Path, ask: Callable[[str], Any] | None = None, common: dict[str, Any] | None = None) -> str:
    """Writes the list again. What was read stays, and what the public lists say today is put beside it."""
    head, flaws, rest = _judged(judged)
    catalogue = read_json(kev) if kev else (ask or worklist.online(out.parents[3] / "work"))(worklist.KEV)
    listed = {one["cveID"]: one for one in catalogue["vulnerabilities"]}
    known = {one["id"] for one in flaws} | {name for some in rest.values() for name in some}
    gone = [one["id"] for one in flaws if one["list"] == "cisa" and one["id"] not in listed]
    kept = []
    for one in sorted(flaws, key=lambda one: one["id"]):
        if entry := listed.get(one["id"]):
            one |= {"list": "cisa", "added": entry["dateAdded"], "ransomware": entry.get("knownRansomwareCampaignUse") == "Known", "maker": entry["vendorProject"].strip(), "product": entry["product"].strip()}
        if one["id"] not in gone:
            kept.append(one)
    first = {
        "made": day.isoformat(),
        "lists": {"cisa": {"url": LIST, "day": catalogue["dateReleased"][:10], "flaws": len(listed), "sha256": hashlib.sha256(json.dumps(sorted((i, e["dateAdded"], e.get("knownRansomwareCampaignUse")) for i, e in listed.items())).encode()).hexdigest()},
                  **{name: entry for name, entry in head.get("lists", {}).items() if name != "cisa"}},
        "common": common or head["common"], "read": head.get("read", day.isoformat()), "not_read": sorted(listed.keys() - known),
    }  # fmt: skip
    lines = [first, *kept, *({"rest": why, "flaws": sorted(names)} for why, names in sorted(rest.items()))]
    write_bytes_atomic(out, b"".join(json.dumps(line, ensure_ascii=True).encode() + b"\n" for line in lines))
    return (f"{len(kept)} attacked flaws about which more than the version can be said, {sum(map(len, rest.values()))} others, with CISA's list of {first['lists']['cisa']['day']} ({len(listed)})."
            f" {len(first['not_read'])} of that list nobody has read for this. They are new, and the daily agent has them" + (f". No longer on that list: {', '.join(gone)}" if gone else ""))  # fmt: skip


# --- what is taken now ----------------------------------------------------------------------------


def there(need: str) -> bool:
    """Whether something that a flaw waited for is there by now."""
    kind, _, name = need.partition(":")
    if kind == "recipe":
        return name in worklist.SOURCES
    return doors.phrase_there(name) if kind == "phrase" else need in OPEN


def _missing(needs: Any) -> list[str] | None:
    """What is not there yet. None: nothing to build."""
    return [need for need in needs if not there(need)] if isinstance(needs, list) else None


def points(one: dict[str, Any]) -> int:
    return (RANSOMWARE if one["ransomware"] else ATTACKED) + NEW_ON_THE_LIST * (one["added"] >= "2026") + COMES_SHUT * (one["comes"] == "shut" and one["row"])


def _settled(content: Path) -> set[str]:
    """Flaws for which there is a check to which nothing is to be added. One that nobody has read and that looks at the version alone is not such a check."""
    out = {path.stem for path in (content / "added" / "detections").glob("*.json")}
    for path in (content / "detections").glob("*.json"):
        document = read_json(path)
        if document.get("exposure") or (document.get("provenance") or {}).get("reviewed_by"):
            out.add(path.stem)
    return out


def batches(content: Path, day: date, own: Iterable[str] = (), more: Iterable[dict[str, Any]] = (), path: Path = PATH) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """(every program with its condition that is not done, the best first; how many flaws are left out, by the reason). missing [] means: it can be built now."""
    head, flaws, _ = read(path)
    own, tested = set(own), doors.tested(content)
    done = _settled(content) | {name for name, entry in worklist._book(content, more).items() if entry["state"] != "put_off" or entry["again"] > day.isoformat() and not worklist.needs_met(entry)}
    out: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    left = dict.fromkeys(("settled, or somebody works on it", "on the list of the daily agent", "no device or program to be had"), 0)
    recipes: dict[str, set[str]] = {}
    for one in flaws:
        check, test = _missing(one["check"]), _missing(one["test"])
        if one["id"] in tested:
            test = None
        ways = {name: way for name, way in (("check", check), ("test", test)) if way is not None and not any(need.startswith(("no:", "never:")) for need in way)}
        if one["id"] in done or check is None and test is None:
            left["settled, or somebody works on it"] += 1
        elif one["id"] in own:
            left["on the list of the daily agent"] += 1
        elif not ways:
            left["no device or program to be had"] += 1
        else:
            kind = "check" if "check" in ways else "test"
            key = one["program"], one["condition"] if kind == "check" else one.get("door", ""), tuple(sorted(ways[kind]))
            batch = out.setdefault(key, {"program": one["program"], "condition": key[1], "kind": kind, "missing": list(key[2]), "flaws": [], "tests": set()})
            batch["flaws"].append(one | {"unread": (content / "detections" / f"{one['id']}.json").is_file()})
            if "test" in ways and not ways["test"]:
                batch["tests"].add(one["door"])
            recipes.setdefault(one["program"], set()).add(str(key))
    for key, batch in out.items():
        have = batch["program"] in worklist.SOURCES
        hours = (HOURS if batch["kind"] == "check" else 0) + HOURS_TEST * max(len(batch["tests"]), batch["kind"] == "test") + (0 if have else HOURS_RECIPE / len(recipes[batch["program"]]))
        batch["common"] = batch["program"] in head["common"] or batch["program"] == "windows"
        batch["score"] = round(sum(map(points, batch["flaws"])) * (COMMON if batch["common"] else 1) * (CHANCE if have else CHANCE_WITHOUT_RECIPE) / hours, 1)
        batch["tests"] = sorted(batch["tests"])
        batch["flaws"].sort(key=lambda one: (-points(one), one["id"]))
    return sorted(out.values(), key=lambda b: (bool(b["missing"]), -b["score"], b["program"], b["condition"])), left


def room(content: Path, day: date, more: Iterable[dict[str, Any]], most: int) -> int:
    """How many new checks this lane may still bring today. All runs together bring at most NEW, and six of them stay with the daily agent."""
    made = {line["id"]: line["run"] for line in [*ledger.read(content / "ledger.jsonl"), *more] if line["state"] == "built" and line["from"] not in ("changed", "wrong") and line["day"] == day.isoformat()}
    return max(0, min(most, OF_LANES - sum(run in ledger.LANES for run in made.values()), NEW - len(made)))


COMES = {"shut": ". It comes shut, so the version alone accuses machines that are not open", "open": ". It comes open"}


def candidates(some: list[dict[str, Any]], most: int) -> list[worklist.Candidate]:
    """The flaws of the best batches that can be built now, those of one program and condition together."""
    out = []
    for batch in some:
        for one in batch["flaws"] if not batch["missing"] else []:
            about = f"{one['maker']} {one['product']}, attacked and on {'CISA' if one['list'] == 'cisa' else 'the EU'}'s list since {one['added']}{', with ransomware' if one['ransomware'] else ''}"
            what = (f"{DECIDES.get(one['decides'], 'more than the version')} decides: {one['condition']}{COMES.get(one['comes'], '')}" if batch["kind"] == "check" else f"a test without harm is possible: {one['door']}")
            page = ". No page with that sentence is known yet: find one of the maker first, or put it off" if one.get("page") else ""
            old = ". A check is there that looks at the version alone and that nobody has read. The new one takes its place" if one["unread"] and batch["kind"] == "check" else ""
            out.append(worklist.Candidate(one["id"], "attacked" if batch["kind"] == "check" else "test", f"{about}. Here {what}{page}{old}", lab=[batch["program"]], door=doors.known().get(one["id"], {})))
    return out[: max(0, most)]


def make(content: Path, day: date, ask: Callable[[str], Any], *, more: Iterable[dict[str, Any]] = (), most: int = OF_LANES, path: Path = PATH) -> dict[str, Any]:
    """The list of the lane, in the form of worklist.make."""
    more = list(more)
    # What stands on its own list follows from CISA's list and the large file of Debian. What else it asks about single flaws only sorts them.
    own = worklist.make(content, day, lambda url: ask(url) if url in (worklist.KEV, worklist.DEBIAN_TRACKER_DATA_URL) else None, more=more, most=0)["own"]
    some, left = batches(content, day, own, more, path)
    work = candidates(some, room(content, day, more, most))
    return {"day": day.isoformat(), "lane": "backlog", "made": read(path)[0]["made"], "work": [asdict(one) for one in work], "spare": [], "by_code": [], "left": left,
            "waits": [{"program": b["program"], "condition": b["condition"], "score": b["score"], "missing": b["missing"], "flaws": [one["id"] for one in b["flaws"]]} for b in some if b["missing"]],
            "later": sum(len(b["flaws"]) for b in some if not b["missing"]) - len(work)}  # fmt: skip


def text(document: dict[str, Any], most: int = 10) -> str:
    out = [f"Work of the lane backlog, {document['day']}. Its list is of {document['made']}."]
    out += [f"{number}. {one['id']} ({one['source']}). {one['why']}. Lab: {', '.join(one['lab'])}" for number, one in enumerate(document["work"], 1)]
    if not document["work"]:
        out.append("Nothing of it can be built with what the engine and the lab have today, or today has its checks already.")
    if document["later"]:
        out.append(f"{document['later']} more can be built, and there is no place for them today.")
    waits = document["waits"]
    if waits:
        out.append(f"{sum(len(one['flaws']) for one in waits)} flaws wait for something that somebody has to build first. What counts most, and what it waits for:")
        out += [f"- {one['program']}{': ' + one['condition'] if one['condition'] else ''} ({len(one['flaws'])} {'flaw' if len(one['flaws']) == 1 else 'flaws'}, score {one['score']}): {', '.join(one['missing'])}" for one in waits[:most]]
    out.append("; ".join(f"{count} {why}" for why, count in document["left"].items()) + ".")
    return "\n".join(out)
