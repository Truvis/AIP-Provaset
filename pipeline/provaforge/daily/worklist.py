"""What a run works on, in the order that docs/RUN-PROMPTS.md gives, and why.

    changed, wrong   older checks that a weekly run has to open again
    kev              new in CISA's list of attacked flaws
    reports          called exploited in the threat reports of the owner
    test             attacked, and its door can be tried without harm (doors.yaml)
    due              put off earlier, and its day or what it needed has come
    attacked         attacked for longer, and no check says more than the version. First what the lab can
                     start, then programs without a recipe, then flaws that no Debian of today ever had
    condition        the next flaw of a condition that decides about many (conditions.yaml)

Flaws that attackers use and that can be built or tested with what is here come first.
No group takes all places of a day: PLACES says how many each may have. What is left
over goes to attacked flaws, and never to conditions.

Beside the flaws the list can name one job about the kernel ("build", readings.py): Debian has a new build, and what
was read about flaws of the last one could not all be carried to it. It is one job for a build, and takes no place.

A flaw that is settled in the ledger or has a check is left out, and the ledger of a
branch that is not in main yet counts as well. What can be settled by code takes no
place: a program that is in no package and whose door nobody can try, a browser, a test
that needs a phrase which the engine does not have. put_off() writes their lines.

From a report only the numbers of flaws are taken, and only from lines that speak of
an attack. Nothing else of a report reaches this repository.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

from .. import ledger
from ..config import DEBIAN_TRACKER_DATA_URL
from ..util import PipelineError, parse_json
from . import doors

HERE = Path(__file__).resolve().parent
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE = re.compile(r"\bCVE-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11})\b")
ATTACKED = re.compile(r"(?i)exploited|in the wild|under attack|attackers? (?:use|are using)|actively used")
MOST = 6  # flaws in one run
# How many places of a day a group may have. None: as many as there are.
PLACES = {"first": None, "kev": None, "reports": None, "test": 2, "due": 2, "attacked": None, "attacked kernel": 2, "condition of the kernel": 1, "condition": 1, "test without a program": 1, "attacked without a recipe": None}
SPARE = 4  # more flaws of conditions. They are only looked at when the pages of the first one name no condition
SOON = 7  # days until a new attacked flaw for which no place was left is offered again
FIRST_LOOK = 21  # days that the first run looks back
ASK = 60  # flaws that Ubuntu is asked about in one run at most


@dataclass
class Candidate:
    id: str
    source: str  # the word of the ledger
    why: str
    packages: dict[str, list[str]] = field(default_factory=dict)  # distribution to source packages
    lab: list[str] = field(default_factory=list)  # programs of these packages that the lab has a recipe for
    door: dict[str, str] = field(default_factory=dict)  # of doors.yaml: what a real test would try, and where the program comes from
    old: bool = False  # every Debian that the lab starts came out with the repair, so no machine with the flaw can be made from its packages


def handled(content: Path, day: date, more: Iterable[dict[str, Any]] = ()) -> set[str]:
    """Flaws that are settled: a check is there, the ledger says so, or it was put off and its day has not come.
    more: lines of branches of earlier runs that are not in main yet."""
    return _checks(content) | {name for name, entry in _book(content, more).items() if entry["state"] != "put_off" or entry["again"] > day.isoformat() and not needs_met(entry)}


def _checks(content: Path) -> set[str]:
    return {p.stem for p in (content / "detections").glob("*.json")} | {p.stem for p in (content / "added" / "detections").glob("*.json")}


def _book(content: Path, more: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The newest line of each flaw. On one day that of a branch counts, because it was written on top of those of main: a flaw that was
    due, and that a run has looked at whose request is still open, is not due a second time. "named" has the needs that an earlier line
    of the same flaw had already: when it was put off twice for one thing that is there, something else is missing."""
    out: dict[str, dict[str, Any]] = {}
    for line in sorted([*ledger.read(content / "ledger.jsonl"), *more], key=lambda line: line["day"]):
        before = out.get(line["id"], {})
        out[line["id"]] = line | {"named": [*before.get("named", []), *before.get("needs", [])]}
    return out


PRODUCT, RECIPE, PHRASE = "a-product-for-the-lab", "a-recipe-for-", "a-phrase-for-"  # the needs that code can look up again


def needs_met(entry: dict[str, Any]) -> bool:
    """Whether something that a flaw waited for is there by now: a recipe of the lab, or a phrase of the engine."""
    for need in set(entry.get("needs") or []) - set(entry.get("named") or []):
        wanted = need.removeprefix(RECIPE)  # the name of the program or of its package, whichever somebody wrote
        if need.startswith(RECIPE) and (wanted in SOURCES or recipes_for({"": [wanted]})) or need.startswith(PHRASE) and doors.phrase_there(need.removeprefix(PHRASE)):
            return True
    return False


def last_run(content: Path, more: Iterable[dict[str, Any]] = ()) -> date | None:
    """The last day on which the daily run has looked at CISA's list. What another run has written says nothing about that: with its day, flaws of the days between were never new. The same holds for a daily run that has claimed its flaws and died."""
    days = [entry["day"] for entry in [*more, *ledger.read(content / "ledger.jsonl")] if entry["from"] == "kev" and entry["run"] == "daily" and not entry.get("claimed")]
    return date.fromisoformat(max(days)) if days else None


def of_kev(catalogue: dict[str, Any], since: date, *, older: bool = False) -> list[Candidate]:
    out = []
    for entry in catalogue["vulnerabilities"]:
        if (date.fromisoformat(entry["dateAdded"]) < since) is older:
            out.append((entry["dateAdded"], Candidate(entry["cveID"], "attacked" if older else "kev", f"CISA lists it as attacked since {entry['dateAdded']}")))
    return [candidate for _, candidate in sorted(out, key=lambda pair: pair[0], reverse=True)]


def of_reports(places: Iterable[Path], since: date) -> list[Candidate]:
    """Flaws that a line of a report calls attacked. A file whose name has an older day is not read."""
    found: dict[str, None] = {}
    for place in places:
        files = sorted(p for p in place.rglob("*") if p.suffix in (".md", ".txt", ".json", ".jsonl")) if place.is_dir() else [place]
        for path in files:
            day = re.search(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", path.name)
            if ".git" in path.parts or path.stat().st_size > 20 << 20 or day and day[0] < since.isoformat():
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if ATTACKED.search(line):
                    found |= dict.fromkeys(CVE.findall(line))
    return [Candidate(name, "reports", "A threat report calls it exploited") for name in found]


def conditions() -> list[dict[str, Any]]:
    return yaml.safe_load((HERE / "conditions.yaml").read_text(encoding="utf-8"))["conditions"]


def of_conditions(done: set[str], kernel: bool = True) -> list[Candidate]:
    """The next flaws of each condition that the lab can prove, in turn: the condition of which the fewest were looked at comes first, and among those the largest."""
    out = []
    for size, group in enumerate(conditions()):
        if group.get("no_lab") or (group["package"] == "linux") is not kernel:
            continue
        rest = [name for name in group["flaws"] if name not in done]
        why = f"{group['what']}. {len(rest)} flaws hang on it. Form: {group['shape']}"
        out += [((len(group["flaws"]) - len(rest) + number, size), Candidate(name, "condition", why, {"debian": [group["package"]]})) for number, name in enumerate(rest)]
    return [candidate for _, candidate in sorted(out, key=lambda pair: pair[0])]


def of_doors(done: set[str], have: set[str], *, program: bool) -> list[Candidate]:
    """Attacked flaws for a real test, the newest first. program: whether the program can be had for nothing. Of these the ones whose page the engine knows come first."""
    out = []
    for one in doors.known().values():
        if one["id"] in have or one["id"] in done or ("get" in one) is not program or one["test"] == "phrase" and not doors.phrase_there(one["needs"].removeprefix(PHRASE)):
            continue
        get = f"The program: {one['get']}" if program else "Nobody here has the program. Look whether the maker gives an image or a trial without a login"
        later = "" if one["test"] == "today" else ". The engine asks for this page only after a person has read the test"
        out.append((program and one["test"] != "today", Candidate(one["id"], "test", f"Attacked, and a test without harm is possible: {one['door']} ({one['step']}){later}. {get}", door=one)))
    return [candidate for _, candidate in sorted(out, key=lambda pair: pair[0])]


def of_due(content: Path, day: date, more: Iterable[dict[str, Any]] = ()) -> tuple[list[Candidate], list[Candidate]]:
    """(to be offered, to be looked up by code) of what was put off and whose day or need has come."""
    offered, lookup = [], []
    there = _checks(content)
    for name, entry in _book(content, more).items():
        if entry["state"] != "put_off" or name in there or entry["run"] in ledger.LANES:  # a lane takes up again what it has put off
            continue
        met = needs_met(entry)
        if not met and entry["again"] > day.isoformat():
            continue
        why = f"Put off on {entry['day']}: {entry['why'][:200]} " + ("What it needed is there now." if met else "Its day has come.")
        by_code = not met and any(need == PRODUCT or need.startswith(PHRASE) for need in entry.get("needs") or [])
        (lookup if by_code else offered).append((not met, entry["again"], Candidate(name, entry["from"], why, door=doors.known().get(name, {}))))
    return tuple([one for _, _, one in sorted(some, key=lambda x: x[:2])] for some in (offered, lookup))  # type: ignore[return-value]


def by_flaw(tracker: dict[str, Any], wanted: set[str]) -> dict[str, list[str]]:
    """The source packages of Debian for these flaws, from its one large file. The steps research and rows need the same file."""
    out: dict[str, list[str]] = {}
    for package, flaws in tracker.items():
        for name in flaws.keys() & wanted:
            out.setdefault(name, []).append(package)
    return out


def too_old(tracker: dict[str, Any], name: str, packages: list[str]) -> bool:
    """Whether the repair is older than every Debian that the tracker still has: then no release ever had a build before it. The lab takes a
    build of the same series only (on_demand.last_without), because another one does not fit into the release. Not known is not too old."""
    found = [(package, (tracker[package].get(name) or {}).get("releases") or {}) for package in packages if package in tracker]
    seen = False
    for _, releases in found:
        for release in releases.values():
            fixed, now = str(release.get("fixed_version") or ""), next(iter((release.get("repositories") or {}).values()), "")
            if release.get("status") != "resolved" or not fixed or fixed == "0" or not now:
                return False
            seen = True
            if _series(fixed) == _series(str(now)) and fixed != now:
                return False
    return seen


def _series(version: str) -> list[str]:
    return re.findall(r"[0-9]+", version.rpartition(":")[2])[:2]


def of_ubuntu(name: str, ask: Callable[[str], Any]) -> list[str]:
    record = ask(f"https://api.osv.dev/v1/vulns/UBUNTU-{name}")
    return sorted({str((a.get("package") or {}).get("name", ""))[:80] for a in (record or {}).get("affected") or []} - {""})[:20]


# The source packages of the programs that the lab has a recipe for. A test compares the names with recipes.yaml.
SOURCES = {
    "sshd": r"openssh", "ssh": r"openssh", "nginx": r"nginx", "httpd": r"apache2|httpd", "smbd": r"samba", "samba": r"samba", "squid": r"squid3?", "miniserv": r"webmin", "cups-browsed": r"cups-filters|cups-browsed",
    "mongod": r"mongodb(-org-server)?", "postfix": r"postfix", "kernel": r"linux(-.+)?",
}  # fmt: skip


# Programs that a person opens. They answer nobody, so there is no door to try and no setting of a server to read. The version decides.
BROWSERS = re.compile(r"chromium|firefox(-esr)?|thunderbird|webkit2gtk|wpewebkit|qtwebengine-opensource-src|qt6-webengine")


def recipes_for(packages: dict[str, list[str]]) -> list[str]:
    """The programs of these packages that the lab can start."""
    names = {n for found in packages.values() for n in found}
    return sorted(program for program, pattern in SOURCES.items() if any(re.fullmatch(pattern, n) for n in names))


def online(work: Path) -> Callable[[str], Any]:
    from ..config import FEED_HOSTS, HostPolicy
    from ..fetch import FetchError, HttpFetcher
    from ..workdir import WorkDir

    fetcher = HttpFetcher(policy=HostPolicy(feed_hosts=FEED_HOSTS), cache_dir=WorkDir(work).http_cache, offline=False)

    def ask(url: str) -> Any:
        try:
            return parse_json(fetcher.get(url, max_bytes=256 << 20, purpose="feed").body)
        except FetchError as exc:
            if exc.status == 404:
                return None
            raise PipelineError(f"{url}: {exc}") from exc

    return ask


def once(ask: Callable[[str], Any]) -> Callable[[str], Any]:
    """Asks for each address one time, so that a list can be made again in the same minute."""
    there: dict[str, Any] = {}

    def again(url: str) -> Any:
        if url not in there:
            there[url] = ask(url)
        return there[url]

    return again


def make(content: Path, day: date, ask: Callable[[str], Any], *, reports: Iterable[Path] = (), first: Iterable[Candidate] = (), more: Iterable[dict[str, Any]] = (), most: int = MOST) -> dict[str, Any]:
    """{"day", "since", "work", "spare", "by_code", "later"}. first: the older checks that a weekly run has to open again. more: lines of branches that are not in main yet.

    Each place goes to the first group that has somebody left and is below its number. by_code has (flaw, line for the ledger)."""
    more = list(more)
    done = handled(content, day, more)
    since = (last_run(content, more) or day - timedelta(days=FIRST_LOOK)) - timedelta(days=2)
    catalogue = ask(KEV)
    tracker = ask(DEBIAN_TRACKER_DATA_URL)
    have = doors.tested(content)
    due, lookup = of_due(content, day, more)
    new, old = of_kev(catalogue, since), of_kev(catalogue, since, older=True)
    everybody = [*first, *new, *of_reports(reports, since - timedelta(days=5)), *lookup, *due, *old]
    debian = by_flaw(tracker, {one.id for one in everybody} | doors.known().keys())
    by_code: dict[str, tuple[Candidate, dict[str, Any]]] = {}
    groups: dict[str, list[Candidate]] = {name: [] for name in PLACES}
    asked = 0
    seen: set[str] = set()
    waits: list[str] = []
    offered_as_test = {one.id for one in of_doors(done, have, program=True)}

    def sort(one: Candidate, group: str) -> None:
        nonlocal asked
        again = group in ("first", "due")
        if one.id in seen or one.id in done and not again:
            return
        seen.add(one.id)
        one.door = one.door or doors.known().get(one.id, {})
        if one.id in debian:
            one.packages = {"debian": sorted(debian[one.id])}
        elif group != "attacked" and not one.packages and not one.door:
            if asked >= ASK:  # nobody knows yet whether Ubuntu has it, so no line says so
                waits.append(one.id)
                return
            asked += 1
            if found := of_ubuntu(one.id, ask):
                one.packages = {"ubuntu": found}
        one.lab = recipes_for(one.packages)
        one.old = too_old(tracker, one.id, one.packages.get("debian", []))
        names = {name for some in one.packages.values() for name in some}
        if again:
            groups[group].append(one)
        elif names and all(BROWSERS.fullmatch(name) for name in names):
            if group != "attacked":
                by_code[one.id] = (one, {"state": "out", "why": f"A person opens this program ({sorted(names)[0]}), and it answers nobody. So there is no door to try and no setting of a server to read, and the version decides."})
        elif one.door.get("test") == "phrase" and not doors.phrase_there(one.door["needs"].removeprefix(PHRASE)) and not one.lab:
            by_code[one.id] = (one, {"needs": [one.door["needs"]], "why": f"A test without harm is possible ({one.door['door']}), and the engine lacks the step: {one.door['step']}."})
        elif one.id in offered_as_test and not one.lab:
            pass  # it has its place in the group of tests
        elif one.door and not one.lab and "get" not in one.door:
            pass  # the same, among those for which nobody has the program
        elif not one.packages:
            if group != "attacked":  # of the older ones nobody writes a line, because there are more than a thousand
                by_code[one.id] = (one, {"needs": [PRODUCT], "why": "Neither Debian nor Ubuntu has the program in a package, and no test without harm is known for it. So nothing of it can be built here. The scanner compares its version where it can read one."})
        elif not one.lab or one.old:
            groups["attacked without a recipe"].append(one)
        elif group == "attacked" and one.lab == ["kernel"]:
            groups["attacked kernel"].append(one)
        else:
            groups[group].append(one)

    for one in first:
        sort(one, "first")
    for one in due:
        sort(one, "due")
    for one in new:
        sort(one, "kev")
    for one in of_reports(reports, since - timedelta(days=5)):
        sort(one, "reports")
    for one in lookup:  # takes no place: code looks again whether the program is in a package by now
        one.door = doors.known().get(one.id, {})
        sort(one, "kev")
    for one in old:
        sort(one, "attacked")
    groups["attacked kernel"].sort(key=lambda one: one.id in have)
    groups["attacked without a recipe"].sort(key=lambda one: one.old)
    groups["test"] = of_doors(done, have, program=True)
    groups["test without a program"] = of_doors(done, have, program=False)
    groups["condition of the kernel"], groups["condition"] = of_conditions(done), of_conditions(done, kernel=False)
    work, taken = _places(groups, most)
    spare = [one for one in groups["condition of the kernel"] if one.id not in taken][:SPARE] if any(one.source == "condition" for one in work) else []
    # A new attacked flaw for which there was no place has its line on the same day, and comes back in a week.
    for one in new:
        if one.id in seen and one.id not in taken and one.id not in by_code and one.packages:
            name = re.sub(r"[^a-z0-9]+", "-", next(iter(one.packages.values()))[0].lower()).strip("-")[:60]
            why = "every Debian of the lab came out with the repair" if one.lab and one.old else "the lab has a recipe" if one.lab else "the lab has no recipe"
            by_code[one.id] = (one, {**({} if one.lab else {"needs": [f"{RECIPE}{name}"]}), "again": (day + timedelta(days=SOON)).isoformat(), "why": f"New in CISA's list, in the package {name}: {why}. There was no place for it today, and nobody has looked at it yet."})
    later = len(waits) + sum(one.id not in taken for some in groups.values() for one in some)
    return {"day": day.isoformat(), "since": since.isoformat(), "work": [asdict(c) for c in work], "spare": [asdict(c) for c in spare], "by_code": [{"id": one.id, "from": one.source, **line} for one, line in by_code.values()], "later": later,
            "own": sorted({one.id for some in groups.values() for one in some} | by_code.keys() | set(waits))}  # everything that stands on this list on some day: no lane takes it


def _places(groups: dict[str, list[Candidate]], most: int) -> tuple[list[Candidate], set[str]]:
    work: list[tuple[int, Candidate]] = []
    taken: set[str] = set()

    def take(group: str, limit: int | None) -> None:
        count = 0
        for one in groups[group]:
            if len(work) >= most or limit is not None and count >= limit:
                return
            if one.id not in taken:
                taken.add(one.id)
                work.append((list(PLACES).index(group), one))
                count += 1

    for group, limit in PLACES.items():
        take(group, limit)
    for group in PLACES:  # places that are left over. Conditions get none of them, or the month belongs to them
        if not group.startswith("condition"):
            take(group, None)
    return [one for _, one in sorted(work, key=lambda pair: pair[0])], taken


def put_off(document: dict[str, Any], run: str, content: Path) -> int:
    """The lines of the flaws that code has settled, so that none of them is looked up again every day."""
    day = date.fromisoformat(document["day"])
    for one in document["by_code"]:
        line = {"day": document["day"], "run": run, "state": "put_off", **one}
        if line["state"] == "put_off":
            line.setdefault("again", (day + timedelta(days=ledger.AGAIN)).isoformat())
        ledger.add(line, content / "ledger.jsonl")
    return len(document["by_code"])


def sift(document: dict[str, Any], work: Path, content: Path, run: str, taken: Callable[[str, str], bool] = lambda name, source: False) -> tuple[dict[str, Any], list[str]]:
    """Takes out the flaws of conditions whose pages do not name the condition, before anybody reads them. The step research has to have run
    for the work and the spare ones. taken: whether another run has a spare one by now. Returns the list as it is now, and what was put off."""
    words = {name: group["named"] for group in conditions() if "named" in group for name in group["flaws"]}
    told, kept, spare = [], [], list(document["spare"])

    def names_it(one: dict[str, Any]) -> bool:
        from ..forge.front import pages

        try:
            _, given = pages.load(work, one["id"])
        except PipelineError:
            return True  # nobody has its pages, so nobody knows. The step read says so
        return not given or any(re.search(words[one["id"]], page["text"], re.I) for page in given)

    def next_() -> dict[str, Any] | None:
        while spare:
            if not taken(spare[0]["id"], spare[0]["source"]):
                return spare.pop(0)
            spare.pop(0)
        return None

    for one in document["work"]:
        while one is not None and one["source"] == "condition" and one["id"] in words and not names_it(one):
            ledger.add({"id": one["id"], "day": document["day"], "run": run, "from": "condition", "state": "put_off", "needs": ["a-page-that-names-the-condition"], "again": (date.fromisoformat(document["day"]) + timedelta(days=ledger.AGAIN)).isoformat(),
                        "why": f"No page names the condition under which it was sorted ({one['why'].split('. ')[0]}), so there is nothing to read."[:500]}, content / "ledger.jsonl")  # fmt: skip
            told.append(one["id"])
            one = next_()
        if one is not None:
            kept.append(one)
    return document | {"work": kept, "spare": spare}, told


def text(document: dict[str, Any]) -> str:
    out = [f"Work of {document['day']}. Attacked flaws are new from {document['since']} on."]
    for number, one in enumerate(document["work"], 1):
        names = ", ".join(f"{d}: {' '.join(p[:4])}" for d, p in one["packages"].items()) + (", and every Debian here came out with the repair" if one["old"] else "")
        out.append(f"{number}. {one['id']} ({one['source']}). {one['why'].rstrip('.')}. {names + '. ' if names else ''}Lab: {', '.join(one['lab']) or ('a real test' if one['door'] else 'no recipe, look whether a real test is possible')}")
    if document["spare"]:
        out.append(f"Spare, in case that no page names the condition: {', '.join(one['id'] for one in document['spare'])}")
    if build := document.get("build"):
        out.append(f"The kernel: nobody could look whether a build waits for a reader ({build['failed']})" if "failed" in build else f"The kernel{', one job beside them (step 8a)' if build['open'] else ''}: {build['what']}")
    out.append(f"{len(document['by_code'])} were settled by code, {document['later']} wait for another day.")
    return "\n".join(out)


def read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
