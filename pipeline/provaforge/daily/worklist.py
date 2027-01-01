"""What a run works on, in the order that docs/RUN-PROMPTS.md gives, and why.

    1 kev        new in CISA's list of attacked flaws
    2 reports    called exploited in the threat reports of the owner
    3 condition  the next flaw of a condition that decides about many (conditions.yaml)
    4 attacked   attacked for longer, and no check says more than the version

A flaw that is settled in content/ledger.jsonl or has a check is left out. For the
others the trackers of Debian and Ubuntu say whether a package has the program. When not,
the lab cannot build it, so it is not offered, and the list says so: an appliance or
a program of Windows is found by its version, and a check of this kind cannot be
proven here.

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

HERE = Path(__file__).resolve().parent
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE = re.compile(r"\bCVE-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11})\b")
ATTACKED = re.compile(r"(?i)exploited|in the wild|under attack|attackers? (?:use|are using)|actively used")
ORDER = ("wrong", "changed", "kev", "reports", "condition", "attacked")
MOST = 6  # flaws in one run
FIRST_LOOK = 21  # days that the first run looks back
ASK = 60  # flaws that Ubuntu is asked about in one run at most


@dataclass
class Candidate:
    id: str
    source: str  # the word of the ledger
    why: str
    packages: dict[str, list[str]] = field(default_factory=dict)  # distribution to source packages
    lab: list[str] = field(default_factory=list)  # programs of these packages that the lab has a recipe for


def handled(content: Path, day: date) -> set[str]:
    """Flaws that are settled: a check is there, the ledger says "out", or it was put off and its day has not come."""
    out = {p.stem for p in (content / "detections").glob("*.json")} | {p.stem for p in (content / "added" / "detections").glob("*.json")}
    for name, entry in ledger.last(ledger.read(content / "ledger.jsonl")).items():
        if entry["state"] != "put_off" or entry.get("again", "9999") > day.isoformat():
            out.add(name)
        else:
            out.discard(name)
    return out


def last_run(content: Path) -> date | None:
    days = [entry["day"] for entry in ledger.read(content / "ledger.jsonl") if entry["from"] == "kev"]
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


def of_conditions(done: set[str]) -> list[Candidate]:
    """The next flaw of each condition, the one that decides about the most flaws first. One that has a check already comes later."""
    groups = yaml.safe_load((HERE / "conditions.yaml").read_text(encoding="utf-8"))["conditions"]
    out = []
    for group in groups:
        rest = [name for name in group["flaws"] if name not in done]
        if rest:
            out.append((len(rest) == len(group["flaws"]), Candidate(rest[0], "condition", f"{group['what']}. {len(rest)} flaws hang on it. Form: {group['shape']}", {"debian": [group["package"]]})))
    return [candidate for _, candidate in sorted(out, key=lambda pair: not pair[0])]


def by_flaw(tracker: dict[str, Any], wanted: set[str]) -> dict[str, list[str]]:
    """The source packages of Debian for these flaws, from its one large file. The steps research and rows need the same file."""
    out: dict[str, list[str]] = {}
    for package, flaws in tracker.items():
        for name in flaws.keys() & wanted:
            out.setdefault(name, []).append(package)
    return out


def of_ubuntu(name: str, ask: Callable[[str], Any]) -> list[str]:
    record = ask(f"https://api.osv.dev/v1/vulns/UBUNTU-{name}")
    return sorted({str((a.get("package") or {}).get("name", ""))[:80] for a in (record or {}).get("affected") or []} - {""})[:20]


# The source packages of the programs that the lab has a recipe for. A test compares the names with recipes.yaml.
SOURCES = {
    "sshd": r"openssh", "ssh": r"openssh", "nginx": r"nginx", "httpd": r"apache2|httpd", "smbd": r"samba", "samba": r"samba", "squid": r"squid3?", "miniserv": r"webmin", "cups-browsed": r"cups-filters|cups-browsed",
    "mongod": r"mongodb(-org-server)?", "postfix": r"postfix", "kernel": r"linux(-.+)?",
}  # fmt: skip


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


def make(content: Path, day: date, ask: Callable[[str], Any], *, reports: Iterable[Path] = (), first: Iterable[Candidate] = (), most: int = MOST) -> dict[str, Any]:
    """{"day", "since", "work", "not_here", "later"}. "first" are the older checks that a weekly run has to open again."""
    done = handled(content, day)
    since = (last_run(content) or day - timedelta(days=FIRST_LOOK)) - timedelta(days=2)
    catalogue = ask(KEV)
    tracker = ask(DEBIAN_TRACKER_DATA_URL)
    groups = [list(first), of_kev(catalogue, since), of_reports(reports, since - timedelta(days=5)), of_conditions(done), of_kev(catalogue, since, older=True)]
    debian = by_flaw(tracker, {one.id for group in groups for one in group})
    work: list[Candidate] = []
    weaker: list[Candidate] = []
    absent: list[Candidate] = []
    seen: set[str] = set()
    asked = left = 0
    for group in groups:
        for one in group:
            if one.id in seen or one.id in done and one.source not in ("changed", "wrong"):
                continue
            seen.add(one.id)
            if len(work) >= most:
                left += 1
                continue
            if one.id in debian:
                one.packages = {"debian": sorted(debian[one.id])}
            elif not one.packages:
                if asked >= ASK:
                    left += 1
                    continue
                asked += 1
                if found := of_ubuntu(one.id, ask):
                    one.packages = {"ubuntu": found}
            if not one.packages:
                absent.append(one)
                continue
            one.lab = recipes_for(one.packages)
            (work if one.lab else weaker).append(one)
    # A flaw without a recipe is offered when there is room: its page may name a program that the lab has.
    work += weaker[: max(0, most - len(work))]
    return {"day": day.isoformat(), "since": since.isoformat(), "work": [asdict(c) for c in work], "no_recipe": [asdict(c) for c in weaker if c not in work], "not_here": [asdict(c) for c in absent], "later": left}


def put_off(document: dict[str, Any], run: str, content: Path, again_after: int = 90) -> int:
    """One line in the ledger for each flaw that was looked up and is in no package, so that it is not looked up every day."""
    day, count = date.fromisoformat(document["day"]), 0
    for one in document["not_here"]:
        ledger.add({"id": one["id"], "day": document["day"], "run": run, "from": one["source"], "state": "put_off",
                    "why": "Neither Debian nor Ubuntu has the program in a package, so the lab cannot build it. The scanner compares its version where it can read one.",
                    "needs": ["a-product-for-the-lab"], "again": (day + timedelta(days=again_after)).isoformat()}, content / "ledger.jsonl")  # fmt: skip
        count += 1
    return count


def text(document: dict[str, Any]) -> str:
    out = [f"Work of {document['day']}. Attacked flaws are new from {document['since']} on."]
    for number, one in enumerate(document["work"], 1):
        names = ", ".join(f"{d}: {' '.join(p[:4])}" for d, p in one["packages"].items())
        out.append(f"{number}. {one['id']} ({one['source']}). {one['why']}. {names}. Lab: {', '.join(one['lab']) or 'no recipe'}")
    out.append(f"{len(document['not_here'])} are in no package of Debian or Ubuntu, {len(document['no_recipe'])} have no recipe in the lab, {document['later']} wait for another day.")
    return "\n".join(out)


def read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
