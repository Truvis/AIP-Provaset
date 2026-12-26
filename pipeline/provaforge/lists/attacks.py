"""The lists about attacks as attacks/<feed>.jsonl.gz, the form that the console reads (docs/ATTACK_LISTS.md).

One file for each source, like those that "provaforge bundle" makes from CISA,
the CVE records and ATT&CK. The first line names the source, its address, how
old the data is and the day on which it was asked. The other lines are those of
the list, letter by letter.

Nothing here becomes "not attacked". A file holds what was said, and a flaw that
it does not name has no line.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .. import schemas
from ..bundles import files
from ..bundles.model import FeedError
from ..util import PipelineError
from .use import Lists

# feed: (list, the address for a person, what a page has to say beside the data)
FEEDS: dict[str, tuple[str, str, str]] = {
    "eu-kev": (
        "attacked-eu", "https://github.com/enisaeu/CNW/blob/main/eukev/README.md",
        "Reported by the CSIRTs network of the EU, by ENISA or by the maker. The day is that of the report and not of the first attack.",
    ),
    "exploit-db": ("exploit-db", "https://www.exploit-db.com/", "Entries of Exploit-DB. Provaset names the site and the day and never links to code."),
    "poc-in-github": (
        "exploit-repositories", "https://github.com/nomi-sec/PoC-in-GitHub",
        "Repositories that name the flaw. Nobody has looked into them, and many are empty, wrong or harmful. They are no proof that code is public.",
    ),
    "first-epss": (
        "exploit-forecast", "https://www.first.org/epss/",
        "EPSS of FIRST, a forecast for the next 30 days. A low number never says that a flaw is not attacked. Numbers of two versions do not compare.",
    ),
}


def path_of(feed: str) -> str:
    return f"attacks/{feed}.jsonl.gz"


def header(feed: str, entry_head: dict[str, Any]) -> dict[str, Any]:
    _, url, notice = FEEDS[feed]
    sources = entry_head["sources"]
    head = {
        "kind": "attacks", "schema_version": files.FORMAT, "feed": feed, "feed_time": min(s["time"] for s in sources), "url": url,
        "licence": "; ".join(dict.fromkeys(f"{s['licence']}, {s['licence_url']}" for s in sources))[:200], "read_on": entry_head["read_on"], "notice": notice,
    }
    return {**head, **({"version": entry_head["version"]} if "version" in entry_head else {})}


def write(lists: Lists, out: Path, wanted: Callable[[str], bool] = lambda cve: True) -> list[dict[str, Any]]:
    """Write one file per list that is there. wanted chooses among the CVEs, without "CVE-". Returns the index entries."""
    out = Path(out)
    target = out / "attacks"
    if target.exists() and any(p.name not in {Path(path_of(f)).name for f in FEEDS} for p in target.iterdir()):
        raise PipelineError(f"{target} holds files that this command did not make. It is not overwritten")
    entries = []
    for feed, (name, _, _) in FEEDS.items():
        if not lists.has(name):
            continue
        head = header(feed, lists.head(name))
        lines = [line for cve, line in lists.lines(name).items() if wanted(cve)]
        if not lines:
            continue
        errors = schemas.schema_errors(schemas.LIST_REF + "#/$defs/attacks_header", head)
        if errors:
            raise FeedError(f"{feed}: the header does not have the agreed form: {errors[0]}")
        raw = b"\n".join([files.dump(head), *map(files.dump, lines)]) + b"\n"
        entries.append(files.write(out, path_of(feed), raw, len(lines), head))
    if not entries:
        raise PipelineError(f"{lists.directory} has none of the lists {', '.join(name for name, _, _ in FEEDS.values())}. Run provaforge lists build first")
    return entries
