"""windows-updates and microsoft-flaws: what Microsoft says about its updates and about its flaws.

windows-updates has one line for each KB number of Windows 10, 11 and Server
2016 to 2025: its kind, its day, its build on every release, what it replaces
and whether it needs a restart. The builds are from the pages of release health
and the release notes for hotpatches, the rest from the monthly documents
(provaforge/microsoft).

microsoft-flaws has one line for each flaw: whether it is attacked, what has to
be done beside the update, and what limits it, in Microsoft's words.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

from ..cvelist.windows import RELEASES
from ..microsoft import builds, health
from ..microsoft.health import Build
from ..microsoft.months import Flaw
from ..microsoft.steps import step
from .model import Made, day, put, text

HELP = "https://support.microsoft.com/help/"
PACKAGE, BESIDE, STACK = "package", "beside a hotpatch", "servicing stack"
RELEASE_OF = {builds.Place(r, ()).where: r.key for r in RELEASES}
MAX_TEXTS = 4


def _systems(number: str, places: list[Build], known: dict[builds.Where, builds.History]) -> list[dict[str, Any]]:
    out = []
    for build in sorted(places, key=lambda b: RELEASE_OF[(b.family, b.line)]):
        where = (build.family, build.line)
        # 20348.1251 is a cumulative update and a hotpatch with two KB numbers. The pages tell which is which only by the kind.
        base = known[where].baseline(build.number) if build.kind == health.HOTPATCH else -1
        out.append(put(
            {"release": RELEASE_OF[where], "build": f"{build.line}.{build.number}"}, month=build.month,
            baseline=f"{build.line}.{base}" if base >= 0 else None, installed_by_all=True if build.baseline else None,
        ))
    return out


def read_updates(pages: dict[tuple[str, int, int], Build], beside: dict[builds.Where, dict[str, str]], flaws: Iterable[Flaw]) -> Made:
    made = Made()
    known = builds.histories(pages, beside)
    places: dict[str, list[Build]] = defaultdict(list)
    for build in pages.values():
        for number in build.kbs if (build.family, build.line) in RELEASE_OF else ():
            places[number].append(build)
    said: dict[str, Counter[str]] = defaultdict(Counter)
    replaces: dict[str, set[str]] = defaultdict(set)
    alone: dict[str, tuple[str, set[str], str]] = {}  # packages: kind, releases, first month
    for flaw in flaws:
        for update in flaw.updates:
            spots = [spot for product in update.products if (spot := builds.place(product))]
            if not spots or not update.kb:
                continue
            made.entries += 1
            said[update.kb][update.restart or "not said"] += 1
            replaces[update.kb].update(update.replaces)
            for spot in spots:
                history = known.get(spot.where)
                if update.kb in places or history is None:
                    continue
                kind = BESIDE if update.kb in history.beside else STACK if "servicingstack" in update.kind.lower().replace(" ", "") else PACKAGE
                _, releases, month = alone.setdefault(update.kb, (kind, set(), flaw.month))
                releases.add(spot.release.key)
                alone[update.kb] = (kind, releases, min(month, flaw.month))
    for number, found in places.items():
        kinds = {b.kind for b in found}
        restart = said[number].most_common(1)[0][0] if number in said else None
        made.add(put(
            {"id": number, "kind": found[0].kind if len(kinds) == 1 else health.MONTHLY if health.MONTHLY in kinds else sorted(kinds)[0], "url": HELP + number},
            released=min((b.day for b in found if b.day), default=None), restart=restart if restart != "not said" else None,
            replaces=sorted(replaces[number] - {number}), systems=_systems(number, found, known),
        ))
    for number, (kind, releases, month) in alone.items():
        restart = said[number].most_common(1)[0][0]
        made.add(put(
            {"id": number, "kind": kind, "url": HELP + number}, restart=restart if restart != "not said" else None, replaces=sorted(replaces[number] - {number}),
            systems=[{"release": r, "month": month} for r in sorted(releases)],
        ))
    return made


def read_flaws(flaws: Iterable[Flaw]) -> Made:
    made = Made()
    for flaw in flaws:
        made.entries += 1
        line = put(
            {"id": flaw.id, "title": text(flaw.title, 200) or f"CVE-{flaw.id}"}, part=text(flaw.part, 120), writer=text(flaw.writer, 60), published=day(flaw.published), changed=day(flaw.changed),
            exploited=flaw.exploited, disclosed=flaw.disclosed, expected=text(flaw.expected, 80), step=text(step(flaw), 420),
            no_update=[text(name, 160) for name in flaw.without][:12],
            mitigations=[text(words, 700) for words in flaw.mitigations][:MAX_TEXTS], workarounds=[text(words, 700) for words in flaw.workarounds][:MAX_TEXTS],
        )
        have = made.lines.get(flaw.id)
        if have is None:
            made.add(line)
        else:  # an early document and the one of the month can name the same flaw
            made.notes.add("a flaw stands in two monthly documents, the later one counts", f"CVE-{flaw.id}")
            made.lines[flaw.id] = {**have, **line}
    return made


def newest(lines: dict[str, dict[str, Any]], release: str) -> dict[str, Any] | None:
    """The cumulative update with the highest build of a release, as {"id", "build", "released"}."""
    found = [
        (int(system["build"].partition(".")[2]), line, system) for line in lines.values() if line["kind"] in (health.MONTHLY, health.EXTRA, health.PREVIEW)
        for system in line["systems"] if system["release"] == release and "build" in system
    ]  # fmt: skip
    if not found:
        return None
    _, line, system = max(found, key=lambda f: f[0])
    return {"id": line["id"], "build": system["build"], "released": line.get("released")}
