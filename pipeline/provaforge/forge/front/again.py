"""The documents of the front half, made again from what stands before them: pages and rows from the evidence, claims from
the stored readings, the form from the claims. Nothing is asked and nothing is written.

A form, a claim or a row that somebody changed by hand, or that stayed behind from an earlier reading, differs from what
code makes of the same pages. The gate asks this before it believes the lab, because the lab shows that the check does what
the form says, and nobody but the readings says that the form is right.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...research import load_evidence
from ...rows import build_rows
from ...scope import load_scope
from ...util import PipelineError, read_json
from ...workdir import WorkDir
from .. import contracts, packets, upstream
from ..back.attacks.rows import before
from ..back.machine import FAMILY, MADE_AT, MANAGER, package
from ..packets import Answer
from . import chain, compare, manuals, other_builds, pages, published, vendor_rows
from .compare import Got

MAX = 300


def _got(folder: contracts.ForgeDir, packet: packets.Packet) -> Got | None:
    path = folder.readings / f"{packet.label}.json"
    if not path.is_file():
        return None
    kept = read_json(path)
    return Got(packet, Answer(kept["status"], kept["output"], kept.get("model") or "", kept.get("detail") or "", kept.get("usage") or {}), kept["way"])


def _plain(document: dict[str, Any]) -> dict[str, Any]:
    """Without what says by which rules and which model an answer was given, and when. That changes no claim."""
    out = {k: v for k, v in document.items() if k not in ("made_at", "readings")}
    return out | {"readings": [{k: r[k] for k in ("reader", "shape", "status")} for r in document.get("readings", [])]}


def claims(work: Path, cve: str) -> tuple[dict[str, Any] | None, list[str]]:
    """(claims.json as code makes it from the stored readings, what stands against the one that is there)."""
    folder = chain.forge_dir(work, cve)
    there = read_json(folder.claims)
    evidence, given = pages.load(work, cve)
    given = [*given, *manuals.load(folder.root / "manuals")]
    readings = [_got(folder, packets.reading(cve, given, label)) for label in packets.READERS]
    if None in readings:
        return None, ["the readings behind the claims are not there"]
    if packets.one_reading(*(got.answer.output for got in readings)):  # type: ignore[union-attr]
        return None, ["the two readings are one answer, word by word, so nobody has read the pages a second time"]
    made = compare.compare(cve, given, readings, made_at=there["made_at"], unread=pages.unread(evidence), rows=chain.base_rows(work, cve)["rows"])  # type: ignore[arg-type]
    if there.get("unknown_settings"):  # looked up in a manual, which is not asked again
        made["unknown_settings"] = there["unknown_settings"]
    answers = [got for packet in compare.questions(made, given) if (got := _got(folder, packet))]
    made = compare.settle(made, given, answers, chain.decisions(folder, made))
    if _plain(made) != _plain(there):
        names = [k for k in _plain(made) if _plain(made)[k] != _plain(there).get(k)]
        return made, [f"the claims are not those that the stored readings give ({', '.join(names)[:200]})"]
    return there, []


def form(work: Path, cve: str, document: dict[str, Any]) -> list[str]:
    """What stands against form.json when it is filled again from these claims."""
    folder = chain.forge_dir(work, cve)
    there, rows, evidence = read_json(folder.form), chain.base_rows(work, cve), load_evidence(Path(work), cve)
    maker, _ = chain.of_the_maker(evidence, cve)
    made = chain.form_of(document, rows, maker, made_at=there["made_at"])
    if made == there:
        return []
    slots = {s["slot"]: s["value"] for s in made["slots"]}
    other = [s["slot"] for s in there["slots"] if slots.get(s["slot"]) != s["value"]] + [name for name in slots if name not in {s["slot"] for s in there["slots"]}]
    return [f"the form is not the one that the claims fill: {', '.join(dict.fromkeys(other)) or ', '.join(k for k in made if made[k] != there.get(k))}"[:MAX]]


def rows(work: Path, cve: str, scanner: Any = None, lists: Path | None = None) -> list[str]:
    """What stands against the rows when they are made again from the feeds in the evidence. Rows are looked at in both directions:
    one that is missing hides a machine, and one that ends elsewhere calls a repaired machine open or an open one clean."""
    folder, evidence = chain.forge_dir(work, cve), load_evidence(Path(work), cve)
    base, there = chain.base_rows(work, cve), read_json(folder.rows)
    fresh = build_rows(evidence, load_scope(None))
    out = []
    if fresh["rows"] != base["rows"]:
        out.append(f"rows.json is not what the feeds say: {_first(fresh['rows'], base['rows'])}")
    maker, _ = chain.of_the_maker(evidence, cve)
    wanted = vendor_rows.add(fresh["rows"], maker)
    plain = [r for r in there["rows"] if not other_builds.is_second(r)]
    if _by_id(wanted) != _by_id(plain):
        out.append(f"the rows of the check are not those of the feeds and of the CVE record: {_first(wanted, plain)}")
    second = [r for r in there["rows"] if other_builds.is_second(r)]
    if not out and (second or (there.get("second_ranges") or {}).get("made")):
        try:
            more = _second(work, cve, fresh["rows"], read_json(folder.form), evidence, scanner, lists, there)
        except (published.PublishedError, PipelineError) as exc:
            return [f"the rows for builds of other releases cannot be made again: {exc}"[:MAX]]
        if _by_id(more) != _by_id(second):
            out.append(f"the rows for builds of other releases are not those that the lists of published versions give: {_first(more, second)}")
    return [text[:MAX] for text in out]


def _second(work: Path, cve: str, base: list[dict[str, Any]], filled: dict[str, Any], evidence: Any, scanner: Any, lists: Path | None, there: dict[str, Any]) -> list[dict[str, Any]]:
    """The second ranges, from the same lists as the first time: the cache of the work directory, else a directory with files."""
    maker, _ = chain.of_the_maker(evidence, cve)
    of_maker = {r["package"] for r in maker}
    packages = [c["package"] for c in contracts.slot_values(filled)["carriers"] if c["manager"] == "dpkg" and c["package"] not in of_maker]
    asked = scanner if not any("No scanner was asked" in note for note in there["second_ranges"]["notes"]) else None
    project = chain.project_of(read_json(chain.forge_dir(Path(work), cve).claims))
    problems = []
    for source in (published.Online(WorkDir(Path(work)).http_cache, offline=True), published.Files(lists) if lists else None):
        if source is None:
            continue
        try:
            found = other_builds.second_ranges(base, source, packages=packages or None, line=chain.development_line(evidence), scanner=asked, cve=cve, project=project)
        except published.PublishedError as exc:
            problems.append(str(exc))
            continue
        return [r for r in other_builds.add(base, found) if other_builds.is_second(r)]
    raise published.PublishedError("; ".join(problems)[:200])


def _by_id(some: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {r["id"]: {k: v for k, v in r.items() if k != "source"} for r in some}


def _first(wanted: list[dict[str, Any]], got: list[dict[str, Any]]) -> str:
    """The first row that differs, for whoever looks."""
    a, b = _by_id(wanted), _by_id(got)
    for name in [*a, *b]:
        if a.get(name) != b.get(name):
            say = lambda row: f"{row['status']} {row['introduced'] or ''}..{row['fixed'] or ''}" if row else "not there"  # noqa: E731 - one word for a row
            return f"{name}: {say(a.get(name))} by the feed, {say(b.get(name))} here"
    return "their order or their sources differ"


# --- the versions of the pages against the rows -----------------------------------


class Versions:
    """What the agreed versions of the pages say against the rows of a maker. asked: how many were asked, against: what is wrong,
    not_compared: versions of a branch for which no row was made."""

    def __init__(self) -> None:
        self.asked, self.against, self.not_compared = 0, [], []  # type: ignore[var-annotated]

    def line(self) -> str:
        return f"{self.asked} agreed versions were asked for the packages of the maker" + (f", and {len(self.not_compared)} could not be compared: {', '.join(self.not_compared[:4])}" if self.not_compared else "") + "."


def versions(document: dict[str, Any], rows_: list[dict[str, Any]], scanner: Any, detection: Path) -> Versions:
    """Asks the check about each version that two readings call affected or repaired, on every release for which the maker builds it.

    The rows of a distribution are compared with the pages one by one (compare.check_rows). Those of a maker come from the
    CVE record, hold for every build, and often nothing else names the package: a bound that is too low leaves an open server
    without a word.
    """
    out, questions = Versions(), []
    makers = [r for r in rows_ if vendor_rows.is_vendor(r)]
    if not makers:
        return out
    for claim in document["claims"]:
        if claim["state"] not in ("agreed", "settled") or claim["about"]["platform"] or claim["kind"] not in ("affected_range", "fixed_version") or not claim["versions"]:
            continue
        said = claim["versions"]
        if claim["kind"] == "fixed_version":
            first = said["from"] or said["before"]
            if not upstream.is_project_version(first):
                continue
            questions.append((claim["id"], first.lstrip("vV"), "repaired"))
            try:
                questions.append((claim["id"], before(first.lstrip("vV")), "affected"))
            except ValueError:
                pass
        else:
            questions += [(claim["id"], said[end].lstrip("vV"), "affected") for end in ("from", "through") if upstream.is_project_version(said[end])]
    places = list(dict.fromkeys((r["ecosystem"], r["distro"], r["release"], r["package"], _epoch(r)) for r in makers))
    questions = list(dict.fromkeys(questions))
    asked, facts = [], []
    for claim, version, word in questions:
        for ecosystem, distro, release, name, epoch in places:
            manager = MANAGER[ecosystem]
            held = {"base-files": package("12.4", "dpkg", "base-files")} if manager == "dpkg" else {"filesystem": package("1.0", manager, "filesystem")}
            facts.append({"target": {"id": "forge", "transport": "ssh", "collected_at": MADE_AT}, "os": {"id": distro, "version_id": release, "family": FAMILY[manager]},
                          "pkg": held | {name: package(f"{epoch}{version}" if ecosystem != "rpm" else f"{epoch}{version}-1", manager, name)}, "unknown": []})
            asked.append((claim, version, word, name, distro, release))
    bad: dict[tuple[str, str, str, str], list[str]] = {}
    for (claim, version, word, name, distro, release), answer in zip(asked, scanner.ask(detection, facts)):
        clean = answer in ("not_affected", "not_applicable", "no_finding")
        if (word == "affected") == clean or word == "repaired" and answer == "version_unknown":
            bad.setdefault((claim, version, word, name), []).append(f"{distro} {release}")
    out.asked = len(questions)
    for (claim, version, word, name), where in bad.items():
        covered = [r for r in makers if r["package"] == name and _branch(r["fixed"]) == _branch(version) or r["package"] == name and _branch(r["introduced"]) == _branch(version)]
        if word == "affected" and not covered:
            out.not_compared.append(f"{version} of {name} ({claim})")
        else:
            out.against.append(f"{claim}: the pages call {version} {word}, and the rows say {'nothing about it' if word == 'affected' else 'that it is open'} ({name}, {where[0]}{f' and {len(where) - 1} more' if len(where) > 1 else ''})"[:MAX])
    return out


def _epoch(row: dict[str, Any]) -> str:
    version = row["fixed"] or row["introduced"] or ""
    return version.partition(":")[0] + ":" if ":" in version else ""


def _branch(version: str | None) -> tuple[int, ...]:
    numbers = compare._numbers((version or "").rpartition(":")[2]) or []
    return tuple((numbers + [0, 0])[:2])


__all__ = ["claims", "form", "rows", "versions", "Versions"]
