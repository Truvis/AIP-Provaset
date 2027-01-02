"""How far the work on older flaws has come, as scanners see it (docs/BACKLOG.md section 7).

    python -m provaforge.daily progress                    the page
    python -m provaforge.daily progress --out FILE         the same as a file
    python -m provaforge.daily progress --scan REPORT      with the answers on a real machine, from a report of the scanner. Repeatable

Code makes it, from four places, and nobody types a number:

- **The branch content-live**, which is what scanners pull. A check counts there and not when it was merged: between the two lie the signature and
  the switch of the owner. An index without a signature, or past its date, is refused by every scanner, so it counts as nothing.
- **main**: what is ready and waits for that.
- **The ledger**, with the branches of runs that are not in main yet.
- **What readings cost** (data/applies/packets/cost.jsonl), one line for each packet, as the program writes it that compares the readers.
"""

from __future__ import annotations

import gzip
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .. import added, ledger, realtests, versions
from ..util import PipelineError, parse_json, read_json
from . import backlog, claims, tree, worklist

LIVE = "content-live"
ANSWERS = Path(__file__).resolve().parents[1] / "data" / "applies"
COST = ANSWERS / "packets" / "cost.jsonl"  # below the answers, because every *.jsonl beside them is taken for answers
# Fields of a line about a packet. All are numbers but for the first three.
OF_A_PACKET = ("packet", "day", "system", "flaws", "dollars", "agreed", "accepted", "known", "known_wrong", "found_wrong", "again")
SAYS = (("yes", "Yes"), ("only_if", "Only if"), ("protected", "Protected"), ("not_in_use", "Not in use"), ("not_checked", "Not checked"))


@dataclass
class There:
    """What is in one place."""

    checks: dict[str, bool | None] = field(default_factory=dict)  # flaw to whether its check reads a setting (_asks)
    tests: dict[str, set[str]] = field(default_factory=dict)  # test to its flaws
    answers: dict[str, dict[str, bool]] = field(default_factory=dict)  # system to (flaw to whether a second reader has looked)
    systems: list[str] = field(default_factory=list)  # with version data
    why: str = ""  # why nothing is there

    def answered(self, flaws: set[str]) -> set[str]:
        return flaws & ({name for name, asks in self.checks.items() if asks} | {name for some in self.answers.values() for name in some})

    def tested(self) -> set[str]:
        return {name for some in self.tests.values() for name in some}


def _asks(check: dict[str, Any], elsewhere: set[str]) -> bool | None:
    """Whether a check reads a setting. None: it is about a package of Linux, and who calls the flaw attacked means another program with the same number."""
    rows = (check.get("applicability") or {}).get("rows") or []
    if check.get("id") in elsewhere and rows and all(row.get("ecosystem") in (versions.DEB, versions.RPM, versions.APK) for row in rows):
        return None
    return bool(check.get("exposure"))


def _lines(raw: bytes) -> dict[str, bool]:
    """The flaws of a file about "Does it apply here?" for which a machine can give an answer. One whose only condition is that nobody knows it is not among them."""
    lines = [parse_json(text) for text in raw.splitlines()]
    nobody = {line["condition"] for line in lines if line.get("shape") == "not-read-yet"}
    return {f"CVE-{cve}": bool(line.get("checked_by")) for line in lines if "ids" in line and any(isinstance(name, list) or name not in nobody for name in line["all"]) for cve in line["ids"]}


def _good(index: bytes | None, signature: bytes | None, now: datetime) -> str:
    """Why a scanner would not take this index, or ""."""
    if index is None:
        return "nothing is there"
    if signature is None:
        return "it has no signature"
    until = datetime.fromisoformat(str(parse_json(index)["expires_at"]))
    return f"it was good until {until.date()}" if until < now else ""


def live(get: Callable[[str], bytes | None], now: datetime, elsewhere: set[str]) -> There:
    """What scanners can get. get gives a file of the folder that they pull."""
    out, why = There(), []
    for part, title in (("", "the release"), (f"{added.PART}/", "the daily checks")):
        raw = get(f"{part}index.json")
        if refused := _good(raw, get(f"{part}index.json.sig"), now):
            why.append(f"{title}: {refused}")
            continue
        index = parse_json(raw or b"")
        for entry in index.get("entries", []):
            out.checks[entry["id"]] = _asks(parse_json(get(part + entry["path"]) or b"{}"), elsewhere) or out.checks.get(entry["id"])
        for bundle in index.get("bundles") or []:
            if bundle["kind"] == "rows":
                out.systems.append(f"{bundle['distro']} {bundle['release']}")
            elif bundle["kind"] == "applies":
                out.answers[f"{bundle['distro']} {bundle['release']}"] = _lines(gzip.decompress(get(part + bundle["path"]) or gzip.compress(b"")))
        if part and (tests := get(part + realtests.FILE)) and get(part + realtests.SIGNATURE):
            out.tests = {one["id"]: {flaw["id"] for flaw in one.get("flaws", [])} for one in parse_json(tests)["tests"]}
    out.why = "; ".join(why)
    return out


def waiting(content: Path, elsewhere: set[str]) -> There:
    """What the tree has: the same, before anybody has signed it."""
    out = There(checks={name: _asks(parse_json(raw), elsewhere) for name, raw in added.files(content).items()})
    for path in sorted((content / "detections").glob("*.json")):
        out.checks.setdefault(path.stem, _asks(read_json(path), elsewhere))
    for path in sorted((content / "tests").glob("*.json")):
        if not path.name.endswith(".proof.json"):
            out.tests[path.stem] = {flaw["id"] for flaw in read_json(path).get("flaws", [])}
    for path in sorted(ANSWERS.glob("*-*.jsonl")):
        out.answers[path.stem.replace("-", " ", 1)] = _lines(path.read_bytes())
    return out


def _from(published: Path | None) -> Callable[[str], bytes | None]:
    if published:
        return lambda path: (published / path).read_bytes() if (published / path).is_file() else None
    tree.git("fetch", "-q", "--prune", "origin", f"+refs/heads/{LIVE}*:refs/remotes/origin/{LIVE}*")
    return lambda path: tree._blob(f"origin/{LIVE}", f"content/{path}") or None


def by_code(line: dict[str, Any]) -> bool:
    """Whether code has written the line before anybody looked at the flaw (worklist.put_off)."""
    needs = line.get("needs") or [""]
    return line["state"] in ("put_off", "out") and (needs[0] == worklist.PRODUCT or line["why"].startswith(("A test without harm is possible (", "A person opens this program (", "New in CISA's list, in the package")))


def table(head: tuple[str, ...], rows: list[tuple[Any, ...]]) -> str:
    line = lambda some: "| " + " | ".join(f"{x:,}" if isinstance(x, int) else str(x) for x in some) + " |"  # noqa: E731
    return "\n".join([line(head), line(("---",) * len(head)), *map(line, rows)])


def _runs(lines: list[dict[str, Any]], day: date) -> list[tuple[Any, ...]]:
    out = []
    for run in ledger.RUNS:
        some = [line for line in lines if line["run"] == run]
        for title, mine in (("the last 7 days", [line for line in some if line["day"] > (day - timedelta(days=7)).isoformat()]), ("all", some)):
            if some:
                tried = [line for line in mine if not by_code(line)]
                states = Counter("built, with a setting" if line["state"] == "built" and line["check"]["says"] == "condition" else "built" if line["state"] == "built" else line["state"] for line in tried)
                out.append((run, title, len({line["id"] for line in tried}), states["built, with a setting"], states["built"], states["tested"], states["put_off"], states["out"], len(mine) - len(tried)))
    return out


def _readers(path: Path) -> list[tuple[Any, ...]]:
    some = [parse_json(text) for text in path.read_bytes().splitlines()] if path.is_file() else []
    for one in some:
        if wrong := [name for name in OF_A_PACKET if name not in one]:
            raise PipelineError(f"{path.name}: the line about {str(one.get('packet'))[:40]} lacks {', '.join(wrong)}")
    out = []
    for system in sorted({one["system"] for one in some}):
        mine = [one for one in some if one["system"] == system]
        total = {name: sum(one[name] for one in mine) for name in OF_A_PACKET[3:]}
        out.append((system, len(mine), total["flaws"], f"{total['dollars']:,.2f} dollars", f"{100 * total['dollars'] / max(1, total['flaws']):.0f} cents", total["agreed"], total["accepted"], f"{total['known_wrong']} of {total['known']}", total["found_wrong"], total["again"]))
    return out


def _machines(reports: list[Path]) -> list[tuple[Any, ...]]:
    out = []
    for path in reports:
        report = read_json(path)
        for target in report["targets"]:
            system, findings = (target.get("facts_summary") or {}).get("os") or {}, target.get("findings") or []
            count = Counter((one.get("applies") or {}).get("answer", "not_checked") for one in findings)
            share = f"{100 * count['not_checked'] / len(findings):.0f}%" if findings else "no findings"
            out.append((system.get("pretty_name") or target["transport"], str(report["generated_at"])[:10], len(findings), *(count[name] for name, _ in SAYS), share))
    return out


def page(content: Path, day: date, *, published: Path | None = None, readings: Path | None = None, scans: list[Path] | None = None) -> str:
    """The page, as Markdown."""
    tree.fetch()
    head, flaws, rest = backlog.read()
    now = datetime.now(timezone.utc) if day == date.today() else datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    elsewhere = {one["id"] for one in flaws if one["place"] not in ("free", "paid")}
    get, here = live(_from(published), now, elsewhere), waiting(content, elsewhere)
    cisa = [one for one in flaws if one["list"] == "cisa"]
    decides = {one["id"] for one in cisa if one["decides"] in backlog.DECIDES}
    door = {one["id"] for one in cisa if one["test"] == "there" or isinstance(one["test"], list) and not any(need.startswith(("no:", "never:")) for need in one["test"])}
    attacked = {one["id"] for one in flaws} | {name for some in rest.values() for name in some}
    rows = [
        ("Attacked flaws where a setting decides, with an answer", len(get.answered(decides)), len(here.answered(decides)), len(decides)),
        ("Attacked flaws whose door can be tried without harm, with a test", len(get.tested() & door), len(here.tested() & door), len(door)),
        ("Attacked flaws with a check of their own", len({name for name, asks in get.checks.items() if asks is not None} & attacked), len({name for name, asks in here.checks.items() if asks is not None} & attacked), len(attacked)),
        ("All checks", len(get.checks), len(here.checks), ""),
        *((f"Flaws of {system} with an answer to \"Does it apply here?\"", len(get.answers.get(system, {})), len(some), "") for system, some in sorted((get.answers | here.answers).items())),
        *((f"- of these looked at by a second reader, {system}", sum(get.answers.get(system, {}).values()), sum(some.values()), "") for system, some in sorted((get.answers | here.answers).items())),
        ("Systems and programs with version data", len(set(get.systems)), "", ""),
    ]  # fmt: skip
    lines = tree.known()
    parts = [f"# Detections for older flaws: {day.isoformat()}", "## What scanners can get"]
    if get.why:
        parts.append(f"Scanners cannot get everything: {get.why}. The owner signs and switches it on (docs/RUNBOOK.md section 7.3).")
    parts += [table(("What", "Scanners get", "Ready in main", "Of"), rows), f"Attacked: CISA's list of {head['lists']['cisa']['day']} with {head['lists']['cisa']['flaws']:,} flaws."]
    parts += ["## What the runs tried", table(("Run", "When", "Flaws tried", "Check with a setting", "Check of the version", "Test alone", "Put off", "Left out", "Settled by code"), _runs(lines, day)) if lines else "No run has written a line."]
    newest = {run: max(line["day"] for line in lines if line["run"] == run) for run in ledger.RUNS if any(line["run"] == run for line in lines)}
    parts.append("Last line: " + (", ".join(f"{run} {when}" for run, when in newest.items()) or "none") + ".")
    if open_ := [one for one in tree.left() if one.lines]:
        parts.append("Not in main: " + "; ".join(f"{one.branch}, {len(one.lines)} lines{', older than a week' if one.waits_for_a_person(day) else ''}" for one in open_) + ".")
    if taken := claims.open_():
        parts.append("At work: " + "; ".join(one.text() for one in taken) + ".")
    readers = _readers(readings or COST)
    parts += ["## What the readings cost", table(("System", "Packets", "Flaws", "Price", "For a flaw", "Readers agreed", "Accepted", "Known answers wrong", "Found wrong later", "Read again for a new build"), readers) if readers else "No packet has been read."]
    if machines := _machines(scans or []):
        parts += ["## On real machines", table(("Machine", "Scan", "Findings", *(title for _, title in SAYS), "Share not checked"), machines)]
    return "\n\n".join(parts)
