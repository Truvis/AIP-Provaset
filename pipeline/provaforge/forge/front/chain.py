"""From the pages of a flaw to its form: the way of the front half, step by step.

Every step reads files and writes files, so a run can stop where an answer is
missing and go on when it is there. Nothing is asked twice: an answer belongs to
the packet with its hash, and a file that would say the same is not written
again, so the documents that name its hash stay good.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from ...util import PipelineError, canonical_json, normalize_ws, read_json, rfc3339, sha256_hex, utc_now, write_json
from ...workdir import WorkDir
from .. import contracts, packets, upstream
from ..contracts import ForgeDir
from ..packets import Answer, Packet, Reader
from . import compare, doubtful, fill, manuals, names, orders, other_builds, pages, readers, vendor_rows
from .compare import Got


class Waiting(PipelineError):
    """The run stops until somebody has answered. Start it again then."""

    def __init__(self, cve: str, packets_: list[Packet], answers: list[Answer]) -> None:
        self.cve = cve
        self.open = [(p.label, a.detail) for p, a in zip(packets_, answers) if a.status == "waiting"]
        super().__init__(f"{cve}: waiting for " + "; ".join(f"{label} ({detail})" for label, detail in self.open))


@dataclass
class _Asked:
    reader: Reader
    folder: ForgeDir
    record: Path | None

    def __call__(self, cve: str, asked: list[Packet], optional: set[str] = frozenset()) -> list[Got]:  # type: ignore[assignment]
        answers = self.reader.ask(asked)
        for packet, answer in zip(asked, answers):
            if answer.status != "waiting":
                write_json(self.folder.readings / f"{packet.label}.json", {
                    "key": packet.key(), "way": self.reader.way, "status": answer.status, "model": answer.model, "detail": answer.detail, "usage": answer.usage,
                    "seconds": answer.seconds, "output": answer.output})
                if self.record is not None:
                    readers.record(self.record, packet, answer, self.reader.way)
        waiting = {p.label for p, a in zip(asked, answers) if a.status == "waiting"}
        if waiting - optional:
            raise Waiting(cve, asked, answers)
        return [Got(packet, answer, self.reader.way) for packet, answer in zip(asked, answers) if answer.status != "waiting"]


def forge_dir(work: Path, cve: str) -> ForgeDir:
    return ForgeDir(WorkDir(Path(work)).cve(cve).root / "forge")


def keep(path: Path, document: dict[str, Any]) -> dict[str, Any]:
    """Writes a document, unless the file says the same already but for its time. Returns what the file holds."""
    if path.is_file():
        old = read_json(path)
        if {k: v for k, v in old.items() if k != "made_at"} == {k: v for k, v in document.items() if k != "made_at"}:
            return old
    write_json(path, document)
    return document


def base_rows(work: Path, cve: str) -> dict[str, Any]:
    path = WorkDir(Path(work)).cve(cve).rows
    if not path.is_file():
        raise PipelineError(f"{path} does not exist; run provaforge rows first")
    document = read_json(path)
    if not document.get("rows"):
        raise PipelineError(f"{cve}: no feed names a version, so there is nothing to compare with")
    return document


def rows_sha256(document: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(document["rows"]))


def run(work: Path, cve: str, reader: Reader, *, published: Any = None, scanner: Any = None, manual: Any = None, names_from: Any = None, record: Path | None = None, now: datetime | None = None) -> Path:
    """Reads, compares, asks what is open, and fills the form. Returns the path of form.json, or raises Waiting.

    published   the lists of published versions (published.Online or published.Files) for the second ranges
    scanner     asked which builds the rows call clean. Without it only releases that never had the flaw get a range
    manual      a fetcher for the manual of a program, for a default that no page states or a directive that no page names. It makes new readings
    names_from  a fetcher for the manual of a program, to look up whether it knows the settings of the claims. It makes none
    record      a directory that keeps every answer for replay
    """
    folder, stamp = forge_dir(work, cve), rfc3339(now or utc_now())
    folder.root.mkdir(parents=True, exist_ok=True)
    evidence, given = pages.load(work, cve)
    if not given:
        raise PipelineError(f"{cve}: the evidence has no text to read")
    ask = _Asked(reader, folder, record)
    rows = base_rows(work, cve)

    claims, given = _read(cve, given, folder, ask, rows["rows"], pages.unread(evidence), manual, stamp)
    if names_from or manual:
        asked = [(names.program(c["about"]["program"]), c["setting"]) for c in claims["claims"] if c["kind"] in ("precondition", "safe_when", "mitigation") and c["setting"]]
        nowhere = manuals.unknown(folder.root / "manuals", list(dict.fromkeys(asked)), names_from or manual)
        if nowhere:
            claims["unknown_settings"] = nowhere[:32]
    open_questions = compare.questions(claims, given)
    try:
        answers = ask(cve, open_questions, compare.optional(claims)) if open_questions else []
    except Waiting:
        # What is known so far can be looked at while the questions wait.
        keep(folder.claims, compare.settle(claims, given, []))
        raise
    claims = keep(folder.claims, compare.settle(claims, given, answers, decisions(folder, claims)))
    maker, said = of_the_maker(evidence, cve)
    form = keep(folder.form, form_of(claims, rows, maker, made_at=stamp))
    found = _rows(folder, evidence, rows, form, published, scanner, maker, said, project_of(claims))
    keep(folder.inputs, _inputs(cve, given, claims, form, rows, found, stamp))
    keep(folder.orders, orders.orders([form], made_at=stamp, exploited={cve} if evidence.summary.get("kev") else set()))
    from . import review

    review.write(work, cve)
    return folder.form


def form_of(claims: dict[str, Any], rows: dict[str, Any], maker: list[dict[str, Any]], *, made_at: str) -> dict[str, Any]:
    """The form of these claims. The gate fills it once more with the same words (again.form), so there is one place for it."""
    return doubtful.filled(claims, vendor_rows.add(rows["rows"], maker), made_at=made_at, hints=rows.get("hints"))


def _read(cve: str, given: list[dict[str, Any]], folder: ForgeDir, ask: _Asked, rows: list[dict[str, Any]], unread: list[dict[str, str]], manual: Any, stamp: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Both readings. Once more with the manual as one more page when nobody says what holds without the setting that decides."""
    directory = folder.root / "manuals"
    while True:
        everything = [*given, *manuals.load(directory)]
        got = ask(cve, [packets.reading(cve, everything, label) for label in packets.READERS])
        claims = compare.compare(cve, everything, got, made_at=stamp, unread=unread, rows=rows)
        if manual is None:
            return claims, everything
        program, setting = _without_default(claims)
        if setting is not None and not manuals.tried(directory, setting) and manuals.fetch(directory, program, setting, manual):
            continue
        program, module = _without_name(claims)
        if module is not None and not manuals.tried(directory, module) and manuals.of_module(directory, program, module, manual):
            continue
        return claims, everything


def _without_name(claims: dict[str, Any]) -> tuple[str | None, str | None]:
    """A module about which a page says in words what has to be configured, without the name of a directive."""
    for claim in claims["claims"]:
        if claim["kind"] == "precondition" and not claim["setting"] and claim["about"]["module"] and claim["test"] and claim["values"]:
            return names.program(claim["about"]["program"]), claim["about"]["module"]
    return None, None


def _without_default(claims: dict[str, Any]) -> tuple[str | None, str | None]:
    """A setting that decides, by both readers, and about whose default no page says a word."""
    known = {names.bare(names.setting(c["setting"]) or "") for c in claims["claims"] if c["kind"] == "default" and c["setting"]}
    for claim in claims["claims"]:
        if claim["kind"] == "precondition" and claim["setting"] and {"a", "b"} <= set(claim["readers"]) and claim["test"] not in ("is_set", "is_not_set", "is_not_empty") and claim.get("argument") is None:
            if names.bare(names.setting(claim["setting"]) or "") not in known:
                return names.program(claim["about"]["program"]), claim["setting"]
    return None, None


def _rows(folder: ForgeDir, evidence: Any, rows: dict[str, Any], form: dict[str, Any], published: Any, scanner: Any,
          maker: list[dict[str, Any]] = (), said: list[str] = (), project: str | None = None) -> dict[str, Any]:  # type: ignore[assignment]
    """forge/rows.json: the rows of the flaw with second ranges and those for the packages of the maker, and where they came from."""
    document = {**rows, "second_ranges": {"made": False, "notes": ["Nobody asked for the lists of published versions, so builds of other releases were not looked at."], "sources": [], "still_clean": []}}
    if published is not None:
        slots = contracts.slot_values(form)
        of_maker = {r["package"] for r in maker}
        packages = [c["package"] for c in slots["carriers"] if c["manager"] == "dpkg" and c["package"] not in of_maker]
        found = other_builds.second_ranges(rows["rows"], published, packages=packages or None, line=development_line(evidence), scanner=scanner, cve=evidence.cve, project=project)
        document["rows"] = other_builds.add(rows["rows"], found)
        notes = list(found.notes)
        if scanner is None:
            notes.append("No scanner was asked, so only releases that never had the flaw were looked at.")
        document["second_ranges"] = {"made": True, "notes": notes, "sources": published.sources, "still_clean": found.still_clean}
    if maker or said:
        document["rows"] = vendor_rows.add(document["rows"], list(maker))
        document["second_ranges"]["notes"] = [*document["second_ranges"]["notes"], *said]
    write_json(folder.rows, document)
    return document


def project_of(claims: dict[str, Any]) -> str | None:
    """The version with which the project ended the flaw, by the claims that count."""
    return upstream.the_fixed_one(doubtful.counted(claims)["claims"])


def development_line(evidence: Any) -> dict[str, str]:
    """The fixed version of Debian unstable, from the tracker, as "debian/SOURCE" and as "debian" when all sources have the same.
    Every later build of Debian has it, and Ubuntu takes its packages from there."""
    from ...feeds import debian

    found: dict[str, str] = {}
    for item in evidence.items("debian_tracker"):
        for name, entry in (evidence.data(item) or {}).items():
            decision = debian.decide((entry.get("releases") or {}).get("sid"))
            if isinstance(decision, tuple) and decision[0] == "fixed" and decision[1]:
                found[name] = decision[1]
    return ({"debian": next(iter(found.values()))} if len(set(found.values())) == 1 else {}) | {f"debian/{name}": version for name, version in found.items()}


def of_the_maker(evidence: Any, cve: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Rows for the packages that the maker of the program builds, from the ranges of the CVE record."""
    from ...feeds.cve import parse_cve_record

    item = next(iter(evidence.items("cve_record")), None)
    return vendor_rows.rows_for(parse_cve_record(evidence.data(item)), cve) if item else ([], [])


def _inputs(cve: str, given: list[dict[str, Any]], claims: dict[str, Any], form: dict[str, Any], rows: dict[str, Any], found: dict[str, Any], stamp: str) -> dict[str, Any]:
    used = {name for slot in form["slots"] for name in slot["claims"]} | set(form["complete_statement"]["claims"])
    read = pages.kept(given)
    entries = []
    for number, document in enumerate(read, start=1):
        behind = sorted(c["id"] for c in claims["claims"] if c["id"] in used and any(s["page"] == number for s in c["sources"]))
        entries.append({"url": document["url"], "sha256": document["sha256"], "text_sha256": text_sha256(document["text"]), "fetched_at": document["fetched_at"], "claims": behind})
    return contracts.require("inputs", {
        "schema_version": "1.0", "cve": cve, "made_at": stamp, "pages": entries, "rows": {"sha256": rows_sha256(rows), "count": len(rows["rows"])},
        "published": [{k: s[k] for k in ("url", "sha256", "fetched_at")} for s in found["second_ranges"]["sources"]][:64],
        "rules": {kind: packets.rules("reader" if kind == "reader" else "question").version for kind in ("reader", "question")},
        "shape": form["shape"], "form_sha256": contracts.digest(form), "filled_by": fill.RULES, "scanner": None,
    })


def text_sha256(text: str) -> str:
    return sha256_hex(normalize_ws(text).encode("utf-8"))


# --- decisions of a person --------------------------------------------------------


def _ground(claims: dict[str, Any]) -> str:
    """What a decision rests on: the claims and differences before anybody settled them. A new reading makes it void."""
    return sha256_hex(canonical_json([[c["id"], c["kind"], c["setting"], c["test"], c["values"], c["versions"], c["about"]] for c in claims["claims"]]
                                     + [[d["id"], d["field"], d["claims"]] for d in claims["differences"]]))


def decisions(folder: ForgeDir, claims: dict[str, Any]) -> list[dict[str, Any]]:
    """The decisions that still belong to these claims."""
    if not folder.decisions.is_file():
        return []
    document = read_json(folder.decisions)
    return document["decisions"] if document["ground"] == _ground(claims) else []


def decide(work: Path, cve: str, difference: str, result: str | None, *, now: datetime | None = None) -> dict[str, Any]:
    """Writes down what a person decided about one difference. result None: none of the claims holds. Start the run again afterwards."""
    folder = forge_dir(work, cve)
    if not folder.claims.is_file():
        raise PipelineError(f"{folder.claims} does not exist; run the readings first")
    claims = read_json(folder.claims)
    entry = next((d for d in claims["differences"] if d["id"] == difference and d["matters"]), None)
    if entry is None:
        raise PipelineError(f"{cve}: no difference {difference!r} is there to be decided. Open: {', '.join(d['id'] for d in compare.open_differences(claims)) or 'none'}")
    if result is not None and result not in entry["claims"]:
        raise PipelineError(f"{result} is not one of the claims of {difference}: {', '.join(entry['claims'])}")
    known = read_json(folder.decisions) if folder.decisions.is_file() else {"ground": "", "decisions": []}
    if known["ground"] != _ground(claims):
        known = {"ground": _ground(claims), "decisions": []}
    known["decisions"] = [d for d in known["decisions"] if d["difference"] != difference] + [{"difference": difference, "result": result, "at": rfc3339(now or utc_now())}]
    write_json(folder.decisions, known)
    return known
