"""Compares what the scanner said about a machine with what is true for it.

The question is never "is it the expected word" but "what would a person do
after reading it". So a wrong safe answer is one thing, a wrong alarm another,
and "I do not know" a third.
"""

from __future__ import annotations

import gzip
import json
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import table

RIGHT, DANGEROUS, ALARM, UNKNOWN, NO_CHECK = "right", "dangerous", "alarm", "unknown", "no check"
WORDS = {
    RIGHT: "right",
    DANGEROUS: "WRONG, hides a flaw",
    ALARM: "wrong, but on the careful side",
    UNKNOWN: "says that it does not know",
    NO_CHECK: "no check for this flaw yet",
}
SILENT = "nothing reported"
SAFE = ("affected_not_exposed", "not_affected", "not_applicable", SILENT)
UNSURE = ("affected_exposure_unknown", "version_unknown")


@dataclass(frozen=True)
class Judgement:
    cve: str
    truth: str
    said: str
    verdict: str
    why: str


def judge(truth: str, said: str) -> str:
    """truth is a word of table.TRUTHS, said a verdict of the scanner or SILENT."""
    if said in UNSURE:
        return UNKNOWN
    if truth in (table.OPEN, table.UNCLEAR):
        if said in SAFE:
            return DANGEROUS  # for an unclear one as well: nobody has shown that it is safe
        return RIGHT if truth == table.OPEN or said == "potential" else UNKNOWN
    if truth == table.CLOSED:
        # "Not affected" is wrong on a build with the flaw: the next change of the setting opens it, and nobody was told.
        return RIGHT if said == "affected_not_exposed" else DANGEROUS if said in SAFE else ALARM
    return RIGHT if said in ("not_affected", "not_applicable", SILENT) else ALARM


def findings(report: dict[str, Any]) -> tuple[dict[str, str], str | None]:
    """CVE to verdict for the one target of a report, or why it has none."""
    targets = report.get("targets") or []
    if len(targets) != 1:
        return {}, f"the report has {len(targets)} targets"
    if targets[0].get("error"):
        return {}, str(targets[0]["error"])[:300]
    out: dict[str, str] = {}
    worst = ["exposed", "potential", *UNSURE, "affected_not_exposed", "not_affected", "not_applicable"]
    for finding in targets[0].get("findings") or []:
        for name in [finding.get("id"), *(finding.get("aliases") or [])]:
            verdict = str(finding.get("verdict"))
            if isinstance(name, str) and name.startswith("CVE-") and (name not in out or worst.index(verdict) < worst.index(out[name])):
                out[name] = verdict
    return out, None


def dropped(report: dict[str, Any]) -> set[str]:
    """Checks that were not loaded or did not come to an end. Their silence is no answer."""
    entries = [*((report.get("content") or {}).get("detections_skipped") or []), *((report.get("targets") or [{}])[0].get("detections_failed") or [])]
    return {str(e.get("id")) for e in entries}


class Content:
    """Which flaws a content directory has a check or a version row for. Only then is silence an answer."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.detections: set[str] = set()
        for path in sorted((directory / "detections").glob("*.json")):
            entry = json.loads(path.read_text(encoding="utf-8"))
            self.detections |= {entry["id"], *(entry.get("aliases") or [])}
        self.rows: dict[str, bytes] = {}

    def covers(self, cve: str, system: str) -> bool:
        """system is the id of a base. The version rows of a release stand in a file with the same name, and an id in them has no "CVE-"."""
        if cve in self.detections:
            return True
        if system not in self.rows:
            self.rows[system] = _unpacked(self.directory / "rows" / f"{system}.jsonl.gz")
        return f'"{cve.removeprefix("CVE-")}"'.encode() in self.rows[system]


def _unpacked(path: Path) -> bytes:
    try:
        with gzip.open(path) as source:
            return source.read(256 << 20)
    except (OSError, EOFError, zlib.error):
        return b""


def from_rows(report: dict[str, Any]) -> set[str]:
    """Findings that no studied check made. Version rows name every flaw of the system that has no repair yet, and those are not the subject here."""
    every = (report.get("targets") or [{}])[0].get("findings") or []
    studied = {f.get("id") for f in every if f.get("kind", "detection") == "detection"}
    return {str(f.get("id")) for f in every} - studied


def compare(machine: table.Machine, report: dict[str, Any], content: Content) -> tuple[list[Judgement], dict[str, str], str | None]:
    """(one judgement for each flaw of the machine, findings of studied checks that nobody foresaw, why there is no answer at all)"""
    said, problem = findings(report)
    if problem:
        return [], {}, problem
    lost, out = dropped(report), []
    for cve, truth in machine.truths.items():
        if cve in said:
            word, verdict = said[cve], judge(truth.word, said[cve])
        elif cve in lost:
            word, verdict = "the check failed", UNKNOWN
        elif not content.covers(cve, machine.build.base_id):
            word, verdict = SILENT, NO_CHECK
        else:
            word, verdict = SILENT, judge(truth.word, SILENT)
        out.append(Judgement(cve, truth.word, word, verdict, truth.why))
    foreseen = set(machine.truths) | set(machine.build.base.get("flaws") or {}) | from_rows(report)
    # A check for several flaws at once is foreseen when one of them is.
    for finding in (report.get("targets") or [{}])[0].get("findings") or []:
        names = {finding.get("id"), *(finding.get("aliases") or [])}
        if names & foreseen:
            foreseen |= names
    return out, {cve: word for cve, word in sorted(said.items()) if cve not in foreseen and word not in ("not_affected", "not_applicable", "version_unknown")}, None
