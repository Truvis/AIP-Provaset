"""The queue (F12): every flaw that somebody asked for, in the order of work, with a reason for each one without a check.

The state of a flaw is read from its files and never kept by hand, so the list
cannot say more than what is there. Order: what is attacked already, then what
was opened again, then how common the software is, then whether a shape and a
recipe for the lab exist. Finished flaws stand at the end.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...research import load_evidence
from ...util import PipelineError, read_json, rfc3339, utc_now
from ...workdir import WorkDir
from .. import contracts, library
from . import compare, reopen
from .chain import forge_dir

DONE = ("check", "version_only", "no_rows", "refused")


def flaws_in(work: Path) -> list[str]:
    """The flaws of a work directory: those with a directory and those that discover found."""
    found = {path.name for path in Path(work).glob("CVE-*") if path.is_dir()}
    candidates = WorkDir(Path(work)).candidates
    if candidates.is_file():
        found |= {c["id"] for c in read_json(candidates).get("candidates", [])}
    return sorted(found)


def _state(work: Path, cve: str, detections: Path | None) -> dict[str, Any]:
    """State, reason and what it waits for, from the files alone."""
    folder, layout = forge_dir(work, cve), WorkDir(Path(work)).cve(cve)

    def is_(state: str, reason: str, waits: str | None = None, **more: Any) -> dict[str, Any]:
        return {"state": state, "reason": compare._line(reason), "waits_for": waits, **more}

    released = detections / f"{cve}.json" if detections else None
    if not layout.bundle.is_file():
        if released and released.is_file():
            document = read_json(released)
            if document.get("exposure"):
                return is_("check", "A check with a condition is in the content. It was not made here.")
            return is_("version_only", "The check in the content compares versions only. Nobody has looked for a condition here.")
        return is_("new", "Nobody has fetched the pages and feeds yet.", "feed")
    evidence = load_evidence(work, cve)
    if evidence.failed_feeds():
        return is_("failed", f"A feed could not be read: {evidence.failed_feeds()[0]}", "feed")
    if not layout.rows.is_file():
        return is_("new", "The feeds are there and nobody has made rows of them yet.", "feed")
    if not read_json(layout.rows).get("rows"):
        return is_("no_rows", "No feed names a version of any package for it, so there is nothing to compare with.", "feed")
    if not folder.form.is_file():
        if folder.claims.is_file():
            asked = sum(1 for d in compare.open_differences(read_json(folder.claims)) if d["question"])
            return is_("waits_for_answer", f"The two readers differ. {asked} {'question waits' if asked == 1 else 'questions wait'} for a third reading.", "reader")
        return is_("waits_for_reader", "The pages are there. Two readings have to be made.", "reader")
    form, claims = read_json(folder.form), read_json(folder.claims)
    more = {"shape": form["shape"]["id"], "work_orders": sorted({o["work_order"] for o in form["open"] if o["work_order"]})}
    more["recipe"] = library.shape(form["shape"]["id"])["recipe"]["needs"] in ("container", "systemd")
    if folder.score.is_file():
        score = read_json(folder.score)
        if score["inputs"]["form_sha256"] != contracts.digest(form):
            return is_("waits_for_proof", "The form is newer than the proof. The states and attacks have to run again.", "lab", **more)
        if score["decision"] == "refuse":
            return is_("refused", f"The gate refused it. {score['tier_why']}", "person", **more)
        if score["decision"] in ("accept", "accept_for_review") and form["shape"]["id"] != library.FALLBACK:
            return is_("check", f"The gate took it as {score['tier']}. A person has to read review.md before a release.", "person", **more)
        if form["shape"]["id"] != library.FALLBACK:
            return is_("version_only", f"The condition was not proven, so only the version counts. {score['tier_why']}", "lab", **more)
    open_ones = compare.open_differences(claims)
    if open_ones and form["shape"]["id"] == library.FALLBACK:
        return is_("waits_for_person", f"The pages or the readers contradict each other about {open_ones[0]['field']}, and no reading settled it.", "person", **more)
    if form["shape"]["id"] == library.FALLBACK:
        if form["open"]:
            missing = form["open"][0]
            return is_("version_only", missing["why"], "scanner" if missing["work_order"] else "person", **more)
        return is_("version_only", "Both readers say that nothing but the version decides, or that the pages name no condition.", None, **more)
    return is_("waits_for_proof", "The form is filled. The states and attacks have not run.", "lab", **more)


def entry(work: Path, cve: str, *, exploited: set[str] = frozenset(), weights: dict[str, int] | None = None, detections: Path | None = None, scanner: str | None = None) -> dict[str, Any]:  # type: ignore[assignment]
    layout = WorkDir(Path(work)).cve(cve)
    try:
        found = _state(work, cve, detections)
        again = reopen.look(work, cve, scanner=scanner)
    except (PipelineError, ValueError, KeyError) as exc:
        found, again = {"state": "failed", "reason": compare._line(f"Its files cannot be read: {type(exc).__name__}: {exc}"), "waits_for": "person"}, []
    kev, common = cve in exploited, 0
    if layout.bundle.is_file():
        kev |= bool(read_json(layout.bundle).get("summary", {}).get("kev"))
    if layout.rows.is_file():
        common = max([(weights or {}).get(r["package"], 0) for r in read_json(layout.rows).get("rows", [])], default=0)
    return {
        "cve": cve, "state": found["state"], "reason": found["reason"], "waits_for": found["waits_for"], "known_exploited": kev, "how_common": max(0, min(1000, int(common))),
        "shape": found.get("shape"), "recipe": bool(found.get("recipe", False)), "work_orders": found.get("work_orders", []), "opened_again": again,
    }


def build(work: Path, cves: list[str] | None = None, *, exploited: set[str] = frozenset(), weights: dict[str, int] | None = None, detections: Path | None = None,  # type: ignore[assignment]
          scanner: str | None = None, made_at: str | None = None) -> dict[str, Any]:
    """queue.json. exploited holds flaws from own reports on top of those that the feeds mark."""
    found = [entry(work, cve, exploited=exploited, weights=weights, detections=detections, scanner=scanner) for cve in (cves if cves is not None else flaws_in(work))]

    def place(flaw: dict[str, Any]) -> tuple[Any, ...]:
        must = any(a["weight"] == "must" for a in flaw["opened_again"])
        done = flaw["state"] in DONE and not flaw["opened_again"]
        return done, not flaw["known_exploited"], not must, not flaw["opened_again"], -flaw["how_common"], not flaw["recipe"], flaw["cve"]

    return contracts.require("queue", {"schema_version": "1.0", "made_at": made_at or rfc3339(utc_now()), "flaws": sorted(found, key=place)})


def text(document: dict[str, Any]) -> str:
    """The list for a terminal."""
    out = []
    for number, flaw in enumerate(document["flaws"], start=1):
        marks = "".join((" KEV" if flaw["known_exploited"] else "", " OPENED AGAIN" if flaw["opened_again"] else ""))
        out.append(f"{number:3} {flaw['cve']:<18} {flaw['state']:<17}{marks}\n    {flaw['reason']}")
        out += [f"    {a['weight']}: {a['why']}" for a in flaw["opened_again"]]
    return "\n".join(out) + "\n" if out else "The queue is empty.\n"
