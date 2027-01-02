"""The last step of a check before it goes into the content: nothing thinner than what the gate let through.

"place" believes no file and no sentence. What it can measure again it measures: claims and
form from the stored readings, rows from the feeds, states, tests, mutations, versions and the
gate over all of it, and the answers of the check about the facts of every machine of the lab
and of the attack (forge/back/engine.again, attack.looked_at). Two machines of the lab are built
once more. Only when everything comes out as it stands in the files, it writes three things: the
check as it was made now, what was tried to prove it, and the line in the ledger. What does not
get through is put off in the ledger, and nothing of it is published.

What keeps a check back here, although the gate lets it through for a person to read:

- it says no more than the version, or the pages name a condition that it does not read
- it said "yes" about a machine that is repaired, or shut by the condition itself
- a reader who sees only the words of the pages and of the program calls a machine something else
- one of the two readings could not be used, or a page that a record names did not answer, so nobody knows what it says
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import date
from pathlib import Path
from typing import Any

from .. import added, ledger
from ..forge import contracts, library
from ..forge.back import engine, gate
from ..forge.back.container import Lab, LabError
from ..forge.back.scanner import REPO, Scanner
from ..forge.front import pages, witness
from ..onlyadds import AGENT, MAX_BYTES, claims
from ..util import PipelineError, read_json
from . import attack, doors

CHAIN = ("claims", "form", "states", "proof", "attacks", "score")


def checked(work: Path, cve: str) -> tuple[bytes, dict[str, Any], list[str]]:
    """(the check that passed the gate, its score, what the files themselves say against it). The cheap look, for whoever attacks it: nothing is measured."""
    folder = work / cve / "forge"
    score = read_json(folder / "score.json") if (folder / "score.json").is_file() else {}
    path = attack.accepted(work, cve)
    if score.get("decision") != "accept_for_review" or not path.is_file():
        return b"", score, [f"the gate says {str(score.get('decision') or 'nothing').replace('_', ' ')}: {str(score.get('tier_why', 'it did not run'))[:200]}"]
    return path.read_bytes(), score, belongs(work, cve)


def belongs(work: Path, cve: str) -> list[str]:
    """Whether the documents of one flaw belong together: one number, and each the digest of the one before."""
    folder = work / cve / "forge"
    missing = [name for name in CHAIN if not (folder / f"{name}.json").is_file()]
    if missing:
        return [f"{', '.join(missing)} is missing"]
    documents = {name: read_json(folder / f"{name}.json") for name in CHAIN}
    try:
        out = contracts.errors("score", documents["score"]) or contracts.chain_problems(documents)
        check, rows = read_json(attack.accepted(work, cve)), read_json(folder / "rows.json")["rows"]
        proven, inputs = read_json(folder / "detection" / f"{cve}.json"), documents["score"].get("inputs", {})
    except (PipelineError, OSError, KeyError, TypeError, AttributeError) as exc:
        return [f"the documents cannot be read together: {type(exc).__name__}: {str(exc)[:200]}"]
    numbers = {d.get("cve") for d in documents.values()} | {check.get("id"), proven.get("id")}
    if numbers != {cve}:
        out.append(f"the documents are about {', '.join(sorted(map(str, numbers)))}")
    for name, document in (("detection", proven), ("rows", rows)):
        if inputs.get(f"{name}_sha256") != contracts.digest(document):
            out.append(f"the score was computed from other {name}")
    if inputs.get("code_sha256") != contracts.code_sha256():
        out.append("the score was made by another engine than this one. Start the back half again")
    return out


def _engine() -> tuple[str, list[str]]:
    """(the commit of the engine, files of it that were changed since). A run repairs neither the engine nor the gate."""
    def git(*argv: str) -> str:
        done = subprocess.run(["git", "-C", str(REPO), *argv], capture_output=True, text=True, check=False)
        return done.stdout.strip("\n") if done.returncode == 0 else ""

    return git("rev-parse", "HEAD"), [line[3:] for line in git("status", "--porcelain", "--untracked-files=all", "--", *contracts.ENGINE).splitlines()]


def unread(form: dict[str, Any]) -> list[str]:
    """Why a check says less than its pages: it has no condition, or it leaves one out. Whatever the words of the line are."""
    if form["shape"]["id"] == library.FALLBACK:
        why = [*(entry["why"] for entry in form.get("open", [])), *(entry["why"] for entry in form.get("not_read", []))]
        return [f"it says no more than the version, and the version data has that already. {' '.join(dict.fromkeys(why))}".strip()[:400]]
    if "not_read" not in form:
        return ["the form was filled by older rules, which do not say what the check leaves out. Start \"read\" again"]
    return [f"the pages name a condition that it does not read. {entry['why']}" for entry in form["not_read"]]


def reading(document: dict[str, Any]) -> list[str]:
    """Why a person has to look at the readings first. Here is none. A page that gives orders and a setting that no manual names have cost
    the claims that rest on them already (forge/front/doubtful.py). Whoever can write on a page could else stop a check for ever."""
    out = [f"the answer of reader {r['reader']} could not be used, so only one reading stands behind it" for r in document["readings"] if r["reader"] in ("a", "b") and r["status"] != "ok"]
    if not {"a", "b"} <= {r["reader"] for r in document["readings"]}:
        out.append("two readings are needed")
    out += [f"a page did not answer, so nobody knows whether it names a condition: {page['why'][:160]}. Get the pages again and start the step with the readings once more. When it is the same then, put the flaw off with --again and the day of tomorrow" for page in pages.missed(document["evidence"]["not_read"])[0][:2]]
    return out


def measured(work: Path, cve: str, scanner: Scanner, lists: Path | None, lab: Lab | None, dress: Any = None) -> tuple[dict[str, Any], list[str]]:
    """(everything as it comes out now, what stands against it). The heart of this file."""
    from ..forge.back.cli import _dress

    _, _, wrong = checked(work, cve)
    if wrong:
        return {}, wrong
    commit, changed = _engine()
    if changed:
        return {}, [f"the engine was changed in this clone: {', '.join(changed[:4])}"]
    made, wrong = engine.again(work, cve, scanner, lists, dress or _dress)
    if wrong:
        return made, wrong
    score, form, document = made["score"], made["form"], made["claims"]
    if score["decision"] != "accept_for_review":
        return made, [f"the gate says {score['decision'].replace('_', ' ')}: {score['tier_why']}"]
    wrong = [*unread(form), *reading(document)]
    # A check without a condition gets through the gate with these lines open, because a person reads it. Here nobody does.
    wrong += [f"the line {line['line']} of the gate did not pass: {line['detail']}" for line in score["gate"] if line["passed"] != "yes"]
    wrong += [f"no row says anything about {text[len('No row is of the branch of '):]}" for text in (p["text"] for p in score["for_a_person"]) if text.startswith("No row is of the branch of ")]
    false, loud = gate.alarms(made["proof"], made["attacks"], form)
    wrong += [f"it says yes about {len(false)} machines of the lab that are not open: {', '.join(false[:3])}"] if false else []
    if not wrong:
        folder, against = witness.ask(work, cve)
        wrong += [f"nobody has looked at the plain machines of the lab: give {folder} to a fresh reader (daily machines)"] if against is None else against
    attempts, problems = attack.looked_at(work, cve, scanner)
    wrong += problems
    made |= {"loud": loud, "attempts": attempts, "commit": commit, "live": 0}
    if not wrong:
        made["live"], differs = _built_again(work, cve, scanner, lab, form)
        wrong += differs
    return made, wrong


def _built_again(work: Path, cve: str, scanner: Scanner, lab: Lab | None, form: dict[str, Any]) -> tuple[int, list[str]]:
    """The plain open machine and the plain shut one, built now. A kernel is not started again: that takes minutes, and its records were read."""
    if form["shape"]["id"].startswith("kernel-"):
        return 0, []
    try:
        count, differs = engine.live(work, cve, scanner, lab or Lab(scanner, jobs=1, patience=60))
    except LabError as exc:
        return 0, [f"two machines have to be built again, and the lab cannot: {exc}"]
    return count, differs if differs or count else ["no plain machine could be built again"]


def published(raw: bytes, proven: list[str] | None = None) -> bytes:
    """The check in the form that the part may hold: no tier T1, no reader, no requests, and no name of a model. proven are the states of
    the lab in which it did what its form says. The proof lies beside the check and not in the content, and a person wants to know it."""
    document = json.loads(raw)
    document["provenance"]["authored_by"] = "pipeline"
    document["provenance"]["model"] = AGENT
    document["provenance"].pop("reviewed_by", None)
    document["validation"] = {**document["validation"], "tier": "T3" if document["validation"].get("tier") == "T1" else document["validation"].get("tier"), "may_lower": False}
    document["validation"].pop("approved_by", None)
    if proven is not None:
        document["validation"]["fixtures"] = proven[:64]  # as many as a check can name
    document.pop("probes", None)
    # Old records name pages without https. Neither the rule for pull requests nor the scanner takes such an address, and the check does not need it.
    document["references"] = [ref for ref in document.get("references") or [] if str(ref.get("url") if isinstance(ref, dict) else ref).startswith("https://")]
    if wrong := claims(document):
        raise PipelineError("; ".join(wrong))
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode()


def proof(work: Path, cve: str, made: dict[str, Any], out: bytes, day: str) -> bytes:
    """What was tried, short, and what a later run needs to see whether something behind the check has changed."""
    folder, shown, score = work / cve / "forge", made["proof"], made["score"]
    short: dict[str, Any] = {
        "schema_version": "1.1", "id": cve, "made_on": day, "engine": shown["engine"], "gate": {line["line"]: line["passed"] for line in score["gate"]},
        # Which flaw, form, check, lab run, attack and engine belong together.
        "belongs": {**score["inputs"], "commit": made["commit"], "accepted_sha256": contracts.digest(made["accepted"]), "published_sha256": hashlib.sha256(out).hexdigest(), "attack_sha256": attack.last_digest(work, cve)},
        "shows": "The check does what its form says on these machines. The form rests on two readings of the pages.",
        "states": [{"state": r["state"], "proven": r["proven"], "where": r.get("fixture"), "truth": r.get("truth"), "answers": {x["view"]: x["answer"] for x in r["runs"]}} | ({"outcome": r["outcome"]} if r["outcome"] == "not_known" else {}) for r in shown["results"]],
        "defaults": shown.get("defaults", []), "built_again": made["live"],
        "attacks": {c["class"]: {"status": c["status"], "tried": c["tried"], **({"machines": c["machines"]} if "machines" in c else {})} for c in made["attacks"]["classes"]},
        "attacker": [{"name": one["name"], "truth": one["truth"], "truth_by": one["truth_by"][:200], "answers": one["answers"]} | ({"says": one["says"], "because": one["because"]} if one.get("says") else {}) for one in made["attempts"]],
        "unproven": [u["state"] for u in score.get("unproven", [])], "known_limits": limits(made),
    }  # fmt: skip
    behind = {name: _without_model(read_json(folder / f"{name}.json")) for name in ("form", "claims", "inputs", "rows") if (folder / f"{name}.json").is_file()}
    if {"form", "claims", "inputs"} <= behind.keys():  # each names the digest of the one before, and the name of a model is gone from them
        behind["form"]["claims_sha256"] = contracts.digest(behind["claims"])
        behind["inputs"]["form_sha256"] = contracts.digest(behind["form"])
    for names in (("form", "claims", "inputs", "rows"), ("form", "claims", "inputs"), ()):
        whole = short | {"behind": {n: behind[n] for n in names if n in behind}}
        raw = (json.dumps(_without_model(whole), ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        if len(raw) <= MAX_BYTES:
            return raw
    raise PipelineError(f"{cve}: the proof has more than {MAX_BYTES} bytes")


def limits(made: dict[str, Any]) -> list[str]:
    """Machines that are not open and that it calls exposed all the same, as far as anybody knows them."""
    off = [text for text in made["loud"] if text.startswith(gate.SWITCHED_OFF)]
    out = ["It also says yes when the program is switched off and its settings are open."] if off else []
    out += ["In a file system that does not run, an old kernel beside the repaired one counts as open."] if len(off) < len(made["loud"]) else []
    out += made["form"].get("known_limits", [])
    out += [f"Nobody has read the page {page['url'][:120]}, which a record names." for page in pages.missed(made["claims"]["evidence"]["not_read"])[1][:3]]
    out += [f"{one['because'].rstrip('.')}." for one in made["attempts"] if one.get("says") == "safe" and one["truth"] == "open" and "exposed" in one["answers"].values()]
    return list(dict.fromkeys(out))[:16]


def _without_model(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_model(v) for k, v in value.items() if k != "model"}
    return [_without_model(v) for v in value] if isinstance(value, list) else value


def _plain(text: str) -> str:
    return " ".join("".join(ch if ch.isprintable() else " " for ch in text).replace("\u2014", "-").split())


def _summary(check: dict[str, Any], shown: dict[str, Any]) -> str:
    """One line for the ledger and the digest: what the check looks at, and what stands behind it."""
    exposure = check.get("exposure") or {}
    said = _plain(str(exposure.get("met") or exposure.get("description") or "Only the version decides")).rstrip(".")
    proven, tried = sum(s["proven"] == "yes" for s in shown["states"]), sum(a["tried"] for a in shown["attacks"].values())
    machines = len({one["name"] for one in shown["attacker"] if one["truth"] != "unknown"})  # nobody can say that the check was right about the others
    out = f"{said[:200]}. The check did what its form says on {proven} machines of the lab, and {tried} attacks of the library and {machines} of an attacker did not break it."
    for text in shown["known_limits"]:
        if len(out) + len(text) < 480:
            out += f" {_plain(text)}"
    return out


def place(work: Path, content: Path, cve: str, *, run: str, source: str, scanner: Path, day: date, tests: list[str] | None = None, lists: Path | None = None, lab: Lab | None = None) -> dict[str, Any]:
    """Writes the check, its proof and its line. Raises PipelineError with the reason, and then nothing was written."""
    if (content / "detections" / f"{cve}.json").is_file() and added.has_reader(read_json(content / "detections" / f"{cve}.json")):
        raise PipelineError("a person has read the check that is there, and only a person changes it")
    # The line says that these tests ask for the same door. Nobody would notice a name that is none, or the test of another flaw.
    if wrong := [f"the test {name}: {text}" for name in tests or [] for text in doors.proven(content, cve, name)[3]]:
        raise PipelineError("; ".join(wrong)[:900])
    asked = Scanner(scanner)
    asked.build_evaluator()
    made, wrong = measured(work, cve, asked, lists if lists is not None else work / "lists", lab)
    if wrong:
        raise PipelineError("; ".join(wrong)[:900])
    out = published(json.dumps(made["accepted"]).encode(), list(dict.fromkeys(r["state"] for r in made["proof"]["results"] if r["proven"] == "yes")))
    kept = proof(work, cve, made, out, day.isoformat())
    target = content / "added" / "detections" / f"{cve}.json"
    before = target.read_bytes() if target.is_file() else None
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(out)
    done = subprocess.run([str(scanner), "lint", "--only-add", str(target)], capture_output=True, text=True, check=False)
    line = {"id": cve, "day": day.isoformat(), "run": run, "from": source, "state": "built", "why": _summary(json.loads(out), json.loads(kept)),
            "check": {"sha256": hashlib.sha256(out).hexdigest(), "says": "condition", "tests": sorted(tests or [])}}  # fmt: skip
    problems = ([f"the scanner refuses it: {(done.stdout + done.stderr).strip()[-400:]}"] if done.returncode else []) + ledger.problems(line)
    if problems:
        target.unlink() if before is None else target.write_bytes(before)
        raise PipelineError("; ".join(problems))
    path = content / "added" / "proofs" / f"{cve}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(kept)
    ledger.add(line, content / "ledger.jsonl")
    return line
