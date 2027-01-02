"""Work orders (F13): what the scanner lacks, and how many flaws each new fact would open.

The front half writes an order for a claim that needs a fact. This module adds
what only the back half sees (a class that stays unknown or wrong because of a
fact) and counts over all flaws. Nothing is estimated: "opens" is the number of
entries in asked_by.
"""

from __future__ import annotations

from typing import Any

from .. import contracts, library

# Classes whose unknown answer goes back to one missing fact, and what that fact has to tell.
MISSING: dict[str, dict[str, Any]] = {
    "saved-and-live-differ": {
        "id": "wo-saved-sysctl", "kind": "fact", "title": "The kernel settings that the files of the system bring back at the next start",
        "wanted": "For a named kernel setting the value that sysctl.conf and the files of sysctl.d give it, in the order of systemd-sysctl, next to the live value.",
        "unknown_when": ["One of the directories cannot be listed or a file in it cannot be read.", "A line uses a pattern that the reader does not know."],
        "truth": "systemd-sysctl --cat-config, and sysctl -n after a start of a virtual machine", "still_blocked_by": ["A program can change the value after the start."]},
    "old-process": {
        "id": "wo-old-library", "kind": "fact", "title": "Libraries and archives that a running program loaded before they were replaced",
        "wanted": "For a listed program the files that it has mapped and that are gone or replaced on disk, by package.",
        "unknown_when": ["The account cannot read the maps of the process.", "The program loads its code from an archive, as Java does."],
        "truth": "/proc/<pid>/maps after an update of a library without a restart", "still_blocked_by": ["Java archives need a reader of their own."]},
    "second-program": {
        "id": "wo-instances-of-more-programs", "kind": "fact", "title": "Every instance of a program that is not a listed server",
        "wanted": "The fact instances for one more program: what starts it, its program file, its main file and its settings.",
        "unknown_when": ["The program is started in a way that the reader does not follow."],
        "truth": "The list of processes, and the program's own test or the port that it opens", "still_blocked_by": []},
    "package-without-a-row": {
        "id": "wo-names-of-other-builders", "kind": "rows", "title": "The package names that other builders use for a program",
        "wanted": "A row, or an answer \"version unknown\", when a package holds a program that a check names and no row knows the name of the package.",
        "unknown_when": ["The owner of the program file is not known."], "truth": "The package that owns the program file, asked with the package manager", "still_blocked_by": []},
}


def from_scores(scored: dict[str, dict[str, Any]], kev: set[str] = frozenset()) -> list[dict[str, Any]]:  # type: ignore[assignment]
    """Orders that the attacks of many flaws ask for. scored: CVE to {"attacks", "form"}."""
    asked: dict[str, list[dict[str, Any]]] = {}
    for cve, documents in scored.items():
        for group in documents["attacks"]["classes"]:
            if group["class"] in MISSING and any(c["outcome"] in ("wrong_safe", "known_limit") for c in group["cases"]):
                asked.setdefault(group["class"], []).append({"cve": cve, "claims": [], "slot": None, "gives": "fewer_unknown" if group["class"] != "package-without-a-row" else "a_check"})
    return [_order(MISSING[klass], entries, kev) for klass, entries in asked.items()]


def _order(entry: dict[str, Any], asked_by: list[dict[str, Any]], kev: set[str]) -> dict[str, Any]:
    unique = {(a["cve"], a["gives"]): a for a in asked_by}
    cves = [a["cve"] for a in unique.values()]
    return {**{k: entry[k] for k in ("id", "kind", "title", "wanted", "unknown_when", "truth", "still_blocked_by")}, "asked_by": list(unique.values()),
            "opens": {"checks": sum(a["gives"] == "a_check" for a in unique.values()), "not_exposed": sum(a["gives"] == "not_exposed" for a in unique.values()),
                      "known_exploited": len({c for c in cves if c in kev})}, "status": "open"}


def merge(documents: list[dict[str, Any]], more: list[dict[str, Any]], made_at: str, kev: set[str] = frozenset()) -> dict[str, Any]:  # type: ignore[assignment]
    """One list from the orders of the front half and those of the back half, the most useful first."""
    found: dict[str, dict[str, Any]] = {}
    for order in [o for d in documents for o in d["orders"]] + more:
        if order["id"] in found:
            asked = found[order["id"]]["asked_by"] + order["asked_by"]
            found[order["id"]] = _order(found[order["id"]], asked, kev) | {"status": found[order["id"]]["status"]}
        else:
            found[order["id"]] = _order(order, order["asked_by"], kev) | {"status": order["status"]}
    ordered = sorted(found.values(), key=lambda o: (-o["opens"]["known_exploited"], -o["opens"]["checks"], -o["opens"]["not_exposed"], -len(o["asked_by"]), o["id"]))
    return contracts.require("workorders", {"schema_version": "1.0", "made_at": made_at, "orders": ordered})


def table() -> list[tuple[str, int, int, str]]:
    """The gaps of the known flaws with the number that each would open: (gap, better checks, also not exposed, what is missing)."""
    words = library.known_flaws()["gaps"]
    return [(name, len(opens["check"]), len(opens["not_exposed"]), words[name]) for name, opens in library.gap_counts().items()]
