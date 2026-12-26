"""docs/SOURCES.md, the register of sources for a reader who is not a developer.

The page is made from sources/register.yaml and nothing else. The same
register gives the same bytes, and a test fails when the two do not match.
"""

from __future__ import annotations

from collections import Counter

from .register import CONNECTED, IN_USE, NOT_PUBLIC, OPEN, OTHER_SCANNER, USED, Register, Source

STATES = {
    USED: "Its data is in the product",
    CONNECTED: "A program reads it. What it gives is not in the product yet",
    OPEN: "Nobody has connected it yet",
    NOT_PUBLIC: "Closed: a login, a payment or a block stands before it",
    OTHER_SCANNER: "Closed: nothing that another scanner maker wrote gets into Provaset",
}

# What a stage of the pipeline does with a source, in plain words.
PURPOSES = {
    "discover": "finding new flaws",
    "research": "evidence for single flaws",
    "rows": "versions for single flaws",
    "bundle titles": "titles and severity",
    "bundle kev": "the mark \"known to be attacked\"",
    "bundle debian": "version data for Debian",
    "bundle ubuntu": "version data for Ubuntu",
    "bundle redhat": "version data for Red Hat Enterprise Linux",
    "bundle alpine": "version data for Alpine",
    "bundle almalinux": "version data for AlmaLinux",
    "bundle rocky": "version data for Rocky Linux",
    "bundle azurelinux": "version data for Azure Linux",
    "bundle suse": "version data for SUSE and openSUSE",
    "bundle amazon": "version data for Amazon Linux",
    "bundle elts": "version data for Debian 9, 10 and 11",
}


def _purpose(word: str) -> str:
    if word.startswith("list "):
        return f"the list \"{word.removeprefix('list ')}\""
    return PURPOSES.get(word, word)


def _cell(text: str) -> str:
    return text.replace("|", "/")


def _licence(source: Source) -> str:
    licence = source.data["licence"]
    return f"[{_cell(licence['name'])}]({licence['address']})"


def _name(source: Source) -> str:
    return f"[{source.data['name']}]({source.data['address']})"


def _table(head: list[str], rows: list[list[str]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head), *("| " + " | ".join(map(_cell, row)) + " |" for row in rows), ""]


def _shorten(text: str, limit: int = 150) -> str:
    """The first sentences of a text, up to a limit."""
    if len(text) <= limit:
        return text
    cut = text.rfind(". ", 0, limit)
    return text[: cut + 1] if cut > 40 else text[: text.rfind(" ", 0, limit)] + " ..."


def render(known: Register) -> str:
    states = Counter(s.state for s in known.sources)
    in_use = [s for s in known.sources if s.state in IN_USE]
    lines = [
        "# Where our data comes from",
        "",
        "<!-- Made from sources/register.yaml by \"provaforge sources doc\". Do not edit: change the register and run it again. -->",
        "",
        f"Provaset knows {len(known.sources)} lists, feeds and pages. Every file made from one of them names it, whatever its licence asks for. "
        "The licence and the page behind it are information. Questions about them belong to the owner of the product.",
        "",
    ]
    lines += _table(["State", "Number", "Meaning"], [[f"**{state}**", str(states[state]), text] for state, text in STATES.items()])
    lines += ["## What we use", ""]
    lines += _table(
        ["Source", "Publisher", "What for", "Licence", "What it asks for", "How often it changes"],
        [
            [_name(s) + (" (connected)" if s.state == CONNECTED else ""), s.data["publisher"], "; ".join(map(_purpose, s.data["used_by"])), _licence(s), s.owed(), s.data["update"]]
            for s in sorted(in_use, key=lambda s: (s.state != USED, known.groups.index(s.data["group"])))
        ],
    )
    lines += ["## What can be connected", ""]
    for group in known.groups:
        if members := [s for s in known.sources if s.data["group"] == group and s.state == OPEN]:
            lines += [f"### {group}", ""]
            lines += _table(["Source", "Publisher", "What it brings", "Licence"], [[_name(s), s.data["publisher"], _shorten(s.data["brings"]), _licence(s)] for s in members])
    lines += ["## What stays closed", ""]
    lines += _table(["Source", "Publisher", "State", "Why"], [[_name(s), s.data["publisher"], s.state, s.data["reason"]] for s in known.sources if s.closed])
    return "\n".join(lines)
