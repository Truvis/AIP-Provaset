"""docs/SOURCES.md, the register of sources for a reader who is not a developer.

The page is made from sources/register.yaml and nothing else. The same
register gives the same bytes, and a test fails when the two do not match.
"""

from __future__ import annotations

from collections import Counter

from .register import ASK, CANDIDATE, CONNECTED, FACTS, GREEN, NO, REFUSED, USED, WAITING, Register, Source

COLOURS = {
    GREEN: "We may use the list in a product for sale and pass it on. The duty stands beside it.",
    FACTS: "We may read it, compare with it and link to it. We may not pass the list on.",
    ASK: "The terms are missing, unclear or too narrow. We wait for a written answer.",
    NO: "The terms or our own rules forbid it. The programs refuse the address.",
}
STATES = {
    USED: "Provaset uses it today.",
    CONNECTED: "A program reads it already. What it gives is not yet part of the product, or only of a release for tests.",
    CANDIDATE: "Nobody has connected it yet. The colour says what would be allowed.",
    WAITING: "Not used before the publisher has answered. The number of a letter names the draft in docs/research/sources/letters.md. No letter has been sent yet.",
    REFUSED: "Not used.",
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
}


def _purpose(word: str) -> str:
    if word.startswith("list "):
        return f"the list \"{word.removeprefix('list ')}\""
    return PURPOSES.get(word, word)


def _cell(text: str) -> str:
    return text.replace("|", "/")


def _duties(source: Source) -> str:
    data = source.data
    words = data.get("duty") or ", ".join(data["duties"])
    if not words:
        return "none" if source.colour == GREEN else "-"
    return words[0].upper() + words[1:]


def _licence(source: Source) -> str:
    licence = source.data["licence"]
    return f"[{_cell(licence['name'])}]({licence['address']})"


def _state(source: Source) -> str:
    letter = source.data.get("letter")
    return source.state + (f", letter {letter}" if letter else "")


def _table(head: list[str], rows: list[list[str]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head), *("| " + " | ".join(map(_cell, row)) + " |" for row in rows), ""]


def _shorten(text: str, limit: int = 220) -> str:
    """The first sentences of a text, up to a limit."""
    if len(text) <= limit:
        return text
    cut = text.rfind(". ", 0, limit)
    return text[: cut + 1] if cut > 40 else text[: text.rfind(" ", 0, limit)] + " ..."


def render(known: Register) -> str:
    colours, states = Counter(s.colour for s in known.sources), Counter(s.state for s in known.sources)
    in_use = [s for s in known.sources if s.state in (USED, CONNECTED)]
    read = sorted({s.data["licence"]["read_on"] for s in known.sources})
    lines = [
        "# Where our data comes from",
        "",
        "<!-- Made from sources/register.yaml by \"provaforge sources doc\". Do not edit: change the register and run it again. -->",
        "",
        f"Provaset knows {len(known.sources)} public lists, feeds and pages. This page says for each one who publishes it, what it is good for, what we may do with it and whether we use it. "
        f"The terms were read at the source between {read[0]} and {read[-1]}. It is a reading by people and programs and not legal advice.",
        "",
        "The programs that fetch data look into the same register. They refuse an address that is not in it, and a release refuses data that may not be passed on.",
        "",
        "## What the words mean",
        "",
    ]
    lines += _table(["Colour", "Number", "Meaning"], [[f"**{c}**", str(colours[c]), text] for c, text in COLOURS.items()])
    lines += _table(["State", "Number", "Meaning"], [[f"**{c}**", str(states[c]), text] for c, text in STATES.items()])
    lines += [
        "## What we use",
        "",
        "\"Pass on\" says what customers may get: *yes* the data, *facts* single facts and short quotes with a link, *test* nothing before the publisher has answered.",
        "",
    ]
    lines += _table(
        ["Source", "Publisher", "What for", "Licence", "Pass on", "What we owe", "How often it changes"],
        [
            [f"[{s.data['name']}]({s.data['address']})" + (" (connected)" if s.state == CONNECTED else ""), s.data["publisher"], "; ".join(map(_purpose, s.data["used_by"])), _licence(s), s.data["may"]["pass_on"], _duties(s), s.data["update"]]
            for s in sorted(in_use, key=lambda s: (s.state != USED, known.groups.index(s.data["group"])))
        ],
    )
    exceptions = [s for s in in_use if "exception" in s.data]
    if exceptions:
        lines += ["In use although the terms are open:", "", *(f"- **{s.data['name']}**: {s.data['exception']}." for s in exceptions), ""]
    lines += ["## All sources by subject", ""]
    for group in known.groups:
        members = [s for s in known.sources if s.data["group"] == group]
        if not members:
            continue
        lines += [f"### {group}", ""]
        lines += _table(
            ["Source", "Publisher", "What it brings", "Colour", "Licence", "State"],
            [[f"[{s.data['name']}]({s.data['address']})", s.data["publisher"], _shorten(s.data["brings"]), s.colour, _licence(s), _state(s)] for s in members],
        )
    lines += [
        "## How this page stays true",
        "",
        "`provaforge sources check` asks every source in use whether it still answers, whether the deciding sentence still stands on the page with the terms, and whether the list still has its form. "
        "It waits two seconds between two requests to one site, respects robots.txt and never tries twice. A person reads the result and changes the register.",
        "",
    ]
    return "\n".join(lines)
