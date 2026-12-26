"""Does a flaw apply on a machine? The files applies/<distro>-<release>.jsonl.gz (docs/SPEC.md section 7.4).

A file says for the flaws of one release what each of them takes: conditions, each written once with its sources,
who read and checked it and how it was proven, and the flaws that use them. The scanner asks the machine and gives
one of five answers.

data/applies/<distro>-<release>.jsonl is the readable form, and the one that people read and change. `write` checks
it and packs it. `study` made the first one from the study of a server with Debian 13.

    python -m provaforge.applies check pipeline/provaforge/data/applies/*.jsonl
    python -m provaforge.applies write --out <directory> [--time <time>]
"""
