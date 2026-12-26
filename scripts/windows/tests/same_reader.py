"""Copies the reader part of Read-ProvasetFacts.ps1 into Record-Provaset.ps1, and the three programs
of a prepared machine into Prepare-ProvasetTarget.ps1.

Each script is one file on purpose, so that a person has to copy only one. Change
the programs in their own files and run this.
"""

import re
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
PART = re.compile(r"# region PROVASET READER.*# endregion PROVASET READER\n", re.S)

source = PART.search((HERE / "Read-ProvasetFacts.ps1").read_text(encoding="ascii"))
target = HERE / "Record-Provaset.ps1"
target.write_text(PART.sub(lambda _: source.group(0), target.read_text(encoding="ascii"), count=1), encoding="ascii")

PROGRAMS = re.compile(r"# region PROVASET PROGRAMS\n.*?# endregion PROVASET PROGRAMS\n", re.S)


def programs() -> str:
    """The part of Prepare-ProvasetTarget.ps1 that holds the three programs as text."""
    out = ["# region PROVASET PROGRAMS\n# The three programs that this script writes to the machine, word for word as in their own files.\n"]
    for name in "Send", "Save", "Read":
        text = (HERE / f"{name}-ProvasetFacts.ps1").read_text(encoding="ascii").rstrip("\n")
        assert not re.search(r"^'@", text, re.M), "this line would end the text"
        out.append(f"\n$Pvt{name}Facts = @'\n{text}\n'@\n")
    return "".join(out) + "# endregion PROVASET PROGRAMS\n"


target = HERE / "Prepare-ProvasetTarget.ps1"
target.write_text(PROGRAMS.sub(lambda _: programs(), target.read_text(encoding="ascii"), count=1), encoding="ascii")
