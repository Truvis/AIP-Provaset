"""Copies the reader part of Read-ProvasetFacts.ps1 into Record-Provaset.ps1.

Each script is one file on purpose, so that a person has to copy only one. Change
the reader in Read-ProvasetFacts.ps1 and run this.
"""

import re
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
PART = re.compile(r"# region PROVASET READER.*# endregion PROVASET READER\n", re.S)

source = PART.search((HERE / "Read-ProvasetFacts.ps1").read_text(encoding="ascii"))
target = HERE / "Record-Provaset.ps1"
target.write_text(PART.sub(lambda _: source.group(0), target.read_text(encoding="ascii"), count=1), encoding="ascii")
