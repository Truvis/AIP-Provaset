"""Write the hashes in schema/forge/examples again after a shape or an example was changed on purpose.

    python -m provaforge.forge.tests.relink_example

It changes hashes only. The answers in proof.json and attacks.json came from the
scanner for the check in detection.json: when the expression of server-setting
changes, that check and its answers have to be made again, and this script
refuses.
"""

import json
import sys

from provaforge.forge import contracts, library, templates
from provaforge.schemas import find_schema_dir
from provaforge.util import write_text


def main() -> int:
    folder = find_schema_dir() / "forge" / "examples"
    names = ("claims", "form", "states", "proof", "attacks", "score", "detection")
    documents = {name: json.loads((folder / f"{name}.json").read_text(encoding="utf-8")) for name in names}
    form = documents["form"]
    entry = library.shape(form["shape"]["id"])
    rendered = templates.render(entry["id"], contracts.slot_values(form), complete_statement=form["complete_statement"]["value"])
    if rendered.expr != documents["detection"]["exposure"]["expr"]:
        print("the shape gives another expression: make the example again", file=sys.stderr)
        return 1
    form["shape"] |= {"version": entry["version"], "sha256": library.shape_sha256(entry["id"])}
    for name, field, source in contracts.LINKS:
        documents[name][field] = contracts.digest(documents[source])
    checked = contracts.digest(documents["detection"])
    for name in ("proof", "attacks"):
        documents[name]["detection_sha256"] = checked
    inputs = documents["score"]["inputs"]
    inputs |= {f"{name}_sha256": contracts.digest(documents[name]) for name in ("claims", "form", "states", "proof", "attacks", "detection")}
    for name, document in documents.items():
        write_text(folder / f"{name}.json", json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
