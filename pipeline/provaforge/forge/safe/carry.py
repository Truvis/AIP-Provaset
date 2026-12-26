"""The detection that carries a harmless test. In the lab: the one of this run, the released one, or a plain one from the rows for the lab alone.

Afterwards both halves ask proven() when they make the check, so that it has the test of this flaw and no other one.
"""

from __future__ import annotations

import copy
import tempfile
from pathlib import Path
from typing import Any

from ...util import read_json, write_json
from .. import contracts
from ..back.scanner import REPO, Scanner

FAMILY = {"deb": ("debian", "dpkg"), "rpm": ("rhel", "rpm"), "apk": ("alpine", "apk")}


def detection(folder: contracts.ForgeDir, cve: str, test: dict[str, Any], released: Path | None = None) -> dict[str, Any]:
    """The detection with the test in it. The files stay as they are."""
    for path in (folder.detection_dir / f"{cve}.json", (released or REPO / "content/detections") / f"{cve}.json"):
        if path.is_file():
            return copy.deepcopy(read_json(path)) | {"safe_test": test}
    return plain(cve, read_json(folder.rows if folder.rows.is_file() else folder.root.parent / "rows.json")["rows"]) | {"safe_test": test}


def proven(folder: contracts.ForgeDir) -> dict[str, Any]:
    """{"safe_test": the test}, when the lab has shown it and the gate takes it. It stands beside the condition and changes no answer of it."""
    if not (folder.safetest.is_file() and folder.safeproof.is_file()):
        return {}
    documents = {"safetest": read_json(folder.safetest), "safeproof": read_json(folder.safeproof)}
    if folder.public.is_file():
        documents["public"] = read_json(folder.public)
    if contracts.chain_problems(documents) or documents["safeproof"]["decision"] != "accept_for_review" or documents["safetest"]["test"] is None:
        return {}
    return {"safe_test": documents["safetest"]["test"]}


def plain(cve: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Only the version rows, for the lab: the scanner needs a whole detection to load a test. Never released, and it says so."""
    row = next(r for r in rows if r["status"] == "fixed" and r["ecosystem"] in FAMILY)
    family, manager = FAMILY[row["ecosystem"]]
    name = (row.get("binaries") or [row["package"]])[0]

    def facts(version: str) -> dict[str, Any]:
        return {"os": {"id": row["distro"], "version_id": row["release"], "family": family},
                "pkg": {name: {"version": version, "arch": "amd64", "manager": manager, "source": row["package"], "source_version": version}}}

    return {
        "schema_version": "1.0", "id": cve, "title": f"{cve}: carrier of a harmless test in the lab", "summary": "Made by the lab from the version rows. It is not released.",
        "severity": {"label": "unknown"}, "references": [{"url": f"https://www.cve.org/CVERecord?id={cve}", "kind": "cve"}], "applicability": {"rows": rows}, "requires": [],
        "validation": {"tier": "draft", "may_lower": False}, "provenance": {"authored_by": "pipeline", "reviewed_by": [], "sources": [{"url": f"https://www.cve.org/CVERecord?id={cve}"}]},
        "tests": [{"name": "below the fix", "facts": facts("0"), "expect": {"verdict": "exposed"}}, {"name": "the fix", "facts": facts(row["fixed"]), "expect": {"verdict": "not_affected"}}],
    }


def lint(scanner: Scanner, document: dict[str, Any]) -> list[str]:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / f"{document['id']}.json"
        write_json(path, document)
        return scanner.lint(path)
