"""The proofs that are kept with the examples: they belong together, the gate still says the same, and nothing of others is in them."""

import json

import pytest

from provaforge.forge import contracts
from provaforge.forge.back.scanner import REPO
from provaforge.forge.public import claims
from provaforge.forge.safe import gate, make

FOLDER = REPO / "examples/safe-tests"
FLAWS = sorted(p.name for p in (FOLDER / "proof").iterdir())


def load(cve, name):
    return json.loads((FOLDER / "proof" / cve / f"{name}.json").read_text(encoding="utf-8"))


def test_every_example_has_its_proof():
    assert FLAWS == sorted(p.stem for p in (FOLDER / "detections").glob("*.json")) and len(FLAWS) >= 4


@pytest.mark.parametrize("cve", FLAWS)
def test_the_proof_still_holds(cve):
    documents = {name: load(cve, name) for name in ("public", "safetest", "safeproof")}
    for name, document in documents.items():
        assert contracts.errors(name, document) == []
    assert contracts.chain_problems(documents) == []
    # The same claims give the same test, and the same machines the same decision.
    assert make.make(documents["public"], made_at=documents["safetest"]["made_at"]) == documents["safetest"]
    proof = documents["safeproof"]
    runs = [{k: v for k, v in run.items() if k not in ("result", "why")} for run in proof["runs"]]
    again = gate.decide(documents["safetest"], runs, [], {n["state"]: n["why"] for n in proof["not_built"]}, made_at=proof["made_at"], scanner=proof["scanner"])
    assert again == proof and proof["decision"] == "accept_for_review" and proof["reviewed_by"] == []


@pytest.mark.parametrize("cve", FLAWS)
def test_the_detection_has_the_proven_test_and_no_reviewer(cve):
    detection = json.loads((FOLDER / "detections" / f"{cve}.json").read_text(encoding="utf-8"))
    assert detection["safe_test"] == load(cve, "safetest")["test"] and not detection["provenance"]["reviewed_by"]
    released = REPO / "content/detections" / f"{cve}.json"
    if released.is_file():
        assert {k: v for k, v in detection.items() if k != "safe_test"} == json.loads(released.read_text(encoding="utf-8"))


@pytest.mark.parametrize("cve", FLAWS)
def test_only_short_quotes_of_others_are_kept(cve):
    public = load(cve, "public")
    quotes = [s["quote"] for part in (public["claims"], public["ways"]) for entry in part for s in entry["sources"]]
    assert quotes and max(map(len, quotes)) <= 600
    assert all(len(source["sha256"]) == 64 and source["url"].startswith("https://") for source in public["sources"])
    # Nothing of the program of somebody else, or of a source that nobody knows, stands in the repository.
    known = {s["id"]: s["rank"] != "unknown" and s["what"] != "checker" for s in public["sources"]}
    assert all(known[s["source"]] or s["quote"] == claims.NOT_KEPT for part in (public["claims"], public["ways"]) for entry in part for s in entry["sources"])


def test_a_check_gets_a_test_only_after_its_gate(tmp_path):
    from provaforge.forge.safe import carry
    from provaforge.util import write_json

    folder = contracts.ForgeDir(tmp_path)
    documents = {name: load("CVE-2023-48795", name) for name in ("public", "safetest", "safeproof")}

    def put(**changed):
        for name, document in {**documents, **changed}.items():
            write_json(getattr(folder, name), document)
        return carry.proven(folder)

    assert carry.proven(folder) == {}  # nobody has made one
    assert put() == {"safe_test": documents["safetest"]["test"]}
    assert put(safeproof=documents["safeproof"] | {"decision": "refuse"}) == {}
    # Another test than the one that was proven, or other claims than the ones it was made from.
    assert put(safetest=documents["safetest"] | {"made_at": "2027-01-01T00:00:00Z"}) == {}
    assert put(public=documents["public"] | {"repositories_found": 999}) == {}
    folder.safeproof.unlink()
    assert carry.proven(folder) == {}
