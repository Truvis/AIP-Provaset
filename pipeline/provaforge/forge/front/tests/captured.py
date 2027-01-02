"""What "provaforge research" and "provaforge rows" leave behind for one real flaw, from the captured pages of the pipeline, and answers to it."""

import copy
import importlib.util
import json
import re
import sys

import pytest

from provaforge import research as research_stage
from provaforge import rows as rows_stage
from provaforge.config import HostPolicy
from provaforge.forge import contracts
from provaforge.forge.front import chain, readers
from provaforge.scope import load_scope
from provaforge.util import read_json, write_text

from .material import claim, reading

REPO = contracts.find_schema_dir().parent
FIXTURES = REPO / "pipeline" / "tests" / "fixtures"
CVE = "CVE-2021-23017"

NGINX = {"program": "nginx"}


def stages(out, cve):
    """The stages research and rows on the captured feeds and pages."""
    spec = importlib.util.spec_from_file_location("pipeline_conftest", REPO / "pipeline" / "tests" / "conftest.py")
    captured = importlib.util.module_from_spec(spec)
    sys.modules["pipeline_conftest"] = captured
    spec.loader.exec_module(captured)
    scope = load_scope(FIXTURES / "scope.yaml")
    research_stage.research(out, cve, fetcher=captured.FixtureFetcher(HostPolicy(extra_advisory_hosts=scope.advisory_hosts)), scope=scope, now=captured.NOW)
    rows_stage.rows(out, cve, scope=scope)
    return out


@pytest.fixture
def work(tmp_path):
    return stages(tmp_path / "work", CVE)


def find(work, sentence, cve=CVE):
    """(page, the words as the page has them) of a sentence, found by its first words."""
    for number, document in enumerate(chain.pages.load(work, cve)[1], start=1):
        at = re.search(sentence, " ".join(document["text"].split()))
        if at:
            return number, at.group(0)
    raise AssertionError(f"no page says {sentence!r}")


def both_readings(work):
    page, needed = find(work, r"[^.]*only affects nginx if the \W?resolver\W? directive is used[^.]*\.")
    main = claim("precondition", needed, document=page, setting="resolver", test="is_set", completeness="complete", **NGINX)
    page, words = find(work, r"[^.]*1-byte memory overwrite[^.]*\.")
    reach = claim("reach", words, document=page, **NGINX)
    return reading(main, reach), reading(copy.deepcopy(main))


def answer(folder, output):
    (folder / "answer.json").write_text(json.dumps(output), encoding="utf-8")
    (folder / "model.txt").write_text("written by hand for a test\n", encoding="utf-8")


def handed(work):
    """Runs with files until the form is there."""
    folder = chain.forge_dir(work, CVE)
    way = readers.Handoff(folder.packets)
    with pytest.raises(chain.Waiting, match="waiting for a .* b "):
        chain.run(work, CVE, way)
    for label, output in zip("ab", both_readings(work)):
        answer(folder.packets / f"reading-{label}", output)
    return way


def change_page(work, change):
    """The page that the condition quotes, fetched again with another text."""
    layout = chain.WorkDir(work).cve(CVE)
    bundle = read_json(layout.bundle)
    inputs = read_json(chain.forge_dir(work, CVE).inputs)
    url = next(p["url"] for p in inputs["pages"] if p["claims"])
    item = next(i for i in bundle["items"] if i["url"] == url and i.get("text_file"))
    path = layout.evidence / item["text_file"]
    write_text(path, change(path.read_text(encoding="utf-8")))
    return url
