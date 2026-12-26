"""From the form to a check that the real scanner takes, with what the evidence knows."""

import os

import pytest

from provaforge.forge import contracts
from provaforge.forge.front import build, chain
from provaforge.schemas import DETECTION_REF, schema_errors
from provaforge.util import read_json, write_json

from .captured import CVE, handed, work  # noqa: F401 (work is a fixture)

BINARY = os.environ.get("PROVASET_BIN", "").strip()
pytestmark = pytest.mark.skipif(not BINARY, reason="PROVASET_BIN names no scanner")


@pytest.fixture(scope="module")
def scanner():
    from provaforge.forge.back.scanner import Scanner

    out = Scanner(BINARY)
    out.build_evaluator()
    return out


def test_a_check_that_the_scanner_takes(work, scanner):  # noqa: F811
    chain.run(work, CVE, handed(work))
    path = build.build(work, CVE, scanner)
    detection, folder = read_json(path), chain.forge_dir(work, CVE)
    assert schema_errors(DETECTION_REF, detection) == [] and scanner.lint(path) == [] and scanner.test(path)[0]
    assert "resolver" in detection["title"] or "nginx" in detection["title"].lower()
    assert detection["severity"]["label"] in ("high", "critical", "medium") and detection["provenance"]["reviewed_by"] == []
    # The quotes are those of the pages, and every page and feed is named with its hash.
    pages = {p["url"]: p["sha256"] for p in read_json(folder.claims)["evidence"]["pages"]}
    assert all("resolver" in e["quote"] and e["url"] in pages for e in detection["exposure"]["evidence"])
    sources = {s["url"]: s["sha256"] for s in detection["provenance"]["sources"]}
    assert set(pages) <= set(sources) and len(sources) > len(pages)
    products = [r for r in detection["applicability"]["rows"] if r["ecosystem"] == "product"]
    assert ({"fact": "product", "name": "nginx"} in detection["requires"]) == bool(products)
    states, form = read_json(folder.states), read_json(folder.form)
    assert contracts.states_problems(states, form) == []
    assert "The condition as the scanner reads it" in folder.page.read_text(encoding="utf-8")


def test_every_bound_has_a_test_on_both_sides(work, scanner):  # noqa: F811
    chain.run(work, CVE, handed(work))
    detection = read_json(build.build(work, CVE, scanner))
    names = {t["name"].split(":")[0] for t in detection["tests"]}
    rows = [r for r in detection["applicability"]["rows"] if r["ecosystem"] != "product" and r["status"] == "fixed"]
    assert {r["id"] for r in rows} <= names and len(detection["tests"]) <= build.MAX_TESTS
    # A bound that is moved is noticed.
    path = chain.forge_dir(work, CVE).detection_dir / f"{CVE}.json"
    for change in ("0.1", "999:1"):
        broken = read_json(path)
        broken["applicability"]["rows"][0]["fixed"] = change
        write_json(work / f"{CVE}.json", broken)
        assert not scanner.test(work / f"{CVE}.json")[0]


def test_the_fallback_has_the_same_rows_and_no_condition(work, scanner):  # noqa: F811
    chain.run(work, CVE, handed(work))
    path = build.build(work, CVE, scanner)
    deep, plain = read_json(path), read_json(path.with_name(f"{CVE}.version-only.json"))
    assert plain["exposure"] is None and plain["applicability"] == deep["applicability"] and plain["validation"]["tier"] == "T2"
    assert plain["title"] == deep["title"]


def test_a_form_that_was_changed_is_not_built(work, scanner):  # noqa: F811
    chain.run(work, CVE, handed(work))
    with pytest.raises(build.BuildError, match="no form yet"):
        build.build(work, "CVE-2099-0001", scanner)
    path = chain.forge_dir(work, CVE).form
    form = read_json(path)
    form["slots"][1]["value"]["op"] = "is_not_set"
    form["claims_sha256"] = "0" * 64
    write_json(path, form)
    with pytest.raises(build.BuildError, match="other claims"):
        build.build(work, CVE, scanner)
