"""Damaged and hostile files: one of them ends the reading of itself and of nothing else.

Each case here once stopped a whole run. They were found by changing real documents at random.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

import msrcsite
import pytest
from feedsite import Site
from listsite import SUPPORT, notice, pages, site

from provaforge.advisories import network, spans
from provaforge.advisories.publishers import INDUSTRIAL
from provaforge.bundles.model import FeedError, Notes
from provaforge.cvelist import devices
from provaforge.cvelist.record import Record
from provaforge.lists import build, industrial
from provaforge.microsoft import months

NOW = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
CSAF = "https://filestore.fortinet.com/fortiguard/psirt/csaf_a-flaw_fg-ir-26-001.json"


class Shelf:
    def __init__(self, *documents: tuple[str, object]) -> None:
        self._documents = documents

    def documents(self, publisher: str):
        return [(url, json.dumps(body).encode()) for url, body in self._documents]


def fortinet(products: object = None) -> dict:
    whole = {"product_status": {"known_affected": ["FortiOS >=7.4.0|<=7.4.3"], "known_not_affected": ["FortiOS-7.4.4", "FortiOS/ 7.2 all versions"]}, "cve": "CVE-2099-0001"}
    branches = [
        {"category": "product_version_range", "name": "FortiOS/>=7.4.0|<=7.4.3", "product": {"product_id": "FortiOS >=7.4.0|<=7.4.3", "name": "FortiOS"}},
        {"category": "product_version_range", "name": "FortiOS/ 7.2 all versions", "product": {"product_id": "FortiOS/ 7.2 all versions", "name": "FortiOS"}},
    ]
    tree = {"branches": [{"category": "vendor", "name": "Fortinet PSIRT", "branches": [{"category": "product", "name": "FortiOS", "branches": branches}]}]} if products is None else products
    head = {"csaf_version": "2.0", "title": "A flaw", "publisher": {"name": "Fortinet"}, "tracking": {"id": "FG-IR-26-001", "current_release_date": "2026-01-01T00:00:00Z"}}
    return {"document": head, "product_tree": tree, "vulnerabilities": [whole]}


@pytest.mark.parametrize("tree", ({"branches": [{"product": {}}]}, {"branches": "text"}, {"branches": [7]}, {"branches": [{"category": "vendor", "name": "x", "product": None}]}))
def test_a_damaged_notice_does_not_stop_the_others(tree) -> None:
    reader = devices.Reader()
    (out,) = network.merge(Shelf((CSAF.replace("001", "002"), fortinet(tree)), (CSAF, fortinet())), reader, (network.fortinet.FEED,))  # type: ignore[arg-type]
    assert out.documents == 2 and sum(out.unusable.counts.values()) == 1
    line = reader.line(devices.BY_ID["fortios"])
    answers = [devices.judge(line, "fortios", v)["2099-0001"] for v in ("7.4.3", "7.4.4", "7.2.9", "7.0.17")]
    assert answers == [devices.AFFECTED, devices.GOOD, devices.GOOD, devices.UNKNOWN], "7.2 is called good by name, and nobody speaks about 7.0"


@pytest.mark.parametrize("patterns", (["text"], [["x"]], 5, [None]))
def test_a_damaged_pattern_of_sonicwall(patterns) -> None:
    raw = [{"advisory_id": "SNWLID-2099-0001", "cve": "CVE-2099-0001", "patterns": patterns}]
    (out,) = network.merge(Shelf(("https://psirtapi.global.sonicwall.com/api/v1/vulnsummary/", raw)), devices.Reader(), (network.sonicwall.FEED,))  # type: ignore[arg-type]
    assert sum(out.unusable.counts.values()) == 1


def test_an_industrial_notice_without_a_number() -> None:
    def documents(number: str):
        return [("https://example.org/x.json", notice(number, "Maker", [("Controller", "", "<2.0")], "CVE-2099-0001"))]

    made = industrial.read({identifier: documents("" if identifier == "siemens" else "N-1") for identifier in INDUSTRIAL})
    assert len(made.lines) == 1


@pytest.mark.parametrize("body", (b'{"result": [{"name": 5}]}', b'{"result": {"a": 1}}', b"[]", b'{"result": [' * 2000))
def test_a_source_with_another_structure_leaves_the_other_lists_alone(tmp_path, monkeypatch, body) -> None:
    monkeypatch.setattr(build, "LISTS", {n: build.Spec(s.about, s.sources, 1, s.make, s.dated) for n, s in build.LISTS.items()})
    where = Site(pages() | {SUPPORT: body})
    summary = build.build(tmp_path / "out", downloads=where.downloads(tmp_path / "feeds"), now=NOW, only=("end-of-support", "ports"))
    assert summary["failed"] == ["end-of-support"] and summary["lists"]["ports"].startswith("new")


def test_a_reader_that_stumbles_is_a_source_that_failed(tmp_path, monkeypatch) -> None:
    def stumble(sources, jobs):
        raise AttributeError("'str' object has no attribute 'items'")

    lists = {n: build.Spec(s.about, s.sources, 1, s.make, s.dated) for n, s in build.LISTS.items()}
    monkeypatch.setattr(build, "LISTS", lists | {"maker-curl": build.Spec("x", ("curl",), 1, stumble)})
    summary = build.build(tmp_path / "out", downloads=site().downloads(tmp_path / "feeds"), now=NOW, only=("maker-curl", "ports"))
    assert summary["failed"] == ["maker-curl"] and "another structure" in summary["lists"]["maker-curl"] and summary["lists"]["ports"].startswith("new")


@pytest.mark.parametrize("change", (lambda d: d["DocumentTracking"].pop("CurrentReleaseDate"), lambda d: d.update(Vulnerability={"a": 1})))
def test_a_monthly_document_of_another_structure(change) -> None:
    document = _month()
    change(document)
    with pytest.raises(FeedError, match="another structure"):
        months.reduce(document, Notes())


def test_an_entry_of_a_monthly_document_that_is_none() -> None:
    document, unusable = _month(), Notes()
    document["Vulnerability"] += ["text", 7, None]
    head, flaws = months.reduce(document, unusable)
    assert flaws and sum(unusable.counts.values()) == 3


def _month() -> dict:
    return next(json.loads(body) for url, body in msrcsite.site_pages().items() if "/cvrf/" in url and "updates" not in url and json.loads(body).get("Vulnerability"))


def test_a_long_text_in_the_place_of_a_version_costs_no_time() -> None:
    begun = time.monotonic()
    for piece in ("1.", "9", " ", "<", "7.0.0 through ", "and ", "V", "1 to "):
        assert spans.read(piece * 20_000, is_range=True) is None and spans.read(piece * 20_000, is_range=False) is None
    assert time.monotonic() - begun < 2


@pytest.mark.parametrize("bad", ({"version": "7.4.0", "lessThan": "7.4.4", "status": "affected", "changes": 5}, {"version": "7.4.0", "lessThan": ["7.4.4"], "status": "affected"}, "text", None, 7))
def test_a_record_with_a_damaged_version_clears_nothing(bad) -> None:
    """What is lost must not look like "not affected"."""
    entry = {"product": "PAN-OS", "defaultStatus": "unaffected", "versions": [{"version": "11.1.0", "lessThan": "11.1.4", "status": "affected"}, bad]}
    reader = devices.Reader()
    reader.take(Record("2099-0001", "palo_alto", "2026-12", [entry]))
    line = reader.line(devices.BY_ID["panos"])
    assert [devices.judge(line, "panos", v)["2099-0001"] for v in ("11.1.3", "11.2.1", "12.1.2")] == [devices.AFFECTED, devices.UNKNOWN, devices.UNKNOWN]


@pytest.mark.parametrize("versions", ("7.4.0", 5, {"version": "7.4.0"}, []))
def test_a_record_without_a_list_of_versions(versions) -> None:
    reader = devices.Reader()
    reader.take(Record("2099-0001", "fortinet", "2026-12", [{"product": "FortiOS", "defaultStatus": "unaffected", "versions": versions}]))
    assert devices.judge(reader.line(devices.BY_ID["fortios"]), "fortios", "7.4.1") == {"2099-0001": devices.UNKNOWN}
