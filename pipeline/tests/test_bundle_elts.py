"""Debian after its end of support: the tracker of Extended LTS, read piece by piece."""

from __future__ import annotations

import json
from datetime import date

import pytest
from conftest import REPO_ROOT
from feedsite import Site

from provaforge import config, platforms
from provaforge.bundles import elts, files
from provaforge.bundles.build import build
from provaforge.bundles.model import FeedError
from provaforge.util import read_json


def release(status, fixed=None, urgency="not yet assigned", have="1.0-1+deb11u2"):
    return {"status": status, "repositories": {"bullseye": have, "bullseye-lts": have}, "urgency": urgency, **({"fixed_version": fixed} if fixed else {})}


def tracker(**packages) -> dict:
    return {name: {cve: {"description": "Text.", "scope": "remote", "releases": {"bullseye": entry} if "status" in entry else entry} for cve, entry in entries.items()} for name, entries in packages.items()}


GOOD = tracker(
    apache2={
        "CVE-2024-0001": release("resolved", "1.0-1+deb11u2"), "CVE-2024-0002": release("open"), "CVE-2024-0003": release("resolved", "0"),
        "CVE-2024-0004": release("open", urgency="unimportant"), "CVE-2024-0005": release("open", urgency="end-of-life"), "CVE-2024-0006": release("undetermined"),
        "TEMP-0000001-ABCDEF": release("open"),
    },
    chromium={"CVE-2024-0005": {"bullseye": release("open", urgency="end-of-life"), "buster": release("open", urgency="end-of-life"), "bookworm": release("open")}},
)


def read(tmp_path, document, releases=("11",)):
    path = tmp_path / "tracker.json"
    path.write_text(document if isinstance(document, str) else json.dumps(document))
    return elts.read_elts(path, releases, least=0)


def test_what_an_entry_means(tmp_path):
    data = read(tmp_path, GOOD, ("10", "11"))
    ten, eleven = data.rows
    assert eleven.packages[("apache2", "")] == {
        "2024-0001": ("fixed", "1.0-1+deb11u2"), "2024-0002": ("unfixed", ""), "2024-0003": ("not_affected", ""), "2024-0004": ("not_affected", ""),
        # Nobody has looked whether the old version has the flaw. That is neither "affected" nor "not affected".
        "2024-0005": ("undetermined", ""), "2024-0006": ("undetermined", ""),
    }
    assert eleven.packages[("chromium", "")] == {"2024-0005": ("undetermined", "")} and ten.packages == {("chromium", ""): {"2024-0005": ("undetermined", "")}}
    assert eleven.published["apache2"] == ["1.0-1+deb11u2"] and eleven.how == "latest"
    assert {n["reason"]: n["count"] for n in data.notes.as_list()} == {
        "no CVE id yet": 1, "nobody supports the package on this release, so it is written as undetermined": 3, "the feed has not decided yet, so it is written as undetermined": 1}


def test_an_entry_in_another_form_is_never_silent(tmp_path):
    data = read(tmp_path, tracker(vim={"CVE-2024-0001": release("resolved", "no version at all"), "CVE-2024-0002": release("perhaps"), "CVE-2024-0003": {"bullseye": "x"}}))
    # The host has the package, and hears that nobody knows.
    assert set(data.rows[0].packages[("vim", "")].values()) == {("undetermined", "")} and len(data.unusable) == 3


@pytest.mark.parametrize("size", [1, 2, 7, 64, 1 << 21])
def test_the_file_is_read_in_pieces_of_any_size(tmp_path, monkeypatch, size):
    monkeypatch.setattr(elts, "_CHUNK", size)
    path = tmp_path / "x.json"
    document = {"a": {"b": [1, 2, {"c": "}\u00e9,\""}]}, "n": 12345, "last": {}}
    for text in (json.dumps(document), json.dumps(document, indent=2, ensure_ascii=False) + "\n"):
        path.write_text(text, encoding="utf-8")
        assert dict(elts.members(path, 1 << 20)) == document


@pytest.mark.parametrize("text", ["", "[]", '{"a": 1', '{"a": 1} x', '{"a": 1}{"b": 2}', '{"a" 1}', "{1: 2}", '{"a": {"b": 1}', "<html>"])
def test_a_file_that_is_cut_off_or_something_else(tmp_path, text):
    path = tmp_path / "x.json"
    path.write_text(text)
    with pytest.raises(FeedError):
        dict(elts.members(path, 1 << 20))
    with pytest.raises(FeedError):
        elts.read_elts(path, ("11",))


def test_the_file_of_a_release_after_its_end(tmp_path):
    (tmp_path / "content").mkdir()
    site = Site({config.ELTS_TRACKER_DATA_URL: json.dumps(GOOD).encode()})
    whole = elts.LEAST
    try:
        elts.LEAST = 1
        build(tmp_path / "out", downloads=site.downloads(tmp_path / "feeds"), content=tmp_path / "content", only=("elts",), releases={"elts": ("11",)}, meta_from=("redhat",))
    finally:
        elts.LEAST = whole
    entry = next(e for e in read_json(tmp_path / "out" / "manifest.json")["bundles"] if e["kind"] == "rows")
    assert (entry["path"], entry["feed"], entry["distro"], entry["complete"]) == ("rows/debian-11.jsonl.gz", "debian-elts", "debian", True)
    assert len(files.read_rows(tmp_path / "out", entry)) == 7


def test_the_table_of_platforms_knows_that_the_support_has_ended():
    """These releases get rows, and a machine with one of them still hears that its support has ended."""
    table = platforms.load(REPO_ROOT / "content")
    ends = {(p["distro"], p["release"]): date.fromisoformat(p["end_of_support"]) for p in table}
    assert all(ends[("debian", r)] < date(2026, 12, 26) and ("debian", r) in config.ROWS_AFTER_THE_END for r in config.BUNDLE_RELEASES["elts"])
    assert not set(config.BUNDLE_RELEASES["elts"]) & set(config.BUNDLE_RELEASES["debian"]), "two feeds would write one file"
