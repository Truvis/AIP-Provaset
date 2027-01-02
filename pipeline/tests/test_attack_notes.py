"""Our own claims about attacks: what is proved, what waits for a person, and what is shipped (docs/INTEL.md section 6)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from conftest import NOW

from provaforge import schemas
from provaforge.fetch import PURPOSE_ADVISORY, FetchError, FetchResult
from provaforge.intel import notes
from provaforge.intel.prove import plain, policy, prove
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex

REPOSITORY = Path(__file__).resolve().parents[2]
PAGE = "https://www.example.com/report"
OPEN = "https://project.example.org/advisory"
PERSON = {"reviewed_by": "Jane Example", "reviewed_on": "2026-12-24"}
STATEMENT = {"publisher": "Example Labs", "url": PAGE, "published": "2023-11-03", "hand": "first", "signal": "in_the_wild_attempts", "words": "We saw attacks on the loader", "product": "glibc", "by": "agent"}
HINT = {"text": "A setuid program starts with a prepared environment.", "look_in": ["auditd"], "publisher": "The project", "url": OPEN, "words": "started with the variable set", "by": "agent"}
NAME = {"kind": "actor", "name": "Example Badger", "says": "suspected", "publisher": "Example Labs", "url": PAGE, "published": "2023-11-03", "words": "we suspect Example Badger", "product": "glibc", "by": "agent"}
TECHNIQUE = {"id": "T1068", "role": "way_in", "why": "The attacker needs an account", "by": "agent", "read_on": "2026-12-20"}
PAGES = {
    PAGE: "<h1>CVE-2023-4911 in glibc</h1><p>We  saw attacks\u00a0on the <b>loader</b>, and we suspect Example Badger.</p>",
    OPEN: "<p>CVE-2023-4911: a program that is started with the variable set ends.</p>",
}


class Pages:
    def __init__(self, bodies):
        self.bodies, self.asked = dict(bodies), []

    def get(self, url, *, max_bytes, purpose):
        assert purpose == PURPOSE_ADVISORY
        self.asked.append(url)
        if url not in self.bodies:
            raise FetchError("status", f"{url}: HTTP 404")
        body = self.bodies[url].encode()
        return FetchResult(url=url, final_url=url, status=200, content_type="text/html; charset=utf-8", body=body, fetched_at="2026-12-25T10:00:00Z", sha256=sha256_hex(body), from_cache=False)


@pytest.fixture
def content(tmp_path):
    directory = tmp_path / "content"
    (directory / "claims" / "2023").mkdir(parents=True)
    (directory / "claims" / "publishers.yaml").write_text(yaml.safe_dump({"format": "provaset-attack-publishers/1", "publishers": [
        {"host": "www.example.com", "publisher": "Example Labs", "quote": False, "why": "All rights reserved"},
        {"host": "project.example.org", "publisher": "The project", "quote": True, "why": "CC BY 4.0"},
    ]}))
    return directory


def save(content, cve="CVE-2023-4911", **lists):
    path = content / "claims" / cve[4:8] / f"{cve}.yaml"
    path.write_text(yaml.safe_dump({"format": "provaset-attack-note/1", "id": cve, **lists}, sort_keys=False))
    return path


def test_nothing_is_shipped_that_no_person_has_read(content):
    save(content, statements=[STATEMENT], techniques=[TECHNIQUE], hints=[HINT], named=[NAME])
    fetcher = Pages(PAGES)
    assert prove(content, fetcher, NOW) == (3, []) and sorted(fetcher.asked) == sorted([PAGE, OPEN])  # each page once
    document, waiting = notes.write(content, NOW)
    note = document["notes"][0]
    assert set(note) == {"id", "techniques", "hints"} and "Badger" not in json.dumps(document)
    assert "reviewed_by" not in note["hints"][0] and note["hints"][0]["words"] == HINT["words"]
    assert [line.split(":")[0] for line in waiting] == ["CVE-2023-4911, statements 1", "CVE-2023-4911, named 1"]
    assert schemas.schema_errors(schemas.ATTACKS_REF, document) == []


def test_a_person_lets_it_through(content):
    save(content, statements=[{**STATEMENT, **PERSON}], named=[{**NAME, **PERSON}])
    prove(content, Pages(PAGES), NOW)
    document, waiting = notes.write(content, NOW)
    note = document["notes"][0]
    assert waiting == [] and note["named"][0]["name"] == "Example Badger" and note["statements"][0]["reviewed_by"] == "Jane Example"
    # This site may be linked and not quoted. The words stay in our file as the proof.
    assert "words" not in note["statements"][0] and "product" not in note["statements"][0] and "page_sha256" not in note["statements"][0]
    assert document["feed_time"] == "2026-12-25T00:00:00Z"


@pytest.mark.parametrize(("change", "why"), [
    ({"words": "We saw attacks on the reader"}, "the words do not stand in the page"),
    ({"product": "OpenSSL"}, "the page does not name OpenSSL"),
    ({"url": "https://www.example.com/gone"}, "the page cannot be read"),
])
def test_a_claim_without_proof_waits(content, change, why):
    save(content, statements=[{**STATEMENT, **PERSON, **change}])
    proved, problems = prove(content, Pages(PAGES), NOW)
    assert proved == 0 and why in problems[0]
    document, waiting = notes.make(content, NOW)
    assert document is None and "Run provaforge attacks prove" in waiting[0]


def test_another_flaw_in_the_page_is_no_proof(content):
    """One digit in a number once tied a named attacker to a flaw in a kernel driver (docs/research/intel.md 0, no. 6)."""
    save(content, cve="CVE-2023-4912", statements=[{**STATEMENT, **PERSON}])
    assert "does not name CVE-2023-4912" in prove(content, Pages(PAGES), NOW)[1][0]


def test_a_page_that_changed_takes_the_proof_away(content):
    path = save(content, statements=[{**STATEMENT, **PERSON}])
    prove(content, Pages(PAGES), NOW)
    assert "page_sha256" in path.read_text()
    assert prove(content, Pages({}), NOW, again=True)[0] == 0 and "page_sha256" in path.read_text()  # only away
    _, problems = prove(content, Pages({PAGE: "<p>We take back what we said about CVE-2023-4911 in glibc.</p>"}), NOW, again=True)
    assert problems and "page_sha256" not in path.read_text()


def test_only_sites_that_somebody_has_allowed(content):
    save(content, statements=[{**STATEMENT, "url": "https://blog.example.net/a"}])
    with pytest.raises(PipelineError, match="nobody has said in publishers.yaml"):
        notes.make(content, NOW)
    save(content, statements=[{**STATEMENT, "publisher": "Somebody else"}])
    with pytest.raises(PipelineError, match="is Example Labs and not Somebody else"):
        notes.make(content, NOW)
    assert policy(content).advisory_rank("www.example.com", "/x") is not None and policy(content).advisory_rank("example.com", "/x") is None
    listed = content / "claims" / "publishers.yaml"
    listed.write_text(listed.read_text().replace("www.example.com", "www.tenable.com"))
    with pytest.raises(PipelineError, match="clean-room rule"):
        notes.make(content, NOW)


def test_the_release_ships_the_committed_file_and_no_other(content):
    path = save(content, hints=[HINT])
    prove(content, Pages(PAGES), NOW)
    with pytest.raises(PipelineError, match="Run provaforge attacks notes"):
        notes.index_entries(content, NOW)
    notes.write(content, NOW)
    entry = notes.index_entries(content, NOW)[0]
    raw = (content / notes.PATH).read_bytes()
    assert entry["path"] == "intel/provaset.json" and entry["records"] == 1 and entry["sha256"] == sha256_hex(raw) and entry["raw_size"] == entry["size"]
    assert schemas.schema_errors(schemas.INDEX_REF + "#/$defs/bundle", entry) == []
    path.write_text(path.read_text().replace("prepared environment", "strange environment"))
    with pytest.raises(PipelineError, match="is not what the files in"):
        notes.index_entries(content, NOW)


def test_the_time_of_the_file_never_goes_back(content):
    save(content, hints=[HINT])
    prove(content, Pages(PAGES), NOW)
    notes.write(content, NOW)
    path = content / notes.PATH
    path.write_bytes(pretty_json({**read_json(path), "feed_time": "2026-12-26T00:00:00Z"}))
    assert notes.write(content, NOW)[0]["feed_time"] == "2026-12-26T00:00:00Z"
    assert notes.index_entries(content, NOW)


def test_words_are_compared_as_a_reader_sees_them():
    assert plain("the threat  actor\u2019s \u2013 ( CVE-1 ) work .") == "the threat actor's - (cve-1) work."


def test_the_file_of_this_repository():
    """What is committed can be released, and no name of an attacker is in it."""
    content = REPOSITORY / "content"
    from provaforge.util import utc_now

    entries = notes.index_entries(content, utc_now())
    assert [e["path"] for e in entries] == [notes.PATH]
    for note in read_json(content / notes.PATH)["notes"]:
        for claim in note.get("named", []) + note.get("statements", []) + note.get("looked", []):
            assert claim["reviewed_by"], note["id"]
