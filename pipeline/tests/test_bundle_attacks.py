"""The lists about attacks: what is read, what is left out, and what happens when a list fails."""

from __future__ import annotations

import gzip
import io
import json
import zipfile

import pytest
from conftest import NOW
from feedsite import ATTACK, FEEDS, KEV, MAPPING, NEW, RELEASES, VULNRICHMENT, Site, cve_record, few_are_enough, pages, vulnrichment_files, zipped

from provaforge import schemas
from provaforge.bundles import attacks
from provaforge.bundles.build import MANIFEST, REPORT, build
from provaforge.bundles.model import FeedError
from provaforge.util import read_json
from test_bundle_build import sign

MATRIX = FEEDS / "attack" / "enterprise-attack.json"


@pytest.fixture(autouse=True)
def small_feeds(monkeypatch):
    few_are_enough(monkeypatch)


@pytest.fixture
def site():
    return Site(pages())


@pytest.fixture
def run(tmp_path, site):
    content = tmp_path / "content"
    content.mkdir()

    def go(now=NOW, **options):
        downloads = site.downloads(tmp_path / "downloads", **({"offline": True} if options.pop("offline", False) else {}))
        return build(tmp_path / "out", downloads=downloads, content=content, releases=RELEASES, now=now, **options)

    go.content, go.out = content, tmp_path / "out"
    return go


def lines(directory, feed):
    header, *found = (json.loads(one) for one in gzip.decompress((directory / attacks.path_of(feed)).read_bytes()).decode().splitlines())
    return header, {one["id"]: one for one in found}


def test_the_catalogue_with_every_field(run):
    run()
    header, found = lines(run.out, attacks.CATALOGUE)
    assert header["read_on"] == "2026-12-25" and header["feed_time"] == "2026-12-23T17:48:01Z" and "notice" not in header
    signals = json.loads(gzip.decompress((run.out / "signals.json.gz").read_bytes()))
    assert [e["id"] for e in signals["kev"]] == list(found)  # the two never disagree about what is listed
    one = found["2026-156442"]
    assert one["triage"] is True and one["ransomware"] is False and one["due"] == "2026-12-26" and one["name"].startswith("Quantum CatDV") and one["asked"].startswith("Apply mitigations")
    assert "notes" not in json.dumps(one) and "nvd.nist.gov" not in json.dumps(found)  # the notes hold ids of other flaws


def test_no_name_of_an_attacker_without_a_reader(run, site):
    """A text that holds a name of ATT&CK is left out, and the change report says so. The rest of the entry stays."""
    document = json.loads(site.bodies[KEV])
    document["vulnerabilities"][0]["shortDescription"] = "Used by Example Badger since May."
    document["vulnerabilities"][1]["shortDescription"] = "An example badger is an animal, and so the name is only one with its capitals."
    site.put(KEV, json.dumps(document).encode())
    matrix = json.loads(site.bodies[ATTACK])
    analytic = next(o for o in matrix["objects"] if o["type"] == "x-mitre-analytic" and "Linux" in o["x_mitre_platforms"])
    analytic["description"] = "Crimson Example writes a web shell."
    site.put(ATTACK, json.dumps(matrix).encode())
    run()
    _, found = lines(run.out, attacks.CATALOGUE)
    assert "about" not in found["2026-156442"] and "asked" in found["2026-156442"] and "about" in found["2026-156441"]
    everything = b"".join(gzip.decompress(p.read_bytes()) for p in (run.out / "attacks").iterdir())
    assert b"Badger" not in everything and b"Crimson" not in everything
    report = (run.out / REPORT).read_text()
    assert "it names Example Badger" in report and "it names Crimson Example" in report


def test_the_comments_of_the_mapping_are_left_out(run):
    run()
    header, found = lines(run.out, attacks.MAPPING)
    assert header["version"] == "07/28/2025" and header["feed_time"] == "2025-07-28T00:00:00Z" and "Apache License" in header["notice"] and "Changed by Provaset" in header["notice"]
    # T1053.005 is for Windows, which Provaset can meet. T1562 was replaced by T1685 after the mapping was made.
    assert found["2023-46604"]["techniques"] == [{"id": "T1190", "role": "way_in"}, {"id": "T1059.004", "role": "first_effect"}, {"id": "T1053.005", "role": "later_effect"}]
    assert found["2025-31201"]["techniques"] == [{"id": "T1685", "role": "later_effect", "was": "T1562"}]
    assert set(json.loads(gzip.decompress((run.out / attacks.path_of(attacks.MAPPING)).read_bytes()).splitlines()[1])) == {"id", "techniques"}


def test_techniques_with_their_logs(run):
    run()
    header, found = lines(run.out, attacks.ATTACK)
    assert header["version"] == "20.2" and "reproduce MITRE's copyright designation" in header["notice"]
    assert "T1562" not in found  # replaced
    linux = [log for log in found["T1190"]["logs"] if "Linux" in log["platforms"]]
    assert linux and linux[0]["id"] == "AN0220" and linux[0]["strategy"] == "DET0080" and {"name": "auditd:SYSCALL", "channel": "execve", "shows": "Process Creation"} in linux[0]["sources"]
    assert not any(log["platforms"] == ["macOS"] for one in found.values() for log in one["logs"])


def test_assessments_and_public_code(run):
    summary = run()
    _, assessed = lines(run.out, attacks.SSVC)
    # CVE-2021-0001 is in no row and no detection, so nobody asks for it and nothing is said about it.
    assert {k: v["exploitation"] for k, v in assessed.items()} == {"2022-30123": "none", "2024-6387": "poc", "2026-111497": "active"}
    assert assessed["2024-6387"] == {"id": "2024-6387", "exploitation": "poc", "automatable": False, "impact": "total", "on": "2024-07-02"}
    _, records = lines(run.out, attacks.RECORDS)
    # The place and who says so, never the address. A page of a vendor that Provaset does not name is no place.
    assert records["2024-6387"] == {"id": "2024-6387", "published": "2024-07-01", "exploit": [{"at": "github.com", "by": "cisa"}, {"at": "www.exploit-db.com", "by": "issuer"}]}
    assert records["2026-111497"] == {"id": "2026-111497", "published": "2026-11-01"}
    assert summary["feeds"]["vulnrichment"] == "new"


def test_a_flaw_of_our_own_detection_is_asked_for(run, site):
    (run.content / "detections").mkdir()
    (run.content / "detections" / "CVE-2021-0001.json").write_text(json.dumps({"id": "CVE-2021-0001", "aliases": ["GHSA-1", "CVE-2021-0002"]}))
    run()
    assert "2021-0001" in lines(run.out, attacks.SSVC)[1]


@pytest.mark.parametrize(("url", "body", "feeds", "why"), [
    (VULNRICHMENT, b"not a zip", (attacks.SSVC, attacks.RECORDS), "damaged or cut off"),
    (VULNRICHMENT, zipped({"CVE-2024-6387": {"containers": {}, "cveMetadata": {}}} | {f"CVE-2024-{n}": {} for n in range(1000, 1009)}), (attacks.SSVC, attacks.RECORDS), "only 0 lines"),
    (ATTACK, b"{}", (attacks.ATTACK,), "does not have the known form"),
    (MAPPING, b"a,b\n1,2\n", (attacks.MAPPING,), "rows of 0 versions"),
])
def test_a_list_that_fails_keeps_its_last_good_file(run, site, tmp_path, url, body, feeds, why):
    run()
    sign(run, tmp_path)
    before = {feed: (run.content / attacks.path_of(feed)).read_bytes() for feed in feeds}
    site.put(url, body)
    summary = run()
    for feed in feeds:
        assert (run.out / attacks.path_of(feed)).read_bytes() == before[feed]
    kept = [text for text in summary["feeds"].values() if text.startswith("kept")]
    assert kept and why in kept[0], summary["feeds"]
    assert "signals.json.gz" in {e["path"] for e in read_json(run.out / MANIFEST)["bundles"]}


def test_without_attck_the_catalogue_has_no_texts(run, site):
    """Nobody knows then whether a text names an attacker. That a flaw is used still arrives."""
    site.status[ATTACK] = 404
    summary = run()
    _, found = lines(run.out, attacks.CATALOGUE)
    assert found["2026-156442"]["triage"] is True and not any("about" in one or "asked" in one for one in found.values())
    assert summary["feeds"]["kev"] == "new" and summary["feeds"]["attack"].startswith("missing")


def test_what_says_less_than_before_is_named(run, site, tmp_path):
    run()
    sign(run, tmp_path)
    catalogue = json.loads(site.bodies[KEV])
    listed = next(v for v in catalogue["vulnerabilities"] if v["forensicTriage"] == "Yes")
    listed["forensicTriage"] = "No"
    site.put(KEV, json.dumps({**catalogue, "dateReleased": "2026-12-24T10:00:00Z"}).encode())
    records = vulnrichment_files()
    records["CVE-2026-111497"] = cve_record("CVE-2026-111497", "none", published="2026-11-01")
    records["CVE-2024-6387"] = cve_record("CVE-2024-6387", "poc")
    site.put(VULNRICHMENT, zipped(records))
    run()
    report = (run.out / REPORT).read_text()
    short = listed["cveID"].removeprefix("CVE-")
    for words in (f"{short}: no longer asks to save the evidence", "2026-111497: was active, now none", "2024-6387: no reference with the tag exploit any more"):
        assert words in report, words


def test_silence_counts_from_the_day_of_the_question(run):
    """The same files a week later were asked again and say nothing new. Files that nobody asked for again are as old as they were."""
    run()
    assert lines(run.out, attacks.SSVC)[0]["read_on"] == "2026-12-25"
    later = NOW.replace(year=2027, month=1, day=5)
    run(now=later)
    assert lines(run.out, attacks.SSVC)[0]["read_on"] == "2027-01-05"
    run(now=later, offline=True)
    assert lines(run.out, attacks.SSVC)[0]["read_on"] < "2027-01-05"


def test_a_release_checks_the_lists(run, tmp_path):
    from provaforge.release import release
    from provaforge.util import PipelineError
    from test_bundle_build import DEV

    run()
    sign(run, tmp_path)
    index = read_json(run.content / "index.json")
    assert (index["schema_version"], index["min_engine"]) == ("1.3", "0.5.0")
    assert {e["path"] for e in index["bundles"] if e["kind"] == "attacks"} == {attacks.path_of(feed) for feed in attacks.LINES}
    # One list goes when its entry goes, and nothing else changes.
    release(run.content, key=DEV, now=NOW, drop_bundles=[attacks.path_of(attacks.MAPPING)])
    assert not (run.content / attacks.path_of(attacks.MAPPING)).exists() and (run.content / attacks.path_of(attacks.SSVC)).exists()
    path = run.content / attacks.path_of(attacks.SSVC)
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(PipelineError, match="is not the bundle that the index in use lists"):
        release(run.content, key=DEV, now=NOW)


def test_a_line_that_does_not_fit_stops_the_file(tmp_path):
    header = attacks.header_of(attacks.SSVC, "2026-12-20T00:00:00Z", "2026-12-25")
    with pytest.raises(FeedError, match="does not fit the schema"):
        attacks.write(tmp_path, attacks.SSVC, [{"id": "2024-6387", "exploitation": "perhaps"}], header)


def test_a_record_that_was_rejected_says_nothing():
    assert attacks.read_record(cve_record("CVE-2024-6387", "poc", state="REJECTED")) == (None, None)


def test_an_archive_is_counted(tmp_path, monkeypatch):
    from provaforge import config

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("vulnrichment-develop/2024/6xxx/CVE-2024-6387.json", b" " * 5_000_000)
    path = tmp_path / "large.zip"
    path.write_bytes(out.getvalue())
    monkeypatch.setattr(config, "MAX_VULNRICHMENT_RECORD_BYTES", 1_000_000)
    with pytest.raises(FeedError, match="has more than 1000000 bytes"):
        attacks.read_records(path, lambda name: True)


def test_the_notice_and_the_names_of_the_lists():
    assert schemas.load_schema("attacks.schema.json")["$defs"]["header"]["properties"]["feed"]["enum"] == list(attacks.HEADERS)
    assert "© 2026 The MITRE Corporation." in attacks.ATTACK_NOTICE
    assert len(attacks.Matrix(MATRIX).names) == 2
