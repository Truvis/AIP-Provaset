"""The register of sources: its form, its rules, and that the pipeline obeys it."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
import yaml
from conftest import REPO_ROOT

from provaforge import config, register, schemas, sourcedoc
from provaforge.bundles import attacks
from provaforge.bundles.build import HEADERS
from provaforge.feeds import alpine, cve, debian, osv, redhat, redhat_vex, suse_oval
from provaforge.fetch import PURPOSE_ADVISORY, PURPOSE_FEED, FetchError, check_url
from provaforge.util import PipelineError

KNOWN = register.load()


def entry(**changes) -> dict:
    base = {
        "id": "example", "name": "Example", "publisher": "Example project", "group": "Lists", "address": "https://data.example.org/", "format": "JSON",
        "licence": {"name": "CC0-1.0", "address": "https://data.example.org/licence", "sentence": "CC0 1.0 Universal", "read_on": "2026-12-25"},
        "duties": [], "brings": "Something", "update": "daily",
        "fetch": {"how": "One file", "from": ["https://data.example.org/list.json"]}, "state": "used", "used_by": ["discover"], "feeds": ["example"],
        "check": {"address": "https://data.example.org/list.json", "form": "json"},
    }
    return {**base, **changes}


def shut(state: str = register.NOT_PUBLIC, **changes) -> dict:
    """An entry of a closed source."""
    return {k: v for k, v in entry(**{"id": "shut", "feeds": ["shut"], "address": "https://closed.example.org/x", "fetch": {"how": "not used"}, "state": state, "reason": "It needs a login", **changes}).items() if k not in ("used_by", "check")}


def made(*entries: dict) -> register.Register:
    return register.Register({"schema_version": "2.0", "groups": ["Lists"], "sources": list(entries) or [entry()]}, "test")


# --- the register of the repository ---------------------------------------------------


def test_every_licence_brings_its_duties():
    for source in KNOWN.sources:
        missing = set(register.DUTIES.get(source.licence, ())) - set(source.data["duties"])
        assert source.closed or not missing, f"{source.id} is under {source.licence} and does not name {missing}"


def test_nothing_of_the_four_vendors_and_no_person():
    text = (REPO_ROOT / "sources" / "register.yaml").read_text(encoding="utf-8")
    for source in KNOWN.sources:
        named = [source.data["address"], source.data["licence"]["address"], *source.addresses, *source.pages]
        assert not [url for url in named if config.host_is_denied(re.sub(r"^https?://([^/]+).*", r"\1", url))]
        if re.search(r"rapid7|tenable|qualys|greenbone", source.data["publisher"] + source.data["address"], re.IGNORECASE):
            assert source.state == register.OTHER_SCANNER, source.id
    assert not re.search(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", text), "a mail address stands in the register"


def test_no_entry_waits_for_an_answer():
    """Questions of permission are the owner's (2026-12-26). An entry is open, or closed for one of two reasons."""
    text = (REPO_ROOT / "sources" / "register.yaml").read_text(encoding="utf-8")
    assert not re.search(r"\bletters?\b(?! version)|has answered|ask first|in doubt|turns? green|not a development key", text, re.IGNORECASE)
    assert {s.id for s in KNOWN.sources if s.closed} == {"cis-benchmarks", "vulncheck", "msf", "other-scanner-checks", "ssh-audit", "mac-tracker", "nuclei", "retire", "overrides"}


def test_every_feed_of_today_has_an_entry_that_allows_it():
    urls = [
        config.CVE_RECORD_URL.format(id="CVE-2024-6387"), config.DELTA_LOG_URL, config.KEV_URL, config.DEBIAN_TRACKER_DATA_URL,
        config.REDHAT_CVE_URL.format(id="CVE-2024-6387"), config.ALPINE_SECDB_URL.format(release="3.25", repo="main"), config.OSV_UBUNTU_URL.format(id="CVE-2024-6387"),
        config.UBUNTU_OSV_ARCHIVE_URL, config.REDHAT_VEX_BASE_URL + "archive_latest.txt", config.REDHAT_VEX_URL.format(year="2024", name="cve-2024-6387"),
        config.ATTACK_STIX_URL, config.KEV_MAPPING_URL, config.VULNRICHMENT_URL,
    ]
    for url in urls:
        check_url(url, config.HostPolicy(), PURPOSE_FEED)
        assert all(s.state == register.USED for s in KNOWN.of_url(url)), url
    # What the bundles read beyond that, for more kinds of Linux and to tell the builds of a release from others.
    more = {
        alpine.address(config.ALPINE_INDEX_URL, "3.25", "main"): "alpine-index", config.ALMALINUX_ERRATA_URL.format(release="9"): "almalinux-errata",
        config.AZURELINUX_OSV_URL: "azurelinux-osv", **{config.SUSE_OSV_URL.format(archive=archive): "suse-osv" for archive in config.SUSE_OSV_ARCHIVES},
        config.AMAZON_MIRRORS_URL.format(release="2023"): "amazon-alas", config.ELTS_TRACKER_DATA_URL: "debian-elts",
        **{config.ROCKY_REPO_URL.format(repo=repo) + "repodata/repomd.xml": "rocky-updateinfo" for repos in config.ROCKY_REPOS.values() for repo in repos},
    }
    for url, feed in more.items():
        check_url(url, config.HostPolicy(), PURPOSE_FEED)
        assert KNOWN.of_feed(feed) in KNOWN.of_url(url), url
    urls += more
    hosts = {re.sub(r"^https://([^/]+)/.*", r"\1", url) for url in urls}
    named = {re.sub(r"^https://([^/]+)/.*", r"\1", p) for s in KNOWN.sources for p in s.addresses}
    assert hosts <= set(config.FEED_HOSTS) <= named


def test_every_feed_name_belongs_to_a_source_with_the_same_licence():
    said = {head["feed"]: head["licence"] for head in HEADERS.values() if "licence" in head}
    said.update({feed: head["licence"] for feed, head in attacks.HEADERS.items()})
    assert {head["feed"] for head in HEADERS.values()} <= set(said)
    said.update({m.SOURCE_NAME: m.LICENCE for m in (alpine, cve, debian, osv, redhat, redhat_vex, suse_oval)})
    words = {"MITRE ATT&CK terms of use": "MITRE terms of use", "unstated": "none found", "unstated at the file. AlmaLinux gives the same data to OSV under MIT": "none found at the file", "CVE Program Terms of Use": "CVE Terms of Use", "CVE Terms of Use": "CVE Terms of Use"}
    for feed, licence in said.items():
        source = KNOWN.of_feed(feed)
        assert not source.closed
        named = re.split(r"[,(]", licence)[0].strip()
        assert words.get(named, named) == source.licence, feed


def test_every_site_that_evidence_is_read_from_has_an_entry():
    pages = [p for s in KNOWN.sources for p in s.pages]
    for host, _pattern in config.DEFAULT_ADVISORY_RULES:
        assert [p for p in pages if p.startswith(f"https://{host}/")], host


def test_the_readable_page_is_the_one_of_the_register():
    page = REPO_ROOT / "docs" / "SOURCES.md"
    assert page.read_text(encoding="utf-8") == sourcedoc.render(KNOWN), 'run "provaforge sources doc"'
    assert all(f"[{s.data['name'].replace('|', '/')}]" in page.read_text(encoding="utf-8") for s in KNOWN.sources)


# --- the rules ------------------------------------------------------------------------


@pytest.mark.parametrize("change", [
    {"colour": "green"},  # what version 1 had, so that no old entry comes back unnoticed
    {"may": {"pass_on": "no"}},
    {"state": "waiting"},
    {"state": "open"},  # with used_by
    {"state": "not public"},  # with used_by and addresses, and without the reason
    {"reason": "It needs a login"},  # and yet in use
    {"fetch": {"how": "One file"}},  # in use, and nobody knows from where
    {"fetch": {"how": "One file", "from": ["https://data.example.org/list.json"], "robots": "refuses programs"}},
    {"fetch": {"how": "One file", "from": ["http://data.example.org/list.json"]}},
    {"fetch": {"how": "One file", "from": ["https://*.example.org/list.json"]}},
    {"duties": ["be nice"]},
    {"name": "Two\nlines"},
    {"id": "Not An Id"},
    {"mail": "someone"},
])
def test_an_entry_that_contradicts_itself_is_refused(change):
    made()
    with pytest.raises(PipelineError):
        made(entry(**change))


def test_ids_feed_names_groups_and_vendors_are_checked():
    other = entry(id="other", feeds=["other"])
    made(entry(), other)
    for bad in (entry(feeds=["b"]), entry(id="other"), entry(id="other", feeds=["c"], group="Nowhere"),
                entry(id="other", feeds=["c"], fetch={"how": "x", "from": ["https://www.tenable.com/feed.json"]}), shut(fetch={"how": "x", "from": ["https://closed.example.org/x"]}),
                {k: v for k, v in shut().items() if k != "reason"}):
        with pytest.raises(PipelineError):
            made(entry(), bad)


def test_only_a_named_address_is_fetched():
    known = made(entry(fetch={"how": "x", "from": ["https://data.example.org/list.json", "https://data.example.org/many/*"]}))
    known.check_fetch("https://data.example.org/list.json")
    known.check_fetch("https://DATA.example.org/list.json?day=1")
    known.check_fetch("https://data.example.org/many/a/b.json")
    for url in ("https://data.example.org/", "https://data.example.org/list.json.bak", "https://data.example.org/list.jso", "https://data.example.org/many",
                "https://data.example.org.evil.example/list.json", "http://data.example.org/list.json"):
        with pytest.raises(register.NotAllowed):
            known.check_fetch(url)


@pytest.mark.parametrize("change", [
    {},
    {"state": "connected"},
    {"state": "open"},
    {"state": "open", "licence": {"name": "none found", "address": "https://data.example.org/", "remark": "robots.txt speaks against crawlers", "read_on": "2026-12-25"}},
    {"licence": {"name": "own terms", "address": "https://data.example.org/", "sentence": "for your personal use only", "read_on": "2026-12-25"}},
])
def test_neither_the_licence_nor_the_state_of_an_open_source_stops_a_fetch(change):
    one = entry(**change)
    if one["state"] == "open":
        del one["used_by"]
    made(one).check_fetch("https://data.example.org/list.json")


@pytest.mark.parametrize("state", register.CLOSED)
def test_a_closed_source_is_not_fetched_not_even_as_a_page(state):
    known = made(entry(), shut(state), shut(state, id="scanner", feeds=["scanner"], address="https://github.com/scanner-maker/checks"))
    for ask in (known.check_fetch, known.check_page):
        for url in ("https://closed.example.org/x", "https://CLOSED.example.org/other", "https://github.com/Scanner-Maker/engine", "https://raw.githubusercontent.com/scanner-maker/checks/main/a.yaml"):
            with pytest.raises(register.NotAllowed, match=f"{state}.*It needs a login"):
                ask(url)
    # Other accounts of the same site, and pages without an entry, are open. The list of hosts decides about those (config.py).
    known.check_page("https://github.com/somebody/project/security/advisories/GHSA-1")
    known.check_page("https://project.example.org/security/1")
    # A site that has something open too is not shut as a whole.
    made(entry(address="https://closed.example.org/open"), shut(state)).check_page("https://closed.example.org/advisory")


def test_the_pipeline_asks_the_register(tmp_path, monkeypatch):
    # The host is a feed host, the address is in no entry.
    with pytest.raises(FetchError) as caught:
        check_url("https://raw.githubusercontent.com/somebody/list/main/data.json", config.HostPolicy(), PURPOSE_FEED)
    assert caught.value.kind == "not_registered"
    # What the terms of a site say does not stop a person who names it for evidence. A closed source stays closed.
    check_url("https://security.paloaltonetworks.com/CVE-2024-3400", config.HostPolicy(extra_advisory_hosts=("security.paloaltonetworks.com",)), PURPOSE_ADVISORY)
    with pytest.raises(FetchError, match="not public") as caught:
        check_url("https://www.cisecurity.org/cis-benchmarks", config.HostPolicy(extra_advisory_hosts=("www.cisecurity.org",)), PURPOSE_ADVISORY)
    assert caught.value.kind == "not_registered"
    # Closing the entry of a feed stops the feed at once.
    document = copy.deepcopy(yaml.safe_load((REPO_ROOT / "sources" / "register.yaml").read_text(encoding="utf-8")))
    changed = next(s for s in document["sources"] if s["id"] == "kev")
    changed.update(state="not public", reason="A test", fetch={"how": "not used"})
    changed.pop("used_by")
    document["sources"] = [s for s in document["sources"] if s is changed or "www.cisa.gov" not in s["address"]]
    path = tmp_path / "register.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    monkeypatch.setenv("PROVAFORGE_REGISTER", str(path))
    with pytest.raises(FetchError, match="not public"):
        check_url(config.KEV_URL, config.HostPolicy(), PURPOSE_FEED)


def test_a_register_that_is_not_there_stops_the_pipeline(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVAFORGE_REGISTER", str(tmp_path / "none.yaml"))
    with pytest.raises(PipelineError):
        check_url(config.KEV_URL, config.HostPolicy(), PURPOSE_FEED)


def test_the_schema_is_a_schema():
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(schemas.load_schema("sources.schema.json", Path(REPO_ROOT / "schema")))


# --- the release ------------------------------------------------------------------------


def test_a_release_names_every_source_and_refuses_only_closed_ones(tmp_path, monkeypatch):
    from provaforge.release import _sources

    def detection(name: str, *feeds: str) -> None:
        directory = tmp_path / "detections"
        directory.mkdir(exist_ok=True)
        rows = [{"source": {"name": feed, "url": "https://example.org/", "licence": "x"}} for feed in feeds]
        (directory / f"{name}.json").write_text(json.dumps({"applicability": {"rows": rows}}), encoding="utf-8")

    detection("CVE-2024-0001", "debian-security-tracker", "nginx-security-advisory")  # a page that a person quoted needs no entry
    listed = [{"path": f"rows/{name}.jsonl.gz", "feed": feed} for name, feed in (("ubuntu-24.04", "ubuntu-osv"), ("almalinux-9", "almalinux-errata"), ("sles-15.7", "suse-oval"))]
    lines = _sources(tmp_path, listed)
    assert [line.split(", ")[0] for line in lines] == ["AlmaLinux OS Foundation", "Debian security team", "SUSE", "SUSE", "Canonical"]
    assert "https://errata.almalinux.org/. Licence: none found at the file" in lines[0] and "CC-BY-4.0" in lines[2] and lines[2].endswith("Owed: name the source, link the licence, say what was changed")
    # A bundle from nowhere is refused, because nobody could say where its data is from.
    with pytest.raises(PipelineError, match="somebodys-feed"):
        _sources(tmp_path, [{"path": "rows/x-1.jsonl.gz", "feed": "somebodys-feed"}])
    monkeypatch.setattr(register, "load", lambda: made(entry(), shut(register.OTHER_SCANNER)))
    assert len(_sources(tmp_path / "none", [{"path": "rows/x-1.jsonl.gz", "feed": "example"}])) == 1
    with pytest.raises(PipelineError, match="rows/x-1.*written by another scanner maker"):
        _sources(tmp_path / "none", [{"path": "rows/x-1.jsonl.gz", "feed": "shut"}])
    detection("CVE-2024-0002", "shut")
    with pytest.raises(PipelineError, match="CVE-2024-0002.json: .*written by another scanner maker"):
        _sources(tmp_path, [])


def test_a_second_source_in_a_file_is_named_too(tmp_path):
    """The versions that an Alpine release has published are from another source than the fixes. Not every file has them."""
    from provaforge.bundles import files
    from provaforge.bundles.model import LATEST, ReleaseRows
    from provaforge.release import _sources

    def bundle(release: str, listed: bool) -> dict:
        rows, head = ReleaseRows("alpine", release), HEADERS["alpine"]
        rows.add("openssh", "2024-6387", ("fixed", "9.7_p1-r4"))
        if listed:
            rows.how, rows.published = LATEST, {"openssh": ["9.9_p1-r2"]}
        header = {"kind": "rows", "schema_version": files.FORMAT, "distro": "alpine", "release": release, "ecosystem": head["ecosystem"], "package_kind": "source",
                  "feed": head["feed"], "feed_time": "2026-12-25T00:00:00Z", "url": head["url"], "licence": head["licence"]}
        raw, records = files.rows_raw(rows, header)
        return files.write(tmp_path, rows.path, raw, records, header, complete=True)

    plain, listed = bundle("3.24", False), bundle("3.25", True)
    assert len(_sources(tmp_path / "content", [plain], tmp_path)) == 1
    lines = _sources(tmp_path / "content", [plain, listed], tmp_path)
    assert len(lines) == 2 and "package index" in lines[0]
