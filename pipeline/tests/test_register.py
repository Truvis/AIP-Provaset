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
from provaforge.bundles.build import HEADERS
from provaforge.feeds import alpine, cve, debian, osv, redhat, redhat_vex, suse_oval
from provaforge.fetch import PURPOSE_ADVISORY, PURPOSE_FEED, FetchError, check_url
from provaforge.util import PipelineError

KNOWN = register.load()


def entry(**changes) -> dict:
    base = {
        "id": "example", "name": "Example", "publisher": "Example project", "group": "Lists", "address": "https://data.example.org/", "format": "JSON",
        "licence": {"name": "CC0-1.0", "address": "https://data.example.org/licence", "sentence": "CC0 1.0 Universal", "read_on": "2026-12-25"},
        "colour": "green", "duties": [], "may": {"store": "yes", "show": "yes", "pass_on": "yes"}, "brings": "Something", "update": "daily",
        "fetch": {"how": "One file", "from": ["https://data.example.org/list.json"]}, "state": "used", "used_by": ["discover"], "feeds": ["example"],
        "check": {"address": "https://data.example.org/list.json", "form": "json"},
    }
    return {**base, **changes}


def made(*entries: dict) -> register.Register:
    return register.Register({"schema_version": "1.0", "groups": ["Lists"], "sources": list(entries) or [entry()]}, "test")


# --- the register of the repository ---------------------------------------------------


def test_every_licence_brings_its_duties():
    for source in KNOWN.sources:
        if source.colour == register.GREEN:
            missing = set(register.DUTIES.get(source.licence, ())) - set(source.data["duties"])
            assert not missing, f"{source.id} is under {source.licence} and does not name {missing}"


def test_nothing_of_the_four_vendors_and_no_person():
    text = (REPO_ROOT / "sources" / "register.yaml").read_text(encoding="utf-8")
    for source in KNOWN.sources:
        named = [source.data["address"], source.data["licence"]["address"], *source.addresses, *source.pages]
        assert not [url for url in named if config.host_is_denied(re.sub(r"^https?://([^/]+).*", r"\1", url))]
        if re.search(r"rapid7|tenable|qualys|greenbone", str(source.data), re.IGNORECASE):
            assert source.state == register.REFUSED, source.id
    assert not re.search(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", text), "a mail address stands in the register"


def test_every_feed_of_today_has_an_entry_that_allows_it():
    urls = [
        config.CVE_RECORD_URL.format(id="CVE-2024-6387"), config.DELTA_LOG_URL, config.KEV_URL, config.DEBIAN_TRACKER_DATA_URL,
        config.REDHAT_CVE_URL.format(id="CVE-2024-6387"), config.ALPINE_SECDB_URL.format(release="3.25", repo="main"), config.OSV_UBUNTU_URL.format(id="CVE-2024-6387"),
        config.UBUNTU_OSV_ARCHIVE_URL, config.REDHAT_VEX_BASE_URL + "archive_latest.txt", config.REDHAT_VEX_URL.format(year="2024", name="cve-2024-6387"),
    ]
    for url in urls:
        check_url(url, config.HostPolicy(), PURPOSE_FEED)
        assert all(s.state == register.USED for s in KNOWN.of_url(url)), url
    # What the bundles read beyond that, for more kinds of Linux and to tell the builds of a release from others.
    more = {
        alpine.address(config.ALPINE_INDEX_URL, "3.25", "main"): "alpine-index", config.ALMALINUX_ERRATA_URL.format(release="9"): "almalinux-errata",
        config.AZURELINUX_OSV_URL: "azurelinux-osv", **{config.SUSE_OSV_URL.format(archive=archive): "suse-osv" for archive in config.SUSE_OSV_ARCHIVES},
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
    said = {head["feed"]: head["licence"] for head in HEADERS.values()}
    said.update({m.SOURCE_NAME: m.LICENCE for m in (alpine, cve, debian, osv, redhat, redhat_vex, suse_oval)})
    words = {"unstated": "none found", "unstated at the file. AlmaLinux gives the same data to OSV under MIT": "none found at the file", "CVE Program Terms of Use": "CVE Terms of Use", "CVE Terms of Use": "CVE Terms of Use"}
    for feed, licence in said.items():
        source = KNOWN.check_pass_on(feed, "dev-1")
        named = re.split(r"[,(]", licence)[0].strip()
        assert words.get(named, named) == source.licence, feed


def test_every_site_that_evidence_is_read_from_has_an_entry():
    pages = [p for s in KNOWN.sources if s.allows_fetch() for p in s.pages]
    for host, _pattern in config.DEFAULT_ADVISORY_RULES:
        assert [p for p in pages if p.startswith(f"https://{host}/")], host


def test_the_readable_page_is_the_one_of_the_register():
    page = REPO_ROOT / "docs" / "SOURCES.md"
    assert page.read_text(encoding="utf-8") == sourcedoc.render(KNOWN), 'run "provaforge sources doc"'
    assert all(f"[{s.data['name'].replace('|', '/')}]" in page.read_text(encoding="utf-8") for s in KNOWN.sources)


def test_a_letter_that_is_named_is_written():
    letters = (REPO_ROOT / "docs" / "research" / "sources" / "letters.md").read_text(encoding="utf-8")
    written = set(re.findall(r"^### ([A-Z][0-9]{1,2})\b", letters, re.MULTILINE))
    asked = {s.data["letter"] for s in KNOWN.sources if "letter" in s.data}
    assert asked == written


# --- the rules ------------------------------------------------------------------------


@pytest.mark.parametrize("change", [
    {"colour": "ask first"},  # and yet pass_on is yes
    {"colour": "facts only"},
    {"colour": "no"},
    {"colour": "blue"},
    {"may": {"store": "yes", "show": "yes", "pass_on": "test"}},  # green is not for tests only
    {"colour": "ask first", "may": {"store": "yes", "show": "yes", "pass_on": "test"}},  # without the reason
    {"state": "refused"},
    {"state": "candidate"},  # with used_by
    {"fetch": {"how": "One file"}},  # in use, and nobody knows from where
    {"fetch": {"how": "One file", "from": ["https://data.example.org/list.json"], "robots": "refuses programs"}},
    {"fetch": {"how": "One file", "from": ["http://data.example.org/list.json"]}},
    {"fetch": {"how": "One file", "from": ["https://*.example.org/list.json"]}},
    {"licence": {"name": "CC0-1.0", "address": "https://data.example.org/licence", "read_on": "2026-12-25"}},  # green without the sentence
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
                entry(id="other", feeds=["c"], fetch={"how": "x", "from": ["https://www.tenable.com/feed.json"]})):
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
    {"state": "candidate"},
    {"state": "waiting", "colour": "ask first", "may": {"store": "no", "show": "link", "pass_on": "no"}},
    {"state": "refused", "colour": "no", "may": {"store": "no", "show": "no", "pass_on": "no"}},
    {"state": "waiting", "fetch": {"how": "x", "from": ["https://data.example.org/list.json"], "robots": "refuses programs"}},
])
def test_a_source_that_is_not_open_is_not_fetched(change):
    bare = {k: v for k, v in entry(**change).items() if k != "used_by"}
    with pytest.raises(register.NotAllowed):
        made(bare).check_fetch("https://data.example.org/list.json")


def test_what_may_go_to_customers():
    known = made(
        entry(),
        entry(id="tests", feeds=["tests"], colour="ask first", may={"store": "yes", "show": "yes", "pass_on": "test"}, exception="For tests"),
        entry(id="links", feeds=["links"], colour="facts only", may={"store": "compare", "show": "facts", "pass_on": "facts"}),
        entry(id="shut", feeds=["shut"], colour="facts only", may={"store": "compare", "show": "link", "pass_on": "no"}),
    )
    assert known.check_pass_on("example", "prod-1").id == "example"
    assert known.check_pass_on("links", "prod-1").id == "links"
    assert known.check_pass_on("tests", "dev-1").id == "tests"
    for feed, key in (("tests", "prod-1"), ("tests", ""), ("shut", "dev-1"), ("nobody", "dev-1")):
        with pytest.raises(register.NotAllowed):
            known.check_pass_on(feed, key)


def test_pages_as_evidence(monkeypatch):
    known = made(
        entry(id="page", feeds=["page"], colour="facts only", may={"store": "compare", "show": "facts", "pass_on": "facts"}, fetch={"how": "x", "pages": ["https://project.example.org/security/*"]}),
        {k: v for k, v in entry(id="shut", feeds=["shut"], address="https://closed.example.org/x", colour="no", state="refused", may={"store": "no", "show": "no", "pass_on": "no"}).items() if k != "used_by"},
    )
    known.check_page("https://project.example.org/security/1")
    known.check_page("https://named.example.org/any", named=True)
    for url, named in (("https://project.example.org/other", False), ("https://closed.example.org/advisory", True), ("https://named.example.org/any", False)):
        with pytest.raises(register.NotAllowed):
            known.check_page(url, named=named)
    with pytest.raises(register.NotAllowed):  # a page that may be quoted is no feed
        known.check_fetch("https://project.example.org/security/1")


def test_the_pipeline_asks_the_register(tmp_path, monkeypatch):
    # The host is a feed host, the address is in no entry.
    with pytest.raises(FetchError) as caught:
        check_url("https://raw.githubusercontent.com/somebody/list/main/data.json", config.HostPolicy(), PURPOSE_FEED)
    assert caught.value.kind == "not_registered"
    # A person can name a site for evidence, but not one whose terms forbid it.
    with pytest.raises(FetchError) as caught:
        check_url("https://security.paloaltonetworks.com/CVE-2024-3400", config.HostPolicy(extra_advisory_hosts=("security.paloaltonetworks.com",)), PURPOSE_ADVISORY)
    assert caught.value.kind == "not_registered"
    # Taking the entry of a feed out of use stops the feed at once.
    document = copy.deepcopy(yaml.safe_load((REPO_ROOT / "sources" / "register.yaml").read_text(encoding="utf-8")))
    changed = next(s for s in document["sources"] if s["id"] == "kev")
    changed.update(state="candidate")
    changed.pop("used_by")
    path = tmp_path / "register.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    monkeypatch.setenv("PROVAFORGE_REGISTER", str(path))
    with pytest.raises(FetchError, match="candidate"):
        check_url(config.KEV_URL, config.HostPolicy(), PURPOSE_FEED)


def test_a_register_that_is_not_there_stops_the_pipeline(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVAFORGE_REGISTER", str(tmp_path / "none.yaml"))
    with pytest.raises(PipelineError):
        check_url(config.KEV_URL, config.HostPolicy(), PURPOSE_FEED)


def test_the_schema_is_a_schema():
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(schemas.load_schema("sources.schema.json", Path(REPO_ROOT / "schema")))


# --- the release ------------------------------------------------------------------------


def test_a_release_holds_every_bundle_and_row_against_the_register(tmp_path, capsys):
    from provaforge.release import _check_terms

    def detection(name: str, *feeds: str) -> None:
        directory = tmp_path / "detections"
        directory.mkdir(exist_ok=True)
        rows = [{"source": {"name": feed, "url": "https://example.org/", "licence": "x"}} for feed in feeds]
        (directory / f"{name}.json").write_text(json.dumps({"applicability": {"rows": rows}}), encoding="utf-8")

    ubuntu, debian = {"path": "rows/ubuntu-24.04.jsonl.gz", "feed": "ubuntu-osv"}, {"path": "rows/debian-12.jsonl.gz", "feed": "debian-security-tracker"}
    detection("CVE-2024-0001", "ubuntu-osv", "nginx-security-advisory")  # a page that a person quoted needs no entry
    _check_terms(tmp_path, [ubuntu], "prod-1")
    _check_terms(tmp_path, [ubuntu, debian], "dev-1")
    capsys.readouterr()
    # Debian has not answered: no bundle for customers, and a loud word about single rows.
    with pytest.raises(PipelineError, match="debian-12.*development key"):
        _check_terms(tmp_path, [ubuntu, debian], "prod-1")
    detection("CVE-2024-0002", "debian-security-tracker")
    _check_terms(tmp_path, [ubuntu], "prod-1")
    assert "debian-tracker" in capsys.readouterr().err
    with pytest.raises(PipelineError, match="somebodys-feed"):
        _check_terms(tmp_path, [{"path": "rows/x-1.jsonl.gz", "feed": "somebodys-feed"}], "dev-1")
    detection("CVE-2024-0003", "suse-oval", "almalinux-errata")
    _check_terms(tmp_path, [], "dev-1")


def test_who_has_not_answered_is_in_no_release_for_customers(tmp_path):
    """SUSE may be passed on. AlmaLinux has not answered, and Alpine only about the fixes, not about its index of packages."""
    from provaforge.bundles import files
    from provaforge.bundles.model import LATEST, ReleaseRows
    from provaforge.release import _check_terms

    def bundle(name: str, distro: str, release: str, listed: bool = False) -> dict:
        rows, head = ReleaseRows(distro, release), HEADERS[name]
        rows.add("openssh", "2024-6387", ("fixed", "9.7_p1-r4"))
        if listed:
            rows.how, rows.published = LATEST, {"openssh": ["9.9_p1-r2"]}
        header = {"kind": "rows", "schema_version": files.FORMAT, "distro": distro, "release": release, "ecosystem": head["ecosystem"], "package_kind": "source",
                  "feed": head["feed"], "feed_time": "2026-12-25T00:00:00Z", "url": head["url"], "licence": head["licence"]}
        raw, records = files.rows_raw(rows, header)
        return files.write(tmp_path, rows.path, raw, records, header, complete=True)

    suse, rocky, azure, plain = bundle("suse", "sles", "15.7"), bundle("rocky", "rocky", "9"), bundle("azurelinux", "azurelinux", "3"), bundle("alpine", "alpine", "3.24")
    alma, listed = bundle("almalinux", "almalinux", "9"), bundle("alpine", "alpine", "3.25", listed=True)
    _check_terms(tmp_path / "content", [suse, rocky, azure, plain], "prod-1", tmp_path)
    _check_terms(tmp_path / "content", [suse, rocky, azure, plain, alma, listed], "dev-1", tmp_path)
    for entry, why in ((alma, "almalinux-errata"), (listed, "alpine-index")):
        with pytest.raises(PipelineError, match=f"{re.escape(entry['path'])}.*{why}"):
            _check_terms(tmp_path / "content", [suse, entry], "prod-1", tmp_path)


def test_what_waits_for_an_answer_is_not_fetched():
    # robots.txt of the site refuses programs. Until SUSE says yes, the register does too.
    for url in ("https://ftp.suse.com/pub/projects/security/oval/suse.linux.enterprise.server.15-affected.xml.bz2", "https://psirtapi.global.sonicwall.com/api/v1/vulnsummary/"):
        with pytest.raises(register.NotAllowed):
            KNOWN.check_fetch(url)
    # Not even when a person puts the site into the scope file: this is about programs.
    with pytest.raises(register.NotAllowed, match="robots.txt .* refuses programs"):
        KNOWN.check_page("https://ftp.suse.com/pub/projects/security/csaf-vex/cve-2024-6387.json", named=True)
