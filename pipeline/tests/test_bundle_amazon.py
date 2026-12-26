"""Amazon Linux 2023: what the reader makes of its advisories, and how the newest edition is found."""

from __future__ import annotations

import gzip
import hashlib

import pytest
from feedsite import Site

from provaforge import config, schemas
from provaforge.bundles import amazon, files
from provaforge.bundles.build import build, load_previous
from provaforge.bundles.model import FeedError
from provaforge.util import PipelineError, read_json

B = "binary:"
MIRRORS = config.AMAZON_MIRRORS_URL.format(release="2023")


def pkg(name, version, release="1.amzn2023", epoch="0", arch="x86_64"):
    return f'<package name="{name}" version="{version}" release="{release}" epoch="{epoch}" arch="{arch}"><filename>Packages/{name}.rpm</filename></package>'


def advisory(number, cves, *packages, title="Important priority package update for x"):
    refs = "".join(f'<reference href="http://cve.mitre.org/cgi-bin/cvename.cgi?name={c}" id="{c}" title="" type="cve"/>' for c in cves)
    return (
        f'<update status="final" version="1.4" author="x" type="security" from="x"><id>ALAS2023-2026-{number}</id><title>Amazon Linux 2023 - ALAS2023-2026-{number}: {title}</title>'
        f'<description>Text. CVE-2099-9999</description><references>{refs}</references><pkglist><collection short="amazon-linux-2023"><name>Amazon Linux 2023</name>{"".join(packages)}</collection></pkglist></update>'
    )


def packed(*advisories) -> bytes:
    return gzip.compress(('<?xml version="1.0" encoding="UTF-8"?>\n<updates>' + "".join(advisories) + "</updates>").encode(), mtime=0)


def read(tmp_path, *advisories):
    (tmp_path / "u.xml.gz").write_bytes(packed(*advisories))
    return amazon.read_amazon(tmp_path / "u.xml.gz", "2023", least=0)


def said(data, name):
    return data.rows[0].packages.get((B + name, ""), {})


def reasons(notes):
    return {n["reason"]: n["count"] for n in notes.as_list()}


def test_every_line_is_about_a_binary_package(tmp_path):
    data = read(
        tmp_path,
        advisory(1, ["CVE-2024-1111"], pkg("httpd-core", "2.4.62"), pkg("httpd-core", "2.4.62", arch="aarch64"), pkg("mod_ssl", "2.4.62", epoch="1"), pkg("httpd-debuginfo", "2.4.62"), pkg("httpd-debugsource", "2.4.62")),
        advisory(2, ["CVE-2024-1111"], pkg("httpd-core", "2.4.63", "2.amzn2023.0.1")),
        advisory(3, ["CVE-2024-1111"], pkg("httpd-core", "2.4.60")),
        advisory(4, []),
    )
    # The epoch of each package is its own, and the highest version stands whatever comes last.
    assert said(data, "httpd-core") == {"2024-1111": ("fixed", "2.4.63-2.amzn2023.0.1")} and said(data, "mod_ssl") == {"2024-1111": ("fixed", "1:2.4.62-1.amzn2023")}
    assert {name for name, _ in data.rows[0].packages} == {B + "httpd-core", B + "mod_ssl"} and reasons(data.notes) == {"advisory without a CVE": 1}


def test_a_kernel_and_what_is_built_with_it(tmp_path):
    data = read(
        tmp_path,
        advisory(1, ["CVE-2024-1111"], pkg("kernel", "6.1.150"), pkg("bpftool", "6.1.150"), pkg("perf", "6.1.150"), pkg("kernel-livepatch-6.1.140-1.1", "1.0")),
        advisory(2, ["CVE-2024-1111", "CVE-2024-2222"], pkg("kernel6.12", "6.12.48", epoch="1"), pkg("bpftool6.12", "6.12.48", epoch="1"), pkg("microvm-kernel", "6.12.48", epoch="1")),
        advisory(3, ["CVE-2024-3333"], pkg("bpftool", "6.1.151")),  # a flaw of the tool alone
    )
    assert said(data, "kernel") == {"2024-1111": ("fixed", "6.1.150-1.amzn2023")}
    # What repairs 6.12 says nothing about 6.1.
    assert said(data, "kernel6.12") == {c: ("fixed", "1:6.12.48-1.amzn2023") for c in ("2024-1111", "2024-2222")}
    assert said(data, "bpftool") == {"2024-3333": ("fixed", "6.1.151-1.amzn2023")} and not said(data, "perf") and not said(data, "bpftool6.12")
    assert not [name for name, _ in data.rows[0].packages if "livepatch" in name]


def test_what_is_no_build_of_the_release_is_counted(tmp_path):
    good = pkg("vim", "9.1")
    data = read(tmp_path, advisory(1, ["CVE-2024-1111"], good, pkg("a", "1", "1.amzn2"), pkg("b", "1", "1.amzn20230"), pkg("bad name", "1"), pkg("c", "1 2")))
    assert reasons(data.unusable) == {"build of another release": 2, "package without a usable name or version": 2} and list(data.rows[0].packages) == [(B + "vim", "")]
    with pytest.raises(FeedError, match="at least 650"):
        amazon.read_amazon(tmp_path / "u.xml.gz", "2023")
    for raw in (b"no gzip", gzip.compress(b"<html></html>"), gzip.compress(b'<!DOCTYPE a [<!ENTITY x "y">]><updates>&x;</updates>'), packed(advisory(1, ["CVE-2024-1111"], good))[:-9]):
        (tmp_path / "x").write_bytes(raw)
        with pytest.raises(FeedError, match="no readable list"):
            amazon.read_amazon(tmp_path / "x", "2023", least=0)


# --- the newest edition --------------------------------------------------------------------


def edition(letter: str, *advisories) -> tuple[str, dict[str, bytes]]:
    base = f"https://cdn.amazonlinux.com/al2023/core/guids/{letter * 64}/x86_64/"
    listed = packed(*advisories)
    repomd = f'<repomd><data type="updateinfo"><checksum type="sha256">{hashlib.sha256(listed).hexdigest()}</checksum><location href="repodata/updateinfo.xml.gz" /></data></repomd>'
    return base, {MIRRORS: base.encode(), base + "repodata/repomd.xml": repomd.encode(), base + "repodata/updateinfo.xml.gz": listed}


@pytest.fixture
def made(tmp_path, monkeypatch):
    monkeypatch.setitem(amazon.LEAST, "2023", 1)
    (tmp_path / "content").mkdir()

    def run(site: Site):
        return build(tmp_path / "out", downloads=site.downloads(tmp_path / "feeds"), content=tmp_path / "content", only=("amazon",), releases={"amzn": ("2023",)}, meta_from=("redhat",))

    return run


def test_the_list_of_mirrors_leads_to_the_newest_edition(tmp_path, made):
    first, bodies = edition("a", advisory(1, ["CVE-2024-1111"], pkg("vim", "9.1")))
    site = Site(bodies)
    made(site)
    entry = next(e for e in read_json(tmp_path / "out" / "manifest.json")["bundles"] if e["kind"] == "rows")
    assert (entry["path"], entry["feed"], entry["complete"]) == ("rows/amzn-2023.jsonl.gz", "amazon-alas", False), "flaws without an update are missing, so the file is never complete"
    rows = files.read_rows(tmp_path / "out", entry)
    assert rows.packages == {(B + "vim", ""): {"2024-1111": ("fixed", "9.1-1.amzn2023")}}
    raw = gzip.decompress((tmp_path / "out" / entry["path"]).read_bytes()).split(b"\n")
    assert schemas.schema_errors(schemas.BUNDLE_REF + "#/$defs/rows_header", __import__("json").loads(raw[0])) == []
    # The next edition is in another directory. The files of the old one are not kept for ever.
    second, more = edition("b", advisory(1, ["CVE-2024-1111"], pkg("vim", "9.1")), advisory(2, ["CVE-2024-2222"], pkg("vim", "9.2")))
    for url, body in more.items():
        site.put(url, body)
    made(site)
    entry = next(e for e in read_json(tmp_path / "out" / "manifest.json")["bundles"] if e["kind"] == "rows")
    assert files.read_rows(tmp_path / "out", entry).packages[(B + "vim", "")]["2024-2222"] == ("fixed", "9.2-1.amzn2023")
    stored = [read_json(p)["url"] for p in (tmp_path / "feeds").glob("*.json")]
    assert not [u for u in stored if u.startswith(first)] and [u for u in stored if u.startswith(second)] and MIRRORS in stored


@pytest.mark.parametrize("spoil", [
    lambda s, base: s.put(MIRRORS, b"https://example.org/al2023/core/guids/" + b"a" * 64 + b"/x86_64/"),
    lambda s, base: s.put(MIRRORS, b"<html>"),
    lambda s, base: s.put(base + "repodata/updateinfo.xml.gz", packed()),
    lambda s, base: s.put(base + "repodata/repomd.xml", b"<repomd/>"),
    lambda s, base: s.status.update({MIRRORS: 403}),
])
def test_an_edition_that_is_not_what_it_says_is_not_used(tmp_path, made, spoil):
    base, bodies = edition("a", advisory(1, ["CVE-2024-1111"], pkg("vim", "9.1")))
    site = Site(bodies)
    spoil(site, base)
    with pytest.raises(PipelineError, match="no feed could be read"):
        made(site)
    assert load_previous(tmp_path / "content") is None and not (tmp_path / "out").exists()
