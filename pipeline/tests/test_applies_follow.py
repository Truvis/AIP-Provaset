"""Debian has a new build of the kernel: from its lists to the line on the first page of the change report."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import lzma
import re
import tarfile

import pytest
from conftest import NOW
from feedsite import DEBIAN as TRACKER
from feedsite import Site, few_are_enough
from test_applies import PROOF, condition, flaws, lines, put
from test_applies_same import CODE, GATES, TREE

from provaforge.applies import carry, debian, rules, same, work, write
from provaforge.bundles import files, manifest
from provaforge.bundles.build import build
from provaforge.bundles.model import FeedError
from provaforge.util import parse_json

SECURITY, MAIN = debian.SECURITY, debian.MAIN
OLD, NEW, NEWER = "6.12.1-1", "6.12.2-1", "6.12.3-1"


def tar(members, packing=""):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, body in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(body)
            archive.addfile(member, io.BytesIO(body))
    return lzma.compress(out.getvalue()) if packing else out.getvalue()


def deb(members):
    data = tar({f"./{name}": body for name, body in members.items()}, "xz")
    parts = [(b"debian-binary", b"2.0\n"), (b"control.tar.xz", tar({}, "xz")), (b"data.tar.xz", data)]
    return b"!<arch>\n" + b"".join(name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) * 2 + b"100644".ljust(8) + str(len(body)).encode().ljust(10) + b"`\n" + body + b"\n" * (len(body) % 2) for name, body in parts)


def source_package(tree):
    return deb({"usr/src/linux-source-6.12.tar.xz": tar({f"linux-source-6.12/{path}": text.encode() for path, text in tree.items()}, "xz")})


SETTINGS = "# Linux/x86 6.12 Kernel Configuration\nCONFIG_THING=m\n# CONFIG_OTHER is not set\n" + "".join(f"CONFIG_N{n}=y\n" for n in range(1100))


def config_package(text=SETTINGS):
    return deb({"usr/src/linux-config-6.12/config.amd64_none_amd64.xz": lzma.compress(text.encode()), "usr/src/linux-config-6.12/config.amd64_none_cloud-amd64.xz": lzma.compress(b"CONFIG_THING=y\n")})


def digest(body):
    return hashlib.sha256(body).hexdigest()


def listing(versions, packages):
    return lzma.compress("".join(
        f"Package: linux-{what}-6.12\nVersion: {v}\nFilename: pool/updates/main/l/linux/linux-{what}-6.12_{v}_{arch}.deb\nSize: 1\nSHA256: {digest(body)}\n\n"
        for v in versions for what, arch, body in (("source", "all", packages[v]), ("config", "amd64", config_package()))).encode())


TREES = {
    OLD: TREE,
    NEW: {**TREE, "net/thing.c": CODE.replace("return a;", "return a + 1;")},  # a function that has nothing to do with it
    NEWER: {**TREE, "net/thing.c": CODE.replace("return a;", "return a + 1;").replace("return t->a;", "return t->a + 1;")},  # the flaw
}
PLACES = {"2099-0001": same.Place("0" * 40, {"net/thing.c": ["flawed"]}), "2099-0002": same.Place("0" * 40, {"net/user.c": ["other_user"]}), "2099-0003": same.Place("0" * 40, {"net/thing.c": ["flawed"]})}


def offer(site, versions):
    packages = {v: source_package(TREES[v]) for v in TREES}
    site.put(f"{SECURITY}/dists/trixie-security/main/binary-amd64/Packages.xz", listing(versions, packages))
    site.put(f"{MAIN}/dists/trixie-proposed-updates/main/binary-amd64/Packages.xz", listing([], packages))
    for v in TREES:
        site.put(f"{SECURITY}/pool/updates/main/l/linux/linux-source-6.12_{v}_all.deb", packages[v])
        site.put(f"{SECURITY}/pool/updates/main/l/linux/linux-config-6.12_{v}_amd64.deb", config_package())


@pytest.fixture
def site(monkeypatch):
    few_are_enough(monkeypatch)
    monkeypatch.setattr(debian, "LEAST", 3)
    monkeypatch.setattr(carry, "load", lambda: {"places": PLACES, "gates": GATES, "rules": {}})
    tracker = {"linux": {
        cve: {"description": "a flaw of the kernel", "releases": {"trixie": {"status": status, "repositories": {"trixie": OLD}, "urgency": "not yet assigned", **({"fixed_version": fixed} if fixed else {})}, "sid": {"status": "open", "repositories": {"sid": "7.3.1-1"}, "urgency": "not yet assigned"}}}
        for cve, status, fixed in (("CVE-2099-0001", "open", ""), ("CVE-2099-0002", "open", ""), ("CVE-2099-0003", "resolved", NEW), ("CVE-2099-0004", "open", ""), ("CVE-2099-0009", "open", ""))}}
    site = Site({TRACKER: json.dumps(tracker).encode()})
    offer(site, [OLD, NEW])
    return site


CONDITIONS = [condition("the-gate", proven=PROOF, fact={"fact": "sysctl", "key": "kernel.gate"}),
              {"condition": "unread", "shape": "not-read-yet", "asks": "What else", "true": "So.", "false": "Not so.", "unread": "Nobody has read on", "word": "only_if", "sources": [{"url": "https://example.com/", "says": "a"}],
               "read_by": ["reader"], "checked_by": [], "proven": None, "approved_by": None}]
FILE = lines(CONDITIONS, [flaws(["2099-0001", "2099-0002", "2099-0003"], ["the-gate"], versions=[OLD]), flaws(["2099-0004"], ["unread"], versions=[OLD])], "2026-12-20T00:00:00Z")


def sources_read(site, since):
    return [str(request.url) for request in site.log[since:] if str(request.url).endswith(".deb")]


def versions_of(found):
    return {cve: line["versions"] for cve, line in carry.flaws_of(found, "linux").items()}


def carried_of(found):
    """What no reader has looked at."""
    return {cve: line.get("carried", []) for cve, line in carry.flaws_of(found, "linux").items()}


def follow(site, tmp_path, now=FILE, before=None, **options):
    downloads = site.downloads(tmp_path / "feeds")
    try:
        builds = debian.builds(downloads, "13", "6.12")
        said = work.statements(downloads, "13")
        return carry.follow(now, before, said, carry.Archive(downloads, builds), **carry.load(), **options), said
    finally:
        downloads.close()


def test_a_new_build(site, tmp_path):
    result, said = follow(site, tmp_path)
    assert rules.errors(result.lines) == []
    # 3 is repaired in the new build, so nobody asks for it there. 4 says only that nobody has read it, and that stays true.
    assert versions_of(result.lines) == {"2099-0001": [OLD, NEW], "2099-0002": [OLD, NEW], "2099-0003": [OLD], "2099-0004": [OLD, NEW]}
    assert carried_of(result.lines) == {"2099-0001": [NEW], "2099-0002": [NEW], "2099-0003": [], "2099-0004": [NEW]}
    first, second = result.lines[0]["builds"]
    assert (first["version"], second["version"]) == (OLD, NEW) and first["source"] == digest(source_package(TREES[OLD])) and second["settings"] == first["settings"] == {"amd64": debian.digest_of(SETTINGS)}
    assert "shown" not in first and list(second["shown"]) == [OLD] and second["rules_of"] == OLD
    assert result.waiting == {NEW: []} and carry.line_of(NEW, result.lines, said) == f"{NEW}: all 2 answers hold (2 carried by code)"
    assert not list((tmp_path / "feeds").glob("*.deb")), "the sources do not stay on the disk"


def test_the_next_one_changes_the_flaw(site, tmp_path):
    offer(site, [OLD, NEW, NEWER])
    result, said = follow(site, tmp_path, thorough=True)
    assert versions_of(result.lines) == {"2099-0001": [OLD, NEW], "2099-0002": [OLD, NEW, NEWER], "2099-0003": [OLD], "2099-0004": [OLD, NEW, NEWER]}
    assert result.waiting[NEWER] == ["2099-0001"] and carry.line_of(NEWER, result.lines, said) == f"{NEWER}: 1 of 2 answers hold (1 carried by code), 1 waits for a reader"
    base, shown = result.why[NEWER, "2099-0001"]
    assert base == NEW and "flawed changed" in shown.why[0] and "+\treturn t->a + 1;" in result.difference[NEW, NEWER, "net/thing.c"]

    # What was carried in one run is taken over in the next one, and no source is read again, also not for the flaw that waits.
    before = len(site.log)
    again, _ = follow(site, tmp_path, before=result.lines)
    assert again.lines[1:] == result.lines[1:] and not again.carried
    assert not sources_read(site, before)

    # Somebody reads the flaw again and says something else about it. Then the old answer for it is gone.
    other = [*FILE[:3], flaws(["2099-0001"], ["the-gate"], versions=[OLD, NEWER], checked=()), flaws(["2099-0002", "2099-0003"], ["the-gate"], versions=[OLD]), *FILE[4:]]
    third, _ = follow(site, tmp_path, now=other, before=result.lines)
    assert carried_of(third.lines)["2099-0001"] == [NEW]
    assert versions_of(third.lines)["2099-0001"] == [OLD, NEW, NEWER], "it is carried to the build between, and keeps what was read"
    assert versions_of(third.lines)["2099-0002"] == [OLD, NEW, NEWER]


def test_a_flaw_that_takes_something_else_in_a_later_build(site, tmp_path, monkeypatch):
    """It has a line for each. What is carried on is the newest one, and the older one stays with its own build."""
    monkeypatch.setitem(GATES["gates"], "the-second-gate", GATES["gates"]["the-gate"])
    offer(site, [OLD, NEW, NEWER])
    second = condition("the-second-gate", proven=PROOF, fact={"fact": "sysctl", "key": "kernel.gate"})
    file = lines([*CONDITIONS[:1], second, *CONDITIONS[1:]], [flaws(["2099-0001"], ["the-gate"], versions=[OLD, NEW]), flaws(["2099-0002"], ["the-gate"], versions=[OLD]), flaws(["2099-0002"], ["the-second-gate"], versions=[NEW]), *FILE[4:]], "2026-12-20T00:00:00Z")
    assert rules.errors(file) == []
    result, said = follow(site, tmp_path, now=file)
    assert rules.errors(result.lines) == []
    assert [(line["versions"], line["all"]) for line in result.lines[4:] if "2099-0002" in line["ids"]] == [([OLD], ["the-gate"]), ([NEW, NEWER], ["the-second-gate"])]
    assert carry.known_of(result.lines, "linux") == {OLD, NEW, NEWER}
    assert carry.line_of(NEW, result.lines, said) == f"{NEW}: all 2 answers hold (2 read for this build)" and carry.line_of(NEWER, result.lines, said) == f"{NEWER}: 1 of 2 answers hold (1 carried by code), 1 waits for a reader"
    # Nothing of the old line comes back with what an earlier run has carried.
    earlier, _ = follow(site, tmp_path, now=lines(file[1:4], [flaws(["2099-0001", "2099-0002"], ["the-gate"], versions=[OLD]), flaws(["2099-0003"], ["the-second-gate"], versions=[OLD]), *FILE[4:]]))
    again, _ = follow(site, tmp_path, now=file, before=earlier.lines)
    assert [line["versions"] for line in again.lines[4:] if "2099-0002" in line["ids"]] == [[OLD], [NEW, NEWER]]


def test_a_build_that_is_gone_from_the_lists(site, tmp_path):
    offer(site, [NEW])  # the archive still has the files of the one that was read
    result, _ = follow(site, tmp_path)
    assert versions_of(result.lines)["2099-0001"] == [OLD, NEW]


def test_a_source_that_is_another_one(site, tmp_path):
    site.put(f"{SECURITY}/pool/updates/main/l/linux/linux-source-6.12_{NEW}_all.deb", source_package(TREES[NEWER]))
    result, _ = follow(site, tmp_path)
    assert not result.carried and "sha256" in result.failed[NEW] and versions_of(result.lines)["2099-0001"] == [OLD]
    site.put(f"{SECURITY}/dists/trixie-security/main/binary-amd64/Packages.xz", lzma.compress(b"Package: linux-source-6.12\nVersion: 6.12.2-1\nFilename: ../../etc/passwd\nSHA256: 1\n\n"))
    with pytest.raises(FeedError, match="another form"):
        follow(site, tmp_path)


def test_an_answer_that_somebody_took_back_stays_away(site, tmp_path):
    """Somebody finds that the answer does not hold in NEW, and writes it into the line of the file in the repository."""
    first, _ = follow(site, tmp_path)
    assert NEW in versions_of(first.lines)["2099-0001"]
    now = copy.deepcopy(FILE)
    now[3] = {**FILE[3], "ids": ["2099-0002", "2099-0003"]}
    now.insert(3, {**FILE[3], "ids": ["2099-0001"], "not": [NEW]})
    for before in (None, first.lines):
        again, _ = follow(site, tmp_path, now, before)
        assert rules.errors(again.lines) == []
        assert versions_of(again.lines)["2099-0001"] == [OLD] and versions_of(again.lines)["2099-0002"] == [OLD, NEW]
    # A later build does not get it either: whatever was overlooked is overlooked there too.
    offer(site, [OLD, NEW, NEWER])
    later, _ = follow(site, tmp_path, now, again.lines, thorough=True)
    assert versions_of(later.lines)["2099-0001"] == [OLD] and versions_of(later.lines)["2099-0002"] == [OLD, NEW, NEWER]
    # Until somebody reads it again.
    now[3] = {**now[3], "versions": [OLD, NEWER]}
    read, _ = follow(site, tmp_path, now, later.lines)
    assert versions_of(read.lines)["2099-0001"] == [OLD, NEWER] and rules.errors(read.lines) == []


@pytest.mark.parametrize("what", ["gates", "places", "rules", "tool", "question"])
def test_a_repair_reaches_what_was_carried_before(site, tmp_path, monkeypatch, what):
    """An answer stays only when it would be carried in the same way today."""
    first, _ = follow(site, tmp_path)
    loaded, now = carry.load(), copy.deepcopy(FILE)
    if what == "gates":  # nobody knows any more where the kernel asks for the condition
        loaded["gates"] = {"gates": {}}
    elif what == "places":  # the flaw is in the function that has changed
        loaded["places"] = {**PLACES, "2099-0001": same.Place("0" * 40, {"net/thing.c": ["alone"]}), "2099-0002": same.Place("0" * 40, {"net/thing.c": ["alone"]})}
    elif what == "rules":
        loaded["rules"] = {"2099-0001": {"6.12": [{"needs": ["THING"], "part": "thing"}]}}
    elif what == "question":
        now[1]["fact"]["key"] = "kernel.another"
    monkeypatch.setattr(carry, "load", lambda: loaded)
    if what == "tool":
        other = tmp_path / "ccode.py"
        other.write_text("# repaired\n")
        monkeypatch.setattr(carry.ccode, "__file__", str(other))
    before = len(site.log)
    again, _ = follow(site, tmp_path, now, first.lines)
    assert sources_read(site, before), "everything is compared again"
    assert (NEW in versions_of(again.lines)["2099-0001"]) is (what not in ("gates", "places"))
    # When the sources cannot be had for it, the answers are gone.
    for v in TREES:
        site.status[f"{SECURITY}/pool/updates/main/l/linux/linux-source-6.12_{v}_all.deb"] = 404
    gone, _ = follow(site, tmp_path / "another", now, first.lines)
    assert versions_of(gone.lines)["2099-0001"] == [OLD] and NEW in gone.failed
    without = carry.without_asking(now, first.lines, **loaded)
    assert versions_of(without)["2099-0001"] == [OLD]


def test_the_same_number_for_another_source(site, tmp_path, monkeypatch):
    first, _ = follow(site, tmp_path)
    monkeypatch.setitem(TREES, NEW, TREES[NEWER])  # the flaw has other code there
    offer(site, [OLD, NEW])
    again, _ = follow(site, tmp_path, FILE, first.lines)
    assert versions_of(again.lines)["2099-0001"] == [OLD] and NEW not in again.carried
    # The build that was read is another one: then nobody has read it, and the scanner finds no settings for it.
    monkeypatch.setitem(TREES, OLD, {**TREE, "net/thing.c": CODE.replace("return t->a;", "return t->a + 2;")})
    offer(site, [OLD, NEW])
    third, _ = follow(site, tmp_path, FILE, first.lines)
    assert all("settings" not in build for build in third.lines[0]["builds"] if build["version"] == OLD) and not third.carried


def test_what_an_older_tool_has_carried_is_shown_again(site, tmp_path):
    """A file from before the digests names no build and does not say what was carried."""
    first, _ = follow(site, tmp_path)
    old = [{k: v for k, v in first.lines[0].items() if k != "builds"}, *({k: v for k, v in line.items() if k != "carried"} for line in first.lines[1:])]
    assert versions_of(carry.without_asking(FILE, old, **carry.load()))["2099-0001"] == [OLD]
    again, _ = follow(site, tmp_path, FILE, old)
    assert again.carried == {NEW: 3} and again.lines == first.lines


def old_packages(site, versions, *, packages=None):
    """snapshot.debian.org has the packages that the archive has thrown away."""
    for v in versions:
        for what, arch, body in (("source", "all", (packages or {}).get(v) or source_package(TREES[v])), ("config", "amd64", config_package())):
            name = f"linux-{what}-6.12_{v}_{arch}.deb"
            site.status[f"{SECURITY}/pool/updates/main/l/linux/{name}"] = 404
            number = hashlib.sha1(name.encode()).hexdigest()
            site.put(f"{debian.SNAPSHOT}/mr/binary/linux-{what}-6.12/{v}/binfiles?fileinfo=1", json.dumps({"fileinfo": {"0" * 40: [{"name": "another.deb"}], number: [{"name": name, "size": len(body)}]}}).encode())
            site.put(f"{debian.SNAPSHOT}/file/{number}", body)


def test_a_build_that_the_archive_has_thrown_away(site, tmp_path):
    """The one that was read is in no list any more, and its package is gone. Its digest stands in the file."""
    first, _ = follow(site, tmp_path)
    offer(site, [NEW, NEWER])
    old_packages(site, [OLD, NEW])
    result, _ = follow(site, tmp_path, first.lines, thorough=True)
    assert versions_of(result.lines)["2099-0002"] == [OLD, NEW, NEWER] and not result.failed
    # Another package under the same name is refused, and so is one of which nobody knows the digest.
    old_packages(site, [NEW], packages={NEW: source_package(TREES[NEWER])})
    result, _ = follow(site, tmp_path, first.lines)
    assert "sha256" in result.failed[NEWER] and versions_of(result.lines)["2099-0002"] == [OLD, NEW]
    result, _ = follow(site, tmp_path, FILE)
    assert OLD not in [b["version"] for b in result.lines[0]["builds"] if b.get("source")] and "404" in result.failed[NEW]


def test_a_build_that_cannot_be_had_holds_up_no_other_one(site, tmp_path):
    offer(site, [OLD, NEW, NEWER])
    for gone, versions in ((NEWER, [OLD, NEW]), (NEW, [OLD, NEWER])):
        site.status = {f"{SECURITY}/pool/updates/main/l/linux/linux-source-6.12_{gone}_all.deb": 404}
        result, _ = follow(site, tmp_path / gone)
        assert versions_of(result.lines)["2099-0002"] == versions and list(result.failed) == [gone]
        assert NEWER not in versions_of(result.lines)["2099-0001"]
    site.status = {}
    result, _ = follow(site, tmp_path, before=result.lines)  # the one in the middle is there again
    assert versions_of(result.lines)["2099-0002"] == [OLD, NEW, NEWER] and not result.failed


def test_a_package_from_a_directory_needs_the_digest_of_the_list(site, tmp_path, monkeypatch):
    folder = tmp_path / "packages"
    folder.mkdir()
    for v in (OLD, NEW):
        (folder / f"linux-source-6.12_{v}_all.deb").write_bytes(source_package(TREES[v]))

    def run():
        downloads = site.downloads(tmp_path / "feeds")
        builds = debian.builds(downloads, "13", "6.12")
        return carry.follow(FILE, None, work.statements(downloads, "13"), carry.Archive(downloads, builds, folder=folder), **carry.load())

    before = len(site.log)
    assert versions_of(run().lines)["2099-0001"] == [OLD, NEW] and not [url for url in sources_read(site, before) if "source" in url]
    monkeypatch.setitem(TREES, NEW, TREES[NEWER])  # what Debian offers, and the file in the directory is an old one
    offer(site, [OLD, NEW])
    result = run()
    assert versions_of(result.lines)["2099-0002"] == [OLD] and "Debian's list says" in result.failed[NEW]
    offer(site, [NEW])
    assert "nobody here knows which one is right" in run().failed[NEW]


def test_build_rules_that_changed(site, tmp_path, monkeypatch):
    monkeypatch.setitem(TREES, NEW, {**TREES[NEW], "Makefile": TREE["Makefile"].replace("SUBLEVEL = 1", "SUBLEVEL = 2")})
    monkeypatch.setitem(TREES, NEWER, {**TREES[NEWER], "net/Makefile": TREE["net/Makefile"] + "obj-y += core.o\n"})
    offer(site, [OLD, NEW, NEWER])
    result, _ = follow(site, tmp_path)
    assert [b.get("rules_of") for b in result.lines[0]["builds"]] == [None, OLD, None]


# --- in the run that makes the version data ------------------------------------------------------


def bundle(site, tmp_path, name, *, content=None, now=FILE, offline=False):
    prepared = tmp_path / f"prepared-{name}"
    write.write([put(tmp_path / "debian-13.jsonl", now)], prepared)
    downloads = site.downloads(tmp_path / "feeds", offline=offline)
    try:
        summary = build(tmp_path / name, downloads=downloads, content=content or tmp_path / "none", only=("debian",), releases={"debian": ("13",)}, meta_from=("debian",), prepared=[prepared], now=NOW, carry_on=True)
    finally:
        downloads.close()
    report = (tmp_path / name / "report.md").read_text(encoding="utf-8")
    entry = next(e for e in parse_json((tmp_path / name / "manifest.json").read_bytes())["bundles"] if e["kind"] == "applies")
    return summary, report, [parse_json(line) for line in files.raw_of(tmp_path / name, entry).splitlines()]


def in_use(tmp_path, name):
    """A batch as if somebody had released it."""
    made = parse_json((tmp_path / name / "manifest.json").read_bytes())
    index = {"schema_version": "1.6", "content_version": 1, "generated_at": "2026-12-21T00:00:00Z", "expires_at": "2027-01-04T00:00:00Z", "min_engine_version": "0.5.0", "detections": [], "bundles": made["bundles"]}
    (tmp_path / name / "index.json").write_text(json.dumps(index))
    return tmp_path / name


def page(report):
    return report.partition("\n---\n")[0]


def test_the_page_says_it_in_one_line(site, tmp_path, monkeypatch):
    monkeypatch.setattr("provaforge.bundles.build.schemas.schema_errors", lambda *_: [])
    offer(site, [OLD])
    _, report, _ = bundle(site, tmp_path, "first")
    assert "answers hold" not in report and f"{NEW} is out, and no answer was carried to it yet.**" in page(report), "a flaw is repaired in a build that no list has"

    offer(site, [OLD, NEW])
    content = in_use(tmp_path, "first")
    summary, report, body = bundle(site, tmp_path, "second", content=content)
    assert versions_of(body)["2099-0001"] == [OLD, NEW] and body[0]["feed_time"] == FILE[0]["feed_time"], "the time is that of the readers"
    assert [b["version"] for b in body[0]["builds"]] == [OLD, NEW]
    assert f"- The kernel of Debian 13, {NEW}: all 2 answers hold (2 carried by code)." in page(report)
    assert 'can be called "Protected"' not in page(report), "what was carried is nothing new"
    made = parse_json((tmp_path / "second" / "manifest.json").read_bytes())
    manifest.check_form(made)
    assert not manifest.problems(made, tmp_path / "second", (content / "index.json").read_bytes(), today=NOW.date())

    # One day later nothing is new: no source is read, and the file is the same to the byte.
    before = len(site.log)
    content = in_use(tmp_path, "second")
    for name, offline in (("third", False), ("fourth", True)):
        summary, report, again = bundle(site, tmp_path, name, content=content, offline=offline)
        assert again == body and "answers hold" not in page(report) and f"{NEW}: all 2 answers hold (2 carried by code)" in report
        assert summary["feeds"]["applies debian-13"] == "new"
    assert not sources_read(site, before)


def test_an_old_checkout_does_not_replace_what_was_read_since(site, tmp_path, monkeypatch):
    monkeypatch.setattr("provaforge.bundles.build.schemas.schema_errors", lambda *_: [])
    later = [{**FILE[0], "feed_time": "2026-12-23T00:00:00Z"}, *FILE[1:3], flaws(["2099-0001", "2099-0002", "2099-0003"], ["the-gate"], versions=[OLD], checked=()), *FILE[4:]]
    bundle(site, tmp_path, "first", now=later)
    summary, _, body = bundle(site, tmp_path, "second", content=in_use(tmp_path, "first"))
    assert body[0]["feed_time"] == later[0]["feed_time"] and "the one in use from 2026-12-23" in summary["feeds"]["applies debian-13"]


def test_a_source_that_cannot_be_had_holds_up_nothing(site, tmp_path, monkeypatch):
    monkeypatch.setattr("provaforge.bundles.build.schemas.schema_errors", lambda *_: [])
    site.put(f"{SECURITY}/pool/updates/main/l/linux/linux-source-6.12_{NEW}_all.deb", b"!<arch>\nbroken")
    summary, report, body = bundle(site, tmp_path, "out")
    assert versions_of(body)["2099-0001"] == [OLD] and body[1:] == FILE[1:]
    assert f"**The kernel of Debian 13, {NEW} is out, and no answer was carried to it yet.**" in page(report)
    assert summary["gate"] == "passed"


def test_one_job_for_a_build(site, tmp_path, monkeypatch):
    offer(site, [OLD, NEW, NEWER])
    monkeypatch.setattr(work, "Downloads", lambda place, **_: site.downloads(place))
    path = put(tmp_path / "debian-13.jsonl", FILE)
    first = work.job(path, tmp_path / "work")
    assert first["build"] == NEWER and not first["carried"] and "no answer was carried" in first["what"]
    told = work.follow(path, tmp_path / "work", NOW)
    assert told == [f"{NEW}: all 2 answers hold (2 carried by code)", f"{NEWER}: 1 of 2 answers hold (1 carried by code), 1 waits for a reader"]
    job = work.job(path, tmp_path / "work")
    assert job["flaws"] == ["CVE-2099-0001"] and job["what"] == told[1] and job["carried"]
    assert parse_json(path.read_bytes().splitlines()[0])["feed_time"] == NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    # A reader has read it for the new build.
    text = path.read_text(encoding="utf-8")
    path.write_text(re.sub(rf'"versions":\["{OLD}","{NEW}"\],("carried":\["{NEW}"\],"ids":\["2099-0001"\])', rf'"versions":["{OLD}","{NEW}","{NEWER}"],\1', text), encoding="utf-8")
    write.check(path)
    assert work.job(path, tmp_path / "work") is None


def test_the_line_says_what_was_carried_and_what_was_read():
    """"All 337 answers carried" was wrong: readers had looked at 107 of them again."""
    assert carry.sentence(NEW, 230, 107, 0) == f"{NEW}: all 337 answers hold (230 carried by code, 107 read for this build)"
    assert carry.sentence(NEW, 1250, 11, 1) == f"{NEW}: 1,261 of 1,262 answers hold (1,250 carried by code, 11 read for this build), 1 waits for a reader"
    assert carry.sentence(NEW, 0, 0, 3) == f"{NEW}: 0 of 3 answers hold, 3 wait for a reader"
