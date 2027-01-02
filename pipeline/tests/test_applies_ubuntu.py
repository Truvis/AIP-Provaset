"""The kernel of Ubuntu: its builds at Launchpad, its source out of one archive and a difference, and what is carried from one to the next."""

from __future__ import annotations

import difflib
import gzip
import hashlib
import io
import json
import tarfile

import pytest
from conftest import NOW
from feedsite import UBUNTU, Site, few_are_enough
from feedsite import tar as packed
from test_applies import PROOF, condition, flaws, lines, put
from test_applies_follow import deb
from test_applies_same import CODE, GATES, TREE

from provaforge.applies import __main__, carry, debian, patched, places, rules, same, ubuntu, work, write
from provaforge.bundles import files
from provaforge.bundles.build import build
from provaforge.bundles.model import FIXED, UNFIXED, FeedError
from provaforge.util import parse_json

# --- a difference and a file -----------------------------------------------------------------------


def difference_of(name, old, new, top="linux-6.8.0"):
    """In the form that dpkg-source writes, with a remark where the last line has no end."""
    cut = lambda text: [part + "\n" for part in text.split("\n")[:-1]] + ([text.rpartition("\n")[2]] if text.rpartition("\n")[2] else [])  # noqa: E731
    out = []
    for line in difflib.unified_diff(cut(old), cut(new), f"{top}.orig/{name}", f"{top}/{name}"):
        out.append(line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n")
    return "".join(out)


TEXT = "".join(f"line {n}\n" for n in range(40))


@pytest.mark.parametrize(("what", "old", "new"), [
    ("one line", TEXT, TEXT.replace("line 7\n", "line seven\n")),
    ("two places", TEXT, TEXT.replace("line 3\n", "").replace("line 30\n", "line 30\nmore\n")),
    ("the first line", TEXT, "first\n" + TEXT),
    ("the last line, without an end", TEXT, TEXT + "last"),
    ("the end of the last line", TEXT + "last", TEXT + "last\n"),
    ("a new file", "", TEXT),
    ("a file that is emptied", TEXT, ""),
    ("a carriage return is no end of a line", TEXT.replace("line 9\n", "line\r9\r\n"), TEXT.replace("line 9\n", "line\r9\r\nmore\r\n")),
    ("a line that looks like the head of a file", TEXT + "-- a\n", TEXT + "++ b\n"),
    ("empty lines", "\n\na\n\n\n", "\n\na\n\nb\n\n"),
])
def test_a_file_after_a_difference(what, old, new):
    text = difference_of("net/a file.c", old, new)
    found = patched.read(text.encode())
    assert list(found.hunks) == ["net/a file.c"] and patched.after(old.encode() or None, found, "net/a file.c") == new.encode(), what
    assert patched.after(b"another", found, "net/other.c") == b"another" and patched.after(None, found, "net/other.c") is None


@pytest.mark.parametrize("change", [
    lambda text: text.replace(" line 5\n", " line 6\n"),  # a line around the change is another one
    lambda text: text.replace("-line 7\n", "-line 8\n"),
    lambda text: text.replace("@@ -5,7 +5,7 @@", "@@ -6,7 +6,7 @@"),  # it stands somewhere else
    lambda text: text.replace("@@ -5,7 +5,7 @@", "@@ -5,9 +5,7 @@"),  # it is cut off
    lambda text: text.replace("@@ -5,7 +5,7 @@", "@@ -5,5 +5,5 @@"),  # it goes on behind its end
    lambda text: text.replace("@@ -5,7 +5,7 @@", "@@ -500,7 +500,7 @@"),
    lambda text: text.replace("+line seven\n", "?line seven\n"),
])
def test_a_difference_that_does_not_fit_is_refused(change):
    text = difference_of("a.c", TEXT, TEXT.replace("line 7\n", "line seven\n"))
    assert "@@ -5,7 +5,7 @@" in text
    with pytest.raises(FeedError, match="does not fit"):
        patched.after(TEXT.encode(), patched.read(change(text).encode()), "a.c")


def test_a_name_that_leads_out_is_refused():
    for name in ("../../etc/passwd", "a/../../b"):
        with pytest.raises(FeedError, match="names a file"):
            patched.read(f"--- a/{name}\n+++ b/{name}\n@@ -0,0 +1 @@\n+x\n".encode())


# --- Launchpad --------------------------------------------------------------------------------------

V1, V2, V3, V4 = "6.8.0-1.1", "6.8.0-2.2", "6.8.0-3.3", "6.8.0-4.4"
FIRST = {**TREE, "Makefile": "VERSION = 6\nPATCHLEVEL = 8\nSUBLEVEL = 0\nobj-y += net/\n", "net/old.c": "int old(void)\n{\n\treturn 0;\n}\n", "Documentation/a.rst": "words\n"}
WITHOUT = {path: text for path, text in FIRST.items() if path != "net/old.c"}  # Ubuntu has thrown one file out
TREES = {
    V1: WITHOUT,
    V2: {**WITHOUT, "net/thing.c": CODE.replace("return a;", "return a + 1;"), "net/brand_new.c": "int brand_new(void)\n{\n\treturn 1;\n}\n"},  # nothing of it leads to the flaw
    V3: {**WITHOUT, "net/thing.c": CODE.replace("return a;", "return a + 1;").replace("return t->a;", "return t->a + 1;")},  # the flaw itself
    V4: {**WITHOUT, "net/thing.c": CODE.replace("return a;", "return a + 1;").replace("return t->a;", "return t->a + 1;"), "kernel/gate.c": TREE["kernel/gate.c"].replace("return sysctl_gate;", "return 0;")},
}
FIRST_NAME = "linux_6.8.0.orig.tar.gz"


def settings_of(version):
    return f'# Linux/x86 6.8.12 Kernel Configuration\nCONFIG_VERSION_SIGNATURE="Ubuntu {version}-generic 6.8.12"\nCONFIG_THING=m\n' + "".join(f"CONFIG_N{n}=y\n" for n in range(1100))


def first_source(tree=FIRST):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, text in tree.items():
            member = tarfile.TarInfo(f"linux-6.8/{name}")
            member.size = len(text)
            archive.addfile(member, io.BytesIO(text.encode()))
    return gzip.compress(out.getvalue(), mtime=0)


def whole_difference(version, *, gone=True, log=""):
    """Everything that Ubuntu changes, its own files, and the list of those that are gone."""
    tree = TREES[version]
    text = "".join(difference_of(path, FIRST.get(path, ""), tree[path]) for path in sorted(tree) if tree[path] != FIRST.get(path))
    text += difference_of("debian.master/changelog", "", log or f"linux ({version}) noble; urgency=medium\n")
    if gone:
        text += difference_of("debian.master/reconstruct", "", "# Recreate any symlinks created since the orig.\nchmod +x 'debian/rules'\n# Remove any files deleted from the orig.\nrm -f 'net/old.c'\nexit 0\n")
    return gzip.compress(text.encode(), mtime=0)


def digest(body):
    return hashlib.sha256(body).hexdigest()


def offer(site, versions, *, series="noble", differences=None, proposed=()):
    """Launchpad with these builds. In front of them is one that is only proposed, and one that is not out yet."""
    api = ubuntu.API
    entries = [{"self_link": f"{api}/+archive/primary/+sourcepub/90{n}", "source_package_version": v, "pocket": pocket, "status": status} for n, (v, pocket, status) in enumerate([("6.8.0-8.8", "Updates", "Pending"), *([] if proposed else [("6.8.0-9.9", "Proposed", "Published")])])]
    first = first_source()
    site.put(f"{ubuntu.ARCHIVE}/pool/main/l/linux/{FIRST_NAME}", first)
    for version in (*versions, *proposed):
        number = version.rpartition(".")[2]
        difference = (differences or {}).get(version) or whole_difference(version)
        dsc = f"Format: 1.0\nSource: linux\nVersion: {version}\nChecksums-Sha1:\n 00 1 {FIRST_NAME}\nChecksums-Sha256:\n {digest(first)} {len(first)} {FIRST_NAME}\n {digest(difference)} {len(difference)} linux_{version}.diff.gz\nFiles:\n 00 1 {FIRST_NAME}\n".encode()
        where = f"{ubuntu.FILES}/+sourcefiles/linux/{version}"
        for name, body in ((f"linux_{version}.dsc", dsc), (f"linux_{version}.diff.gz", difference)):
            site.put(f"{where}/{name}", body)
        entries += [{"self_link": f"{api}/+archive/primary/+sourcepub/{number}", "source_package_version": version, "pocket": pocket, "status": "Published" if pocket == "Proposed" else "Superseded"} for pocket in (("Proposed",) if version in proposed else ("Security", "Updates"))]
        site.put(f"{api}/+archive/primary/+sourcepub/{number}?ws.op=sourceFileUrls&include_meta=true", json.dumps([{"url": f"{where}/linux_{version}.dsc", "size": 1, "sha256": digest(dsc)}, {"url": f"{where}/linux_{version}.diff.gz", "size": 1, "sha256": digest(difference)}]).encode())
        package = f"linux-buildinfo-6.8.0-{number}-generic"
        body = deb({f"usr/lib/linux/6.8.0-{number}-generic/config": settings_of(version).encode(), f"usr/lib/linux/6.8.0-{number}-generic/modules": b"thing\n"})
        file = f"{ubuntu.FILES}/+files/{package}_{version}_amd64.deb"
        site.put(file, body)
        site.put(f"{api}/+archive/primary?ws.op=getPublishedBinaries&binary_name={package}&exact_match=true&distro_arch_series={api}/{series}/amd64&ws.size=300&ws.start=0",
                 json.dumps({"entries": [{"self_link": f"{api}/+archive/primary/+binarypub/{number}", "binary_package_version": version, "pocket": "Updates", "status": "Deleted"}]}).encode())
        site.put(f"{api.replace('1.0', 'devel')}/+archive/primary/+binarypub/{number}?ws.op=binaryFileUrls&include_meta=true", json.dumps([{"url": file, "size": 1, "sha256": digest(body)}]).encode())
    listed = f"{api}/+archive/primary?ws.op=getPublishedSources&source_name=linux&exact_match=true&distro_series={api}/{series}&ws.size=300&ws.start="
    site.put(f"{listed}0", json.dumps({"entries": entries[:3], "next_collection_link": "https://api.launchpad.net/another"}).encode())
    site.put(f"{listed}300", json.dumps({"entries": entries[3:]}).encode())


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setattr(debian, "LEAST", 3)
    site = Site({})
    offer(site, TREES)
    return site


PLACES = {"2099-0001": same.Place("0" * 40, {"net/thing.c": ["flawed"]}), "2099-0002": same.Place("0" * 40, {"net/user.c": ["other_user"]}), "2099-0003": same.Place("0" * 40, {"net/thing.c": ["flawed"]})}
KNOWN = {"places": PLACES, "gates": GATES, "rules": {}}
SAID = {"2099-0001": (UNFIXED, ""), "2099-0002": (UNFIXED, ""), "2099-0003": (FIXED, V3)}
CONDITIONS = [condition("the-gate", proven=PROOF, fact={"fact": "sysctl", "key": "kernel.gate"})]


def file_of(*body):
    out = lines(CONDITIONS, list(body), "2026-12-20T00:00:00Z")
    return [{**out[0], "distro": "ubuntu", "release": "24.04", "url": write.URLS["ubuntu"]}, *out[1:]]


def go(way, site, tmp_path, now, since=V1, **options):
    downloads = site.downloads(tmp_path / "feeds")
    try:
        builds = ubuntu.builds(downloads, "24.04", "6.8", since=since)
        archive = carry.archive_of(now, downloads, builds)
        return carry.follow(now, None, SAID, archive, **KNOWN, **options) if way == "follow" else carry.back(now, SAID, archive, **KNOWN, **options)
    finally:
        downloads.close()


def versions_of(found):
    return {cve: (line["versions"], line.get("carried", [])) for cve, line in carry.flaws_of(found, "linux").items()}


def test_the_builds_that_machines_have_got(site, tmp_path):
    downloads = site.downloads(tmp_path)
    found = ubuntu.builds(downloads, "24.04", since=V2)
    assert list(found) == [V2, V3, V4] and found[V2].source == f"{ubuntu.FILES}/+sourcefiles/linux/{V2}/linux_{V2}.dsc"
    assert ubuntu.builds(downloads, "24.04", "6.9") == {}
    with pytest.raises(FeedError, match="nobody here knows"):
        ubuntu.builds(downloads, "4.10")


def test_the_source_of_a_build(site, tmp_path):
    downloads = site.downloads(tmp_path)
    builds = ubuntu.builds(downloads, "24.04")
    found = {}
    for version in (V2, V3):
        first, one = ubuntu.fetch(downloads, builds[version])
        found[version] = ubuntu.difference(downloads.path(one))
    asked = []

    def keep(name, digests, bodies):
        asked.append(name)
        return len(set(digests)) > 1

    read = ubuntu.read(downloads.path(first), found, keep)
    for version in (V2, V3):
        want = {path: digest(text.encode()) for path, text in TREES[version].items() if not path.startswith("Documentation/")}
        assert read[version].digests == want, "what Ubuntu has thrown out is gone, and its own files are no part of the kernel"
    assert set(read[V2].raw) == {"net/thing.c", "net/brand_new.c"} and set(read[V3].raw) == {"net/thing.c"} and len(asked) == len(set(asked))
    assert ubuntu.settings(downloads, builds[V2]) == settings_of(V2)
    assert len([r for r in site.log if str(r.url).endswith(FIRST_NAME)]) == 1, "the first source is loaded once"


@pytest.mark.parametrize(("what", "text", "message"), [
    ("no list of what is gone", whole_difference(V2, gone=False), "no list of the files that are gone"),
    ("a step that is not known", gzip.compress(difference_of("debian.master/reconstruct", "", "rm -f 'net/old.c'\nmv 'net/a.c' 'net/b.c'\n").encode()), "a line that is not known here"),
    ("no archive", b"something else", "is damaged"),
])
def test_a_difference_that_says_too_little(tmp_path, what, text, message):
    path = tmp_path / "linux.diff.gz"
    path.write_bytes(text)
    with pytest.raises(FeedError, match=message):
        ubuntu.difference(path)


def test_files_with_another_digest_are_refused(site, tmp_path):
    site.put(f"{ubuntu.FILES}/+sourcefiles/linux/{V2}/linux_{V2}.diff.gz", whole_difference(V3))
    now = file_of(flaws(["2099-0002"], ["the-gate"], versions=[V1]))
    result = go("follow", site, tmp_path, now)
    assert "sha256" in result.failed[V2] and versions_of(result.lines)["2099-0002"][0] == [V1, V3], "the next build is compared with the one that was read"
    # A .dsc that Launchpad calls something else, and one that is no such source.
    site.put(f"{ubuntu.FILES}/+sourcefiles/linux/{V3}/linux_{V3}.dsc", b"Format: 3.0 (quilt)\n")
    assert "sha256" in go("follow", site, tmp_path / "b", now).failed[V3]
    build = ubuntu.Build(V3, f"{ubuntu.FILES}/+sourcefiles/linux/{V3}/linux_{V3}.dsc", digest(b"Format: 3.0 (quilt)\n"), series="noble")
    with pytest.raises(FeedError, match="no source of one archive and one difference"):
        ubuntu.parts(site.downloads(tmp_path / "c"), build)


def test_the_next_build_of_ubuntu(site, tmp_path):
    now = file_of(flaws(["2099-0001", "2099-0002", "2099-0003"], ["the-gate"], versions=[V1]))
    assert rules.errors(rules.in_form(now)) == []
    result = go("follow", site, tmp_path, now, thorough=True)
    assert rules.errors(result.lines) == []
    # In V3 the flaw is another one, and the third is repaired. In V4 the gate is another one, and nothing gets through.
    assert versions_of(result.lines) == {"2099-0001": ([V1, V2], [V2]), "2099-0002": ([V1, V2, V3], [V2, V3]), "2099-0003": ([V1, V2], [V2])}
    assert result.waiting == {V2: [], V3: ["2099-0001"], V4: ["2099-0001", "2099-0002"]}
    assert "flawed changed" in result.why[V3, "2099-0001"][1].why[0] and "the gate of the-gate changed" in result.why[V4, "2099-0002"][1].why[0]
    assert carry.once(result, V4) == [("the gate of the-gate", 1, 2)] and carry.once(result, V3) == []
    first = result.lines[0]["builds"][0]
    assert first["version"] == V1 and first["settings"] == {"generic": debian.digest_of(settings_of(V1))} and first["source"] == digest(site.bodies[f"{ubuntu.FILES}/+sourcefiles/linux/{V1}/linux_{V1}.dsc"])
    assert not list((tmp_path / "feeds").glob("*.gz")), "no source stays on the disk"
    # What was shown is believed in the next run without reading anything.
    before = len(site.log)
    again = go("follow", site, tmp_path, result.lines)
    assert again.lines == result.lines and not [r for r in site.log[before:] if str(r.url).endswith((".gz", ".deb"))]


# --- to the builds before it --------------------------------------------------------------------------


def test_back_to_older_builds(site, tmp_path):
    """A machine is behind. What was read for the newest build holds for hers as long as code shows it."""
    now = file_of(flaws(["2099-0001", "2099-0002"], ["the-gate"], versions=[V3]), flaws(["2099-0003"], ["the-gate"], versions=[V2]))
    told = []
    result = go("back", site, tmp_path, now, done=lambda r: told.append(versions_of(r.lines)))
    assert rules.errors(result.lines) == []
    assert versions_of(result.lines) == {"2099-0001": ([V3], []), "2099-0002": ([V1, V2, V3], [V1, V2]), "2099-0003": ([V1, V2], [V1])}
    assert len(told) == 2 and told[0]["2099-0002"] == ([V2, V3], [V2])
    assert result.waiting == {V2: ["2099-0001"], V1: []} and "flawed changed" in result.why[V2, "2099-0001"][1].why[0]
    builds = {b["version"]: b for b in result.lines[0]["builds"]}
    assert list(builds) == [V1, V2, V3] and all(set(b["settings"]) == {"generic"} for b in builds.values())
    assert set(builds[V2]["shown"]) == {V3} and set(builds[V1]["shown"]) == {V2} and "shown" not in builds[V3]
    assert [b.get("rules_of") for b in builds.values()] == [V1, V1, V2]  # the last one names itself (carry._rules_of)
    # The same again: only the flaw that was lost on the way is looked at once more. The other way begins where somebody has read.
    for way in ("back", "follow"):
        again = go(way, site, tmp_path, result.lines)
        assert versions_of(again.lines)["2099-0002"] == versions_of(result.lines)["2099-0002"], way
        assert way == "follow" or again.lines == result.lines and not again.carried
    # The sources cannot be had, and what was shown is believed all the same. What nobody has shown is not.
    assert versions_of(carry.without_asking(result.lines, None, **KNOWN)) == versions_of(result.lines)
    more = [*result.lines[:2], *({**line, "versions": [V1, V2, V3], "carried": [V1, V2]} if "2099-0001" in line["ids"] else line for line in result.lines[2:])]
    found = versions_of(carry.without_asking(more, None, **KNOWN))
    assert found["2099-0001"] == ([V3], []) and found["2099-0002"] == ([V3], []), "somebody has written an older build into the file"


@pytest.mark.parametrize("what", ["a gate", "another gate", "read again", "a place", "another place", "a new flaw", "a question", "the tool"])
def test_what_makes_older_builds_be_compared_again(site, tmp_path, monkeypatch, what):
    """There are dozens of them. Only what these answers rest on counts, and not each flaw that somebody reads for the newest build."""
    now = file_of(flaws(["2099-0002"], ["the-gate"], versions=[V3]), flaws(["2099-0001"], ["the-gate"], versions=[V3]))
    result = go("back", site, tmp_path, now)
    known = {"places": dict(PLACES), "gates": {"gates": {**GATES["gates"]}}, "rules": {}}
    found = list(result.lines)
    if what == "a gate":
        known["gates"]["gates"]["the-gate"] = {"files": {"kernel/gate.c": ["ask_gate"]}}
    elif what == "another gate":
        known["gates"]["gates"]["a-card"] = {"files": {"net/core.c": ["elsewhere"]}}
    elif what == "read again":
        known["gates"]["gates"]["the-gate"] = {**GATES["gates"]["the-gate"], "read_again": [V4], "asks": "in other words"}
    elif what in ("a place", "another place"):
        known["places"]["2099-0002" if what == "a place" else "2099-0001"] = same.Place("1" * 40, {"net/core.c": ["elsewhere"]})
    elif what == "a new flaw":
        found.append(flaws(["2099-0003"], ["the-gate"], versions=[V3]))
    elif what == "a question":
        found[1] = {**found[1], "fact": {"fact": "sysctl", "key": "kernel.another"}}
    else:
        other = tmp_path / "patched.py"
        other.write_text("# repaired\n")
        monkeypatch.setattr(patched, "__file__", str(other))
    stays = what in ("another gate", "read again", "another place", "a new flaw")
    assert versions_of(carry.without_asking(found, None, **known))["2099-0002"] == (([V1, V2, V3], [V1, V2]) if stays else ([V3], []))


def test_a_build_without_settings_holds_up_no_other_one(site, tmp_path):
    """Nobody can know whether its settings are those of the code that was compared."""
    package = "linux-buildinfo-6.8.0-2-generic"
    site.status[f"{ubuntu.FILES}/+files/{package}_{V2}_amd64.deb"] = 404
    for way, now in (("back", file_of(flaws(["2099-0002"], ["the-gate"], versions=[V3]))), ("follow", file_of(flaws(["2099-0002"], ["the-gate"], versions=[V1])))):
        result = go(way, site, tmp_path / way, now)
        assert f"the settings of {V2} cannot be had" in result.failed[V2] and versions_of(result.lines)["2099-0002"][0] == [V1, V3], way


def test_an_answer_that_was_taken_back_on_the_way(site, tmp_path):
    now = file_of({**flaws(["2099-0002"], ["the-gate"], versions=[V3]), "not": [V1]})
    assert versions_of(go("back", site, tmp_path, now).lines)["2099-0002"] == ([V2, V3], [V2])
    now = file_of({**flaws(["2099-0002"], ["the-gate"], versions=[V3]), "not": [V2]})
    assert versions_of(go("back", site, tmp_path / "b", now).lines)["2099-0002"] == ([V3], [])


def test_a_flaw_with_two_lines_goes_back_from_the_older_one(site, tmp_path):
    """Since V3 it takes something else. The older builds get what was read for V2, and the newer ones what was read for V3."""
    second = condition("the-second-gate", proven=PROOF, fact={"fact": "sysctl", "key": "kernel.gate"})
    file = file_of(flaws(["2099-0002"], ["the-gate"], versions=[V2]), flaws(["2099-0002"], ["the-second-gate"], versions=[V3]))
    file = [{**file[0], "conditions": 2}, file[1], second, *file[2:]]
    gates = {"gates": {**GATES["gates"], "the-second-gate": GATES["gates"]["the-gate"]}}
    downloads = site.downloads(tmp_path)
    builds = ubuntu.builds(downloads, "24.04", "6.8")
    result = carry.back(file, SAID, carry.archive_of(file, downloads, builds), places=PLACES, gates=gates, rules={})
    assert rules.errors(result.lines) == [] and [(line["versions"], line.get("carried"), line["all"]) for line in result.lines[3:]] == [([V1, V2], [V1], ["the-gate"]), ([V3], None, ["the-second-gate"])]
    # It keeps them when a later build comes, and a reader of that one changes nothing about the old ones.
    later = carry.follow(result.lines, None, SAID, carry.archive_of(file, downloads, builds), places=PLACES, gates=gates, rules={})
    assert [(line["versions"], line.get("carried")) for line in later.lines[3:]] == [([V1, V2], [V1]), ([V3], None)]
    read = carry.with_read(result.lines, "linux", {"2099-0002"}, V4)
    assert [(line["versions"], line.get("carried")) for line in read[3:]] == [([V1, V2], [V1]), ([V3, V4], None)]


def test_what_is_different_on_the_way_back(site, tmp_path, monkeypatch):
    """The older source has things that are gone in the one that was read: a caller, a repair that is missing, a file."""
    newest = TREES[V3]
    for what, older in (
        ("somebody else calls it there", {"net/core.c": TREE["net/core.c"] + "\nint extra(struct thing *t)\n{\n\treturn thing_start(t);\n}\n"}),
        ("the gate has a hole there", {"kernel/gate.c": TREE["kernel/gate.c"].replace("return sysctl_gate;", "return 1;")}),
    ):
        monkeypatch.setitem(TREES, V2, {**newest, **older})
        offer(site, [V2, V3])
        now = file_of(flaws(["2099-0001"], ["the-gate"], versions=[V3]))
        result = go("back", site, tmp_path / what.replace(" ", ""), now)
        assert versions_of(result.lines)["2099-0001"] == ([V3], []), what
    # The repair is in the source that was read, and the list of Ubuntu does not know it. In the older source the code is there.
    monkeypatch.setitem(TREES, V2, WITHOUT)
    offer(site, [V2, V3])
    absent = {**condition("the-code", proven=PROOF, fact={"fact": "build"}), "shape": "build-part", "open": [], "shut": ["read"]}
    now = file_of(flaws(["2099-0001"], ["the-code"], versions=[V3]))
    now[1] = absent
    monkeypatch.setitem(PLACES, "2099-0001", same.Place("0" * 40, {"net/thing.c": ["flawed"]}, came_with=("net/thing.c",)))
    result = go("back", site, tmp_path / "repaired", now)
    assert versions_of(result.lines)["2099-0001"] == ([V3], []) and "the flaw came in with a change of this file" in result.why[V2, "2099-0001"][1].why[0]


# --- the files of a release, and the commands ------------------------------------------------------------


def test_each_release_has_places_and_gates_of_its_own(tmp_path, monkeypatch):
    monkeypatch.setattr(carry, "LINUX", tmp_path)
    assert carry.folder_of({"distro": "debian", "release": "13"}) == tmp_path
    head = {"distro": "ubuntu", "release": "24.04"}
    assert carry.folder_of(head) == tmp_path / "ubuntu-24.04" and carry.load_of(head)["places"] == {} and carry.load_of(head)["gates"] == {"gates": {}}, "and not those of Debian"
    (tmp_path / "ubuntu-24.04").mkdir()
    (tmp_path / "ubuntu-24.04" / "places.jsonl").write_text('{"id":"2099-0001","repair":"","files":{"net/thing.c":["flawed"]}}\n')
    assert carry.load_of(head)["places"]["2099-0001"].files == {"net/thing.c": ["flawed"]}
    with pytest.raises(Exception, match="nobody here knows where rhel keeps"):
        carry.maker_of([{"distro": "rhel"}])


def rows_file(path, distro="ubuntu", release="24.04"):
    head = {"distro": distro, "release": release, "package_kind": "source"}
    path.write_bytes(gzip.compress("\n".join(json.dumps(one) for one in (head, {"package": "bash", "unfixed": ["2099-0009"]}, {"package": "linux", "unfixed": ["2099-0001", "2099-0002"], "fixed": {V3: ["2099-0003"]}})).encode() + b"\n"))
    return path


def test_what_somebody_looks_at_once_for_many_flaws():
    """One gate and one function that everybody calls stand in the way. Each of them is one look, and not one for each flaw."""
    called = "include/linux/a.h: memset changed, and the way to the flaw in net/thing.c calls it"
    result = carry.Result([], why={(V2, f"2099-{n:04}"): (V1, same.Shown(list(why))) for n, why in enumerate([
        ("the gate of the-gate changed: kernel/gate.c, ask_gate",), ("net/a.c: a changed, and it has to do with make, which is behind the gate of the-gate",), ("net/a.c: a changed, and it has to do with sysctl_gate, the gate of the-gate",),
        (called,), (called, "the gate of the-gate has another setting: CONFIG_A"), (called, "net/thing.c: flawed changed"), ("net/thing.c: flawed changed",), ("net/b.c: b changed, and the way to the flaw in net/thing.c calls it",)])})
    assert carry.once(result, V2) == [("the gate of the-gate", 3, 4), ("include/linux/a.h: memset", 1, 3)] and carry.once(result, V1) == []


def test_the_commands(site, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(work, "Downloads", lambda place, **_: site.downloads(place))
    monkeypatch.setattr(carry, "load_of", lambda head: KNOWN)
    path, rows = put(tmp_path / "ubuntu-24.04.jsonl", rules.in_form(file_of(flaws(["2099-0001", "2099-0002"], ["the-gate"], versions=[V3]), flaws(["2099-0003"], ["the-gate"], versions=[V2])))), rows_file(tmp_path / "rows.gz")
    given = [str(path), "--work", str(tmp_path / "work"), "--rows", str(rows)]
    assert __main__.main(["back", *given, "--since", V1]) == 0
    assert capsys.readouterr().out.splitlines() == [f"{V2}: 1 answers do not hold any more, 1 were carried to it", f"{V1}: 0 answers do not hold any more, 2 were carried to it"]
    body = [parse_json(line) for line in path.read_bytes().splitlines()]
    assert versions_of(body)["2099-0002"] == ([V1, V2, V3], [V1, V2])
    assert __main__.main(["job", *given]) == 0 and parse_json(capsys.readouterr().out.encode())["build"] == V4
    assert __main__.main(["follow", *given]) == 0
    assert capsys.readouterr().out.splitlines()[-2:] == [f"{V4}: 0 of 2 answers hold, 2 wait for a reader", f"  look once at the gate of the-gate: 2 flaws of {V4} wait for it, 2 of them for nothing else"]
    assert __main__.main(["follow", *given[:-1], str(rows_file(tmp_path / "other.gz", "debian", "13"))]) == 2 and "is no version data of ubuntu 24.04" in capsys.readouterr().err


def test_places_in_the_source_of_ubuntu(site, tmp_path):
    from provaforge.applies import repair

    diff = "diff --git a/net/thing.c b/net/thing.c\n--- a/net/thing.c\n+++ b/net/thing.c\n@@ -6,3 +6,3 @@ static int flawed(struct thing *t)\n {\n-\treturn t->a;\n+\treturn 0;\n }\n"
    downloads = site.downloads(tmp_path)
    read = places.reader(downloads, {"distro": "ubuntu", "release": "24.04"}, V2)
    found = places.look_up(read, {"CVE-2099-0001": repair.touched(diff)}, {"CVE-2099-0001": places.Record("", "", "1" * 40, ())})
    assert found["2099-0001"]["files"] == {"net/thing.c": ["flawed"]}
    with pytest.raises(FeedError, match="does not know linux 6.8.0-77.77"):
        places.reader(downloads, {"distro": "ubuntu", "release": "24.04"}, "6.8.0-77.77")


def test_whose_build_rules_a_build_has(monkeypatch):
    """The tree of 6.8 was checked against one build. The name of the tree stands at the oldest build with the same rules."""
    monkeypatch.setattr(carry, "checked_builds", lambda head: {V3: "6.8.12"})
    table = {v: {"package": "linux", "version": v} for v in (V1, V2, V3, V4)}
    table[V3]["rules_of"], table[V4]["rules_of"] = V2, "6.8.0-77.77"
    now = file_of(flaws(["2099-0001"], ["the-gate"], versions=[V1]))
    carry._rules_of(now, table)
    assert [table[v].get("rules_of") for v in (V1, V2, V3, V4)] == [None, "6.8.12", V2, None]
    table[V2]["rules_of"] = V1  # somebody has compared it with the one before
    carry._rules_of(now, table)
    assert [table[v].get("rules_of") for v in (V1, V2, V3, V4)] == ["6.8.12", V1, V2, None]
    assert NOW  # the day of the tests


# --- in the run that makes the version data ------------------------------------------------------------------


def osv(cve, fixed="", versions=(V1, V2)):
    """A record as Ubuntu publishes it. What was repaired has an event for it."""
    return {
        "schema_version": "1.9.2", "id": f"UBUNTU-CVE-{cve}", "details": "A flaw of the kernel.", "aliases": [], "upstream": [f"CVE-{cve}"], "related": [], "severity": [{"type": "Ubuntu", "score": "medium", "source": "SELF"}],
        "published": "2026-12-01T00:00:00Z", "modified": "2026-12-17T10:51:08Z",
        "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux", "purl": "pkg:deb/ubuntu/linux@1?arch=source&distro=noble"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]}],
                      "versions": list(versions), "ecosystem_specific": {"availability": "No subscription required"}}],
    }


def test_the_page_of_a_release_says_it_for_ubuntu_too(site, tmp_path, monkeypatch):
    few_are_enough(monkeypatch)
    monkeypatch.setattr(carry, "load_of", lambda head: KNOWN)
    monkeypatch.setattr("provaforge.bundles.build.schemas.schema_errors", lambda *_: [])
    records = {f"osv/cve/2099/UBUNTU-CVE-{cve}.json": json.dumps(one).encode() for cve, one in {"2099-0001": osv("2099-0001", versions=(V1, V2, V3)), "2099-0002": osv("2099-0002", versions=(V1, V2, V3)), "2099-0003": osv("2099-0003", V3)}.items()}
    site.put(UBUNTU, packed(records, "xz"))
    offer(site, [V1, V2, V3])
    prepared = tmp_path / "prepared"
    write.write([put(tmp_path / "ubuntu-24.04.jsonl", rules.in_form(file_of(flaws(["2099-0001", "2099-0002", "2099-0003"], ["the-gate"], versions=[V1]))))], prepared)
    downloads = site.downloads(tmp_path / "feeds")
    try:
        build(tmp_path / "out", downloads=downloads, content=tmp_path / "none", only=("ubuntu",), releases={"ubuntu": ("24.04",)}, meta_from=("ubuntu",), prepared=[prepared], now=NOW, carry_on=True)
    finally:
        downloads.close()
    entry = next(e for e in parse_json((tmp_path / "out" / "manifest.json").read_bytes())["bundles"] if e["kind"] == "applies")
    body = [parse_json(line) for line in files.raw_of(tmp_path / "out", entry).splitlines()]
    assert versions_of(body) == {"2099-0001": ([V1, V2], [V2]), "2099-0002": ([V1, V2, V3], [V2, V3]), "2099-0003": ([V1, V2], [V2])}
    report = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert f"The kernel of Ubuntu 24.04, {V3}: 1 of 2 answers hold (1 carried by code), 1 waits for a reader" in report
