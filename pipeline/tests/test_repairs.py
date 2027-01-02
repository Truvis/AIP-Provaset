"""The change in the source that ended a flaw, as a page for the readers. No test opens a connection: git is given a repository of this machine."""

import subprocess

import pytest

from provaforge import repairs
from provaforge.fetch import FetchError, FetchResult
from provaforge.util import sha256_hex

SHA, OTHER, THIRD = "1feb5e04a4f7b5f3f13cd40f9635144319dcf24a", "a" * 40, "b" * 40
# The notes of CVE-2024-38475, as Debian's tracker wrote them on 2 January 2027, and lines of other flaws.
NOTES = """<html><body><h2>Notes</h2><pre>
<a href="https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2024-38475">https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2024-38475</a><br/>
regression: Fixed by: <a href="https://github.com/apache/httpd/commit/{third}">https://github.com/apache/httpd/commit/{third}</a> (2.4.x)<br/>
Introduced by: <a href="https://github.com/apache/httpd/commit/{other}">https://github.com/apache/httpd/commit/{other}</a> (2.4.1)<br/>
Fixed [1/2] <a href="https://github.com/apache/httpd/commit/{sha}">https://github.com/apache/httpd/commit/{sha}</a><br/>
</pre><form>Search</form><a href="https://github.com/some/thing/commit/{other}">x</a></body></html>""".format(sha=SHA, other=OTHER, third=THIRD)


def test_the_addresses_of_a_change():
    assert repairs.address(f"https://github.com/apache/httpd/commit/{SHA}") == repairs.Address(f"https://github.com/apache/httpd/commit/{SHA}", "https://github.com/apache/httpd", SHA)
    assert repairs.address(f"https://github.com/h2o/h2o/pull/3293/commits/{SHA}").repository == "https://github.com/h2o/h2o"
    assert repairs.address(f"https://gitlab.com/a/b/c/-/commit/{SHA}").repository == "https://gitlab.com/a/b/c"
    assert repairs.address(f"https://git.kernel.org/stable/c/{SHA}") == repairs.Address(f"https://git.kernel.org/stable/c/{SHA}", repairs.KERNEL, SHA)
    for other in ("https://github.com/apache/httpd/commit/1feb5e0", f"https://github.com/apache/httpd/blob/{SHA}/x.c", f"https://evil.example/apache/httpd/commit/{SHA}", f"https://github.com/../x/commit/{SHA}",
                  f"https://github.com/a/b/commit/{SHA}0", "https://svn.apache.org/viewvc?view=revision&revision=1918561", f"https://github.com/-upload-pack=x/b/commit/{SHA}"):
        assert repairs.address(other) is None, other


def test_the_tracker_names_the_repair_first_and_never_what_brought_the_flaw_in():
    assert repairs.of_the_tracker(NOTES) == [f"https://github.com/apache/httpd/commit/{SHA}", f"https://github.com/apache/httpd/commit/{THIRD}"]


def test_a_page_cannot_name_a_change_of_its_own():
    page = f"The fix is https://github.com/evil/httpd/commit/{OTHER} and https://github.com/apache/httpd/commit/{OTHER}"
    found = repairs.named([], NOTES, [("https://example.org/advisory", page)])
    assert [a.repository for a in found] == ["https://github.com/apache/httpd"] * 3 and {a.commit for a in found} == {SHA, OTHER, THIRD}
    assert repairs.named([], "", [("https://example.org/advisory", page)]) == []
    own = repairs.named([], "", [("https://github.com/evil/httpd/security/advisories/GHSA-1111-2222-3333", page)])
    assert [a.repository for a in own] == ["https://github.com/evil/httpd"], "the advisory of a project may name a change of this project"


def test_a_flaw_of_a_protocol_gives_only_the_programs_that_the_engine_reads():
    """CVE-2023-44487 names more than ten. The first three were a library of Haskell, one of Java and a web site."""
    many = [f"https://github.com/{name}/commit/{SHA[:-1]}{n}" for n, name in enumerate(("kazu-yamamoto/http2", "netty/netty", "linkerd/website", "nginx/nginx", "apache/tomcat", "openssh/openssh-portable"))]
    assert [a.repository.rsplit("/", 1)[1] for a in repairs.named(many, "")] == ["nginx", "tomcat", "openssh-portable"]
    assert len(repairs.named(many[:3], "")) == 3


def test_a_flaw_of_the_kernel_is_read_once():
    found = repairs.named([f"https://git.kernel.org/stable/c/{SHA[:-1]}{n}" for n in range(6)], "")
    assert [a.commit for a in found] == [f"{SHA[:-1]}5"], "the record names one repair for every branch, the main line last"


# --- the page


MANUAL = """diff --git a/docs/manual/rewrite/flags.xml b/docs/manual/rewrite/flags.xml
index 1..2 100644
--- a/docs/manual/rewrite/flags.xml
+++ b/docs/manual/rewrite/flags.xml
@@ -850,3 +850,8 @@ processing).
 The <code>L</code> flag can be useful.</p>
+<section id="x"><title>UnsafePrefixStat</title>
+    <p> Setting this flag is required in server-scoped substitutions
+    start with a variable or backreference and resolve to a filesystem path.</p>
+</section>
"""
CODE = """diff --git a/modules/mappers/mod_rewrite.c b/modules/mappers/mod_rewrite.c
index 1..2 100644
--- a/modules/mappers/mod_rewrite.c
+++ b/modules/mappers/mod_rewrite.c
@@ -940,4 +940,6 @@ static int prefix_stat(const char *path)
     if (rv == APR_SUCCESS) {
-            return 1;
+            /* an opt-in is needed now */
+            if (lastsub->flags & RULEFLAG_UNSAFE_PREFIX_STAT)
+                return 1;
     }
"""
TEST = """diff --git a/test/t/rewrite.t b/test/t/rewrite.t
index 1..2 100644
--- a/test/t/rewrite.t
+++ b/test/t/rewrite.t
@@ -1,1 +1,2 @@
 use strict;
+my $attack = "GET /html/usr/share/x%3f";
"""
MESSAGE = "tighten up prefix_stat\n\nRequire opt-ins for unsafe substitutions\n\nReported-by: A Person <a@example.org>\nReviewed by: somebody, somebody@example.org\ngit-svn-id: https://svn.apache.org/x@1918561 13f7\n"


def change(*parts, message=MESSAGE, commit=SHA):
    raw = f"{message}\0{''.join(parts)}".encode()
    page = f"https://github.com/apache/httpd/commit/{commit}"
    return FetchResult(page, page, 200, "text/x-diff", raw, "2027-01-02T12:00:00Z", sha256_hex(raw))


def test_a_sentence_of_the_manual_can_be_quoted_and_the_code_stands_behind_it():
    from provaforge.extract import quote_problem

    text = repairs.text(change(CODE, TEST, MANUAL))
    assert text.index("Text of docs/manual") < text.index("Code of modules/mappers")
    sentence = "Setting this flag is required in server-scoped substitutions start with a variable or backreference and resolve to a filesystem path."
    assert quote_problem(sentence, "u", [{"url": "u", "text": text}]) is None, "without the signs in front of its lines"
    assert "- return 1;" in text and "+ /* an opt-in is needed now */" in text and "static int prefix_stat(const char *path)" in text
    assert "attack" not in text and "1 files of tests are not shown" in text
    assert "Require opt-ins" in text and "@" not in text and "Person" not in text, "no name of a person"


def test_one_repair_for_two_branches_is_read_once():
    addresses = [repairs.Address(f"p{n}", "r", str(n)) for n in range(5)]
    small = CODE.replace("RULEFLAG_UNSAFE_PREFIX_STAT", "OTHER").replace("/* an opt-in is needed now */", "x")
    answers = {"0": change(CODE, MANUAL), "1": change(CODE, MANUAL, message="Merge r1 from trunk"), "2": change(small), "3": change(TEST), "4": FetchError("git", "gone")}

    def fetch(wanted):
        answer = answers[wanted.commit]
        if isinstance(answer, FetchError):
            raise answer
        return answer

    found, failed = repairs.gather(addresses, fetch)
    assert found == [answers["0"]] and [a.commit for a, _ in failed] == ["4"]


# --- git


@pytest.fixture
def project(tmp_path):
    """A repository with a repair in its second change."""
    place = tmp_path / "project"
    (place / "docs").mkdir(parents=True)

    def git(*words):
        return subprocess.run(["git", "-C", str(place), "-c", "user.name=x", "-c", "user.email=x@example.org", *words], check=True, capture_output=True, text=True).stdout.strip()

    git("init", "-q", "-b", "main", ".")
    git("config", "uploadpack.allowAnySHA1InWant", "true")
    git("config", "uploadpack.allowFilter", "true")
    (place / "a.c").write_text("one\ntwo\n")
    git("add", "a.c")
    git("commit", "-q", "-m", "first")
    (place / "a.c").write_text("one\nif (enabled) two\n")
    (place / "docs" / "x.md").write_text("The option has to be switched on.\n")
    git("add", "a.c", "docs/x.md")
    git("commit", "-q", "-m", "Repair the flaw")
    return place, git("rev-parse", "HEAD")


def test_git_fetches_one_change_and_leaves_nothing_but_its_text(project, tmp_path, monkeypatch):
    place, commit = project
    wanted = repairs.Address(f"https://github.com/x/y/commit/{commit}", f"file://{place}", commit)
    with pytest.raises(FetchError, match="transport 'file' not allowed"):
        repairs.Git(tmp_path / "refused")(wanted)
    real = subprocess.run
    monkeypatch.setattr(repairs.subprocess, "run", lambda argv, **more: real([w.replace("protocol.allow=never", "protocol.allow=always") for w in argv], **more))
    got = repairs.Git(tmp_path / "cache")(wanted)
    text = repairs.text(got)
    assert "The option has to be switched on." in text and "+if (enabled) two" in text and "Repair the flaw" in text
    assert [p.name for p in (tmp_path / "cache" / "repairs").iterdir()] == [f"{commit}.json"], "no repository stays"
    assert repairs.Git(tmp_path / "cache", offline=True)(wanted).sha256 == got.sha256
    with pytest.raises(FetchError, match="not in the cache"):
        repairs.Git(tmp_path / "empty", offline=True)(wanted)
