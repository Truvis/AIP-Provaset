"""The polite check of the sources, against a made-up web."""

from __future__ import annotations

import gzip
import json

import httpx
import pytest
from test_register import entry, made

from provaforge import cli, sourcecheck
from provaforge.sourcecheck import CHANGED, FAILED, GONE, OK, SHUT, SKIPPED, Visitor, check, choose, look_at, says, shape_problem

LIST, TERMS, ROBOTS = "https://data.example.org/list.json", "https://data.example.org/licence", "https://data.example.org/robots.txt"


class Web:
    """Pages by address, a clock that only moves when somebody waits, and a log of what was asked."""

    def __init__(self, **pages) -> None:
        self.pages: dict[str, tuple[int, dict, bytes]] = {ROBOTS: (404, {}, b""), LIST: (200, {}, b'{"entries": []}'), TERMS: (200, {}, b"<p>CC0 1.0 <b>Universal</b></p>")}
        self.asked: list[tuple[float, str, str]] = []
        self.now = 0.0

    def put(self, url: str, body: bytes = b"", status: int = 200, **headers) -> None:
        self.pages[url] = (status, {k.replace("_", "-"): v for k, v in headers.items()}, body)

    def answer(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.asked.append((self.now, url, request.headers.get("range", "")))
        status, headers, body = self.pages.get(url, (404, {}, b""))
        if status == 0:
            raise httpx.ReadTimeout("no answer", request=request)
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))

    def wait(self, seconds: float) -> None:
        assert seconds > 0
        self.now += seconds

    def visitor(self) -> Visitor:
        return Visitor(transport=httpx.MockTransport(self.answer), sleep=self.wait, clock=lambda: self.now)

    def look(self, **changes):
        return look_at(made(entry(**changes)).get("example"), self.visitor())


def test_a_source_that_did_not_change():
    web = Web()
    seen = web.look()
    assert (seen.data, seen.terms, seen.fine) == (OK, OK, True)
    # robots.txt first, every address once, two seconds between two requests, and only the start of the list.
    assert [a[1] for a in web.asked] == [ROBOTS, TERMS, LIST]
    assert [b[0] - a[0] for a, b in zip(web.asked, web.asked[1:])] == [2.0, 2.0]
    assert web.asked[2][2] == "bytes=0-65535" and web.asked[1][2] == ""


def test_robots_txt_is_obeyed():
    web = Web()
    web.put(ROBOTS, b"User-agent: *\nDisallow: /list\nCrawl-delay: 7\n")
    seen = web.look()
    assert (seen.data, seen.terms) == (SHUT, OK) and "robots.txt" in seen.data_detail
    assert LIST not in [a[1] for a in web.asked] and web.asked[1][0] == 7.0
    # A rule for this program by name wins over the one for everybody.
    web = Web()
    web.put(ROBOTS, b"User-agent: *\nAllow: /\n\nUser-agent: provaforge\nDisallow: /\n")
    assert web.look().terms == SHUT and len(web.asked) == 1


@pytest.mark.parametrize("status", [0, 500, 503, 429])
def test_nothing_is_asked_while_robots_txt_cannot_be_read(status):
    web = Web()
    web.put(ROBOTS, status=status)
    seen = web.look()
    assert (seen.data, seen.terms) == (FAILED, FAILED) and len(web.asked) == 1


@pytest.mark.parametrize("status, word", [(404, GONE), (410, GONE), (401, SHUT), (403, SHUT), (451, SHUT), (500, FAILED), (429, FAILED), (0, FAILED)])
def test_a_refusal_is_the_end(status, word):
    web = Web()
    web.put(LIST, status=status)
    seen = web.look()
    assert (seen.data, seen.fine) == (word, False)
    assert [a[1] for a in web.asked].count(LIST) == 1


def test_changed_terms_and_changed_form():
    web = Web()
    web.put(TERMS, b"<html><p>For personal use only.</p></html>")
    web.put(LIST, b"<!DOCTYPE html><html>Please log in</html>")
    seen = web.look()
    assert (seen.data, seen.terms) == (CHANGED, CHANGED) and "CC0 1.0 Universal" in seen.terms_detail
    web = Web()
    web.put(LIST, b'{"other": 1}')
    assert "entries" in web.look(check={"address": LIST, "form": "json", "has": ['"entries"']}).data_detail


def test_redirects_are_judged_again():
    web = Web()
    web.put(LIST, status=302, location="https://files.example.net/list.json")
    web.put("https://files.example.net/robots.txt", b"User-agent: *\nDisallow: /\n")
    web.put("https://files.example.net/list.json", b"{}")
    assert web.look().data == SHUT and "https://files.example.net/list.json" not in [a[1] for a in web.asked]
    web.put("https://files.example.net/robots.txt", b"")
    seen = web.look()
    assert seen.data == OK and "moved to https://files.example.net/list.json" in seen.data_detail
    for target, word in (("http://files.example.net/list.json", SKIPPED), ("https://www.tenable.com/x", SHUT), (LIST, FAILED)):
        web = Web()
        web.put(LIST, status=301, location=target)
        assert web.look().data == word


def test_only_the_start_of_a_large_file_is_read():
    web = Web()
    web.put(LIST, b"[" + b" " * (3 * 1024 * 1024))
    assert web.look().data == OK
    # Few bytes that unpack to many end at the same limit.
    bomb = Web()
    bomb.put(LIST, gzip.compress(b"[" + b" " * (200 * 1024 * 1024), 1), content_encoding="gzip")
    visitor = bomb.visitor()
    assert len(visitor.get(LIST, sourcecheck.MAX_SAMPLE_BYTES).body) == sourcecheck.MAX_SAMPLE_BYTES
    bomb.put(TERMS, b"x", content_encoding="br")
    assert visitor.get(TERMS, 100).status == FAILED


@pytest.mark.parametrize("page, sentence, missing", [
    ("This work is under **[Attribution 4.0](https://example.org)**\nInternational.", "Attribution 4.0 International", 0),
    ("<!-- Redistribution, with or without modification, are <permitted> -->", "with or without modification", 0),
    ("# This file\n# can be\tshared", "This file can be shared", 0),
    ("one two three four", "one two ... four", 0),
    ("one two three four", "one two ... five ... six", 2),
    ("<p>Free&nbsp;use &amp; more</p>", "Free use & more", 0),
    ("Sharing is not allowed", "Sharing is allowed", 1),
])
def test_finding_the_deciding_sentence(page, sentence, missing):
    assert len(says(page.encode(), sentence)) == missing


@pytest.mark.parametrize("head, form, good", [
    (b"\xef\xbb\xbf {", "json", True), (b"[1]", "json lines", True), (b"no", "json", False), (b"PK\x03\x04..", "zip", True), (b"<html>", "zip", False),
    (b"\x1f\x8b..", "gzip", True), (b"\xfd7zXZ\x00..", "xz", True), (b"\x28\xb5\x2f\xfd", "zstd", True), (b"a,b", "text", True), (b"<!-- x -->\n<!doctype html>", "text", False),
    (b"<html lang='de'>", "html", True), (b"{}", "html", False),
])
def test_forms(head, form, good):
    assert (shape_problem(head, form, ()) == "") is good


def test_which_sources_and_the_report():
    bare = {k: v for k, v in entry(id="free", feeds=["free"], state="candidate").items() if k not in ("used_by", "check")}
    known = made(entry(), bare)
    assert [s.id for s in choose(known)] == ["example"]
    assert [s.id for s in choose(known, every_green=True)] == ["example", "free"]
    assert [s.id for s in choose(known, ids=["free"])] == ["free"]
    web = Web()
    seen = []
    report = check(choose(known, every_green=True), web.visitor(), each=seen.append)
    assert (report["looked_at"], report["fine"], report["to_look_at"]) == (2, 2, []) and [f.id for f in seen] == ["example", "free"]
    assert seen[1].data == SKIPPED
    web.put(TERMS, status=404)
    report = check(choose(known), web.visitor())
    assert report["fine"] == 0 and report["to_look_at"][0]["terms"] == GONE


def test_the_command(monkeypatch, tmp_path, capsys):
    web = Web()
    monkeypatch.setattr(sourcecheck, "Visitor", web.visitor)
    monkeypatch.setattr("provaforge.register.load", lambda: made())
    out = tmp_path / "report.json"
    assert cli.main(["sources", "check", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["fine"] == 1
    web.put(LIST, status=404)
    assert cli.main(["sources", "check", "--id", "example"]) == 1
    capsys.readouterr()


def test_the_command_that_writes_the_page(tmp_path, capsys):
    out = tmp_path / "SOURCES.md"
    assert cli.main(["sources", "doc", "--out", str(out), "--check"]) == 1
    assert cli.main(["sources", "doc", "--out", str(out)]) == 0
    assert cli.main(["sources", "doc", "--out", str(out), "--check"]) == 0
    capsys.readouterr()
