"""Large downloads: conditional requests, resuming, caps, and what is not tried again. No network, the site is a stand-in."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
import pytest
from feedsite import NEW, Site, stream

from provaforge import config
from provaforge.bundles.download import ATTEMPTS, Downloads
from provaforge.bundles.model import FeedError
from provaforge.config import HostPolicy

URL = config.UBUNTU_OSV_ARCHIVE_URL
BODY = bytes(range(256)) * 4000


def sent(request, name):
    return request.headers.get(name)


def test_a_file_is_stored_with_what_the_server_said(tmp_path):
    site = Site({URL: BODY})
    downloads = site.downloads(tmp_path)
    stored = downloads.get(URL, 10**7)
    assert downloads.path(stored).read_bytes() == BODY and stored.sha256 == hashlib.sha256(BODY).hexdigest() and stored.size == len(BODY)
    assert stored.time == "2026-12-20T10:00:00Z" and stored.file.endswith("osv-osv-all.tar.xz")
    assert sent(site.log[0], "accept-encoding") == "identity" and sent(site.log[0], "user-agent") == config.USER_AGENT
    assert sorted(p.name for p in tmp_path.iterdir()) == [stored.file, f"{stored.file}.json"]


def test_an_unchanged_file_is_not_sent_again(tmp_path):
    site = Site({URL: BODY})
    first = site.downloads(tmp_path).get(URL, 10**7)
    again = site.downloads(tmp_path).get(URL, 10**7)
    assert again == first and len(site.log) == 2
    assert sent(site.log[1], "if-none-match") and sent(site.log[1], "if-modified-since") == "Sun, 20 Dec 2026 10:00:00 GMT"
    site.put(URL, b"new body")
    changed = site.downloads(tmp_path).get(URL, 10**7)
    assert changed.size == 8 and changed.time == "2026-12-21T10:00:00Z"


def test_a_damaged_file_on_disk_is_fetched_again(tmp_path):
    site = Site({URL: BODY})
    downloads = site.downloads(tmp_path)
    path = downloads.path(downloads.get(URL, 10**7))
    path.write_bytes(BODY[:-1] + b"x")
    assert downloads.get(URL, 10**7).sha256 == hashlib.sha256(BODY).hexdigest() and path.read_bytes() == BODY
    assert sent(site.log[1], "if-none-match") is None


class Breaking:
    """Sends the body in pieces and drops the connection after some of them."""

    def __init__(self, site, breaks):
        self.site, self.breaks = site, list(breaks)

    def __call__(self, request):
        answer = self.site.answer(request)
        if not self.breaks or answer.status_code not in (200, 206):
            return answer
        limit, body = self.breaks.pop(0), answer.read()

        class Pieces(httpx.SyncByteStream):
            def __iter__(self):
                for start in range(0, limit, 1000):
                    yield body[start:start + 1000]
                raise httpx.ReadError("connection reset")

        return httpx.Response(answer.status_code, headers=answer.headers, stream=Pieces())


def test_a_broken_transfer_goes_on_where_it_stopped(tmp_path):
    site = Site({URL: BODY})
    downloads = Downloads(tmp_path, transport=httpx.MockTransport(Breaking(site, [300_000, 200_000])), sleep=lambda s: None)
    stored = downloads.get(URL, 10**7)
    assert downloads.path(stored).read_bytes() == BODY
    assert [sent(r, "range") for r in site.log] == [None, "bytes=300000-", "bytes=500000-"]
    assert all(sent(r, "if-range") == sent(site.log[1], "if-range") for r in site.log[1:])


def test_a_transfer_is_resumed_by_the_next_run(tmp_path):
    site = Site({URL: BODY})
    with pytest.raises(FeedError, match=f"Gave up after {ATTEMPTS} attempts"):
        Downloads(tmp_path, transport=httpx.MockTransport(Breaking(site, [1000] * ATTEMPTS)), sleep=lambda s: None).get(URL, 10**7)
    assert site.downloads(tmp_path).get(URL, 10**7).sha256 == hashlib.sha256(BODY).hexdigest()
    assert sent(site.log[-1], "range") == f"bytes={1000 * ATTEMPTS}-"


def test_a_file_that_changed_in_between_starts_again(tmp_path):
    """If-Range: the server sends the whole new file when the validator does not fit any more."""
    site = Site({URL: BODY})

    def swap(request):
        if len(site.log) == 1:
            site.put(URL, BODY[::-1])
        return breaking(request)

    breaking = Breaking(site, [5000])
    downloads = Downloads(tmp_path, transport=httpx.MockTransport(swap), sleep=lambda s: None)
    stored = downloads.get(URL, 10**7)
    assert downloads.path(stored).read_bytes() == BODY[::-1] and stored.last_modified == NEW


def test_a_short_body_is_not_taken_for_a_whole_one(tmp_path):
    def answer(request):
        return httpx.Response(200, headers={"Content-Length": "5000", "ETag": '"x"'}, stream=httpx.ByteStream(b"a" * 100))

    with pytest.raises(FeedError, match="Gave up"):
        Downloads(tmp_path, transport=httpx.MockTransport(answer), sleep=lambda s: None).get(URL, 10**7)
    assert not any(p.suffix == ".xz" for p in tmp_path.iterdir())


@pytest.mark.parametrize("status", [401, 403, 404, 410, 451])
def test_a_refusal_is_final(tmp_path, status):
    site = Site({URL: BODY})
    site.status[URL] = status
    with pytest.raises(FeedError, match=f"HTTP {status}"):
        site.downloads(tmp_path).get(URL, 10**7)
    assert len(site.log) == 1


def test_a_busy_server_is_asked_again_after_the_time_it_names(tmp_path):
    waits, answers = [], [httpx.Response(503, headers={"Retry-After": "7"}), httpx.Response(429), stream(200, {}, b"body")]
    downloads = Downloads(tmp_path, transport=httpx.MockTransport(lambda r: answers.pop(0)), sleep=waits.append)
    assert downloads.get(URL, 100).size == 4 and waits == [7, 30]
    downloads = Downloads(tmp_path / "b", transport=httpx.MockTransport(lambda r: httpx.Response(429, headers={"Retry-After": "86400"})), sleep=waits.append)
    with pytest.raises(FeedError, match="asks to wait 86400 s"):
        downloads.get(URL, 100)
    assert waits == [7, 30]


def test_size_caps(tmp_path):
    site = Site({URL: BODY})
    with pytest.raises(FeedError, match="1024000 bytes is over the cap of 1000"):
        site.downloads(tmp_path).get(URL, 1000)

    def endless(request):
        class Stream(httpx.SyncByteStream):
            def __iter__(self):
                while True:
                    yield bytes(1000)

        return httpx.Response(200, stream=Stream())

    with pytest.raises(FeedError, match="body is over the cap of 50000"):
        Downloads(tmp_path / "b", transport=httpx.MockTransport(endless), sleep=lambda s: None).get(URL, 50_000)
    assert not any(p.suffix == ".part" for p in (tmp_path / "b").iterdir())
    # A file from an earlier run is held to the cap as well.
    assert site.downloads(tmp_path).get(URL, 10**7)
    with pytest.raises(FeedError, match="over the cap"):
        site.downloads(tmp_path, offline=True).get(URL, 1000)


def test_a_coding_nobody_asked_for_is_refused(tmp_path):
    transport = httpx.MockTransport(lambda r: httpx.Response(200, headers={"Content-Encoding": "br"}, stream=httpx.ByteStream(b"x")))
    with pytest.raises(FeedError, match="was not asked for"):
        Downloads(tmp_path, transport=transport, sleep=lambda s: None).get(URL, 100)


def test_the_digest_of_the_publisher_decides(tmp_path):
    site = Site({URL: BODY})
    good = hashlib.sha256(BODY).hexdigest()
    assert site.downloads(tmp_path).get(URL, 10**7, sha256=good.upper()).sha256 == good
    with pytest.raises(FeedError, match="its publisher states"):
        site.downloads(tmp_path).get(URL, 10**7, sha256="0" * 64)
    assert list(tmp_path.iterdir()) == []  # it is not believed in the next run either


def test_only_feed_hosts_and_https(tmp_path):
    site = Site({})
    for url in ("https://example.org/x", "https://www.tenable.com/x", "https://security-metadata.canonical.com:8443/x"):
        with pytest.raises(FeedError):
            site.downloads(tmp_path).get(url, 100)
    assert site.log == []

    def away(request):
        site.log.append(request)
        return httpx.Response(302, headers={"Location": "https://example.org/elsewhere"})

    with pytest.raises(FeedError, match="redirect to example.org is not a feed host"):
        Downloads(tmp_path, transport=httpx.MockTransport(away), sleep=lambda s: None).get(URL, 100)
    assert len(site.log) == 1


def test_nothing_asks_the_server_that_wants_no_programs(tmp_path):
    """robots.txt of ftp.suse.com closes the whole server. No address of it stands in the code, and a redirect does not lead there."""
    closed = "ftp.suse.com"
    site = Site({})
    with pytest.raises(FeedError, match="is not a feed host"):
        site.downloads(tmp_path).get(f"https://{closed}/pub/projects/security/oval/opensuse.leap.16.0-affected.xml.bz2", 100)
    assert site.log == []
    policy = HostPolicy()
    assert not policy.allows_feed(closed) and policy.advisory_rank(closed, "/pub/projects/security/oval/") is None
    for path in sorted(Path(config.__file__).parent.rglob("*.py")):
        assert f"https://{closed}" not in path.read_text(encoding="utf-8"), path


def test_a_redirect_to_a_feed_host_is_followed(tmp_path):
    site = Site({config.KEV_URL: b"{}"})

    def move(request):
        return httpx.Response(301, headers={"Location": config.KEV_URL}) if str(request.url) == URL else site.answer(request)

    assert Downloads(tmp_path, transport=httpx.MockTransport(move), policy=HostPolicy()).get(URL, 100).url == URL


def test_offline_reads_the_directory_only(tmp_path):
    site = Site({URL: BODY})
    with pytest.raises(FeedError, match="offline mode opens no connection"):
        site.downloads(tmp_path, offline=True).get(URL, 10**7)
    stored = site.downloads(tmp_path).get(URL, 10**7)
    asked = len(site.log)
    assert site.downloads(tmp_path, offline=True).get(URL, 10**7) == stored and len(site.log) == asked


def test_a_strange_note_of_an_earlier_run_does_no_harm(tmp_path):
    site = Site({URL: BODY})
    name = Downloads.file_name(URL)
    (tmp_path / f"{name}.part").write_bytes(b"rubbish")
    for note in ("not json", "[]", json.dumps({"etag": None}), json.dumps({"etag": '"other"', "last_modified": ""})):
        (tmp_path / f"{name}.part.json").write_text(note)
        (tmp_path / name).unlink(missing_ok=True)
        assert site.downloads(tmp_path).get(URL, 10**7).sha256 == hashlib.sha256(BODY).hexdigest()


def test_an_older_edition_is_deleted_and_nothing_else(tmp_path):
    """Red Hat's archive has its day in the name. Half a gigabyte a week would stay on disk."""
    base = config.REDHAT_VEX_BASE_URL + "csaf_vex_2026-12-{}.tar.zst"
    old, new = base.format("13"), base.format("20")
    site = Site({old: b"old", old + ".sha256": b"x", new: b"new", new + ".sha256": b"y", URL: BODY})
    downloads = site.downloads(tmp_path)
    for url in (old, old + ".sha256", new + ".sha256", URL):
        downloads.get(url, 10**7)
    mine = ("csaf_vex_2026-12-13.tar.zst", "notes about csaf_vex_2026-12-13.tar.zst", "zzzzzzzzzzzz-vex-csaf_vex_2026-12-13.tar.zst")
    for name in mine:
        (tmp_path / name).write_text("of the operator")
    current = downloads.get(new, 10**7)
    gone = downloads.drop_older(current, r"csaf_vex_[0-9]{4}-[0-9]{2}-[0-9]{2}\.tar\.zst")
    assert len(gone) == 4 and all("2026-12-13" in name for name in gone)
    assert all((tmp_path / name).exists() for name in mine)
    assert all(site.downloads(tmp_path, offline=True).get(url, 10**7) for url in (new, new + ".sha256", URL))
