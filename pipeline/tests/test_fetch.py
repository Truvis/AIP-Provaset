"""The HTTP fetcher: host policy, redirects, size caps and the on-disk cache. No real network."""

from __future__ import annotations

import gzip
import tracemalloc
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from provaforge.config import HostPolicy, host_is_denied
from provaforge.fetch import PURPOSE_ADVISORY, PURPOSE_FEED, FetchError, FetchResult, HttpFetcher, check_url, normalise_url
from provaforge.util import sha256_hex

FEED = "https://api.osv.dev/v1/vulns/UBUNTU-CVE-2024-6387"


def make(handler, tmp_path=None, **kwargs):
    calls = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        answer = handler(request)
        # As from a network: the body has not been read or decoded yet.
        return httpx.Response(answer.status_code, headers=answer.headers, stream=answer.stream)

    fetcher = HttpFetcher(
        HostPolicy(), tmp_path / "cache" if tmp_path else None, transport=httpx.MockTransport(wrapped), **kwargs
    )
    return fetcher, calls


def test_clean_room_hosts_are_denied():
    for host in ("tenable.com", "www.tenable.com", "plugins.nessus.org", "blog.qualys.com", "www.rapid7.com",
                 "attackerkb.com", "community.greenbone.net", "www.openvas.org", "QUALYS.COM."):
        assert host_is_denied(host), host
    for host in ("ubuntu.com", "nottenable.com", "tenable.com.example.org"):
        assert not host_is_denied(host), host


@pytest.mark.parametrize(
    "url, purpose, kind",
    [
        ("https://www.tenable.com/cve/CVE-2024-6387", PURPOSE_ADVISORY, "denied_host"),
        ("https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt", PURPOSE_FEED, "denied_host"),
        ("https://example.org/feed.json", PURPOSE_FEED, "host_not_allowed"),
        ("https://ubuntu.com/pricing", PURPOSE_ADVISORY, "host_not_allowed"),
        ("https://github.com/acme/app/commit/abc", PURPOSE_ADVISORY, "host_not_allowed"),
        ("http://ubuntu.com/security/notices/USN-1-1", PURPOSE_ADVISORY, "scheme"),
        ("file:///etc/passwd", PURPOSE_FEED, "scheme"),
        ("https://user:pw@ubuntu.com/security/notices/USN-1-1", PURPOSE_ADVISORY, "userinfo"),
        ("https://ubuntu.com:8443/security/notices/USN-1-1", PURPOSE_ADVISORY, "port"),
        ("https://api.osv.dev/v1/vulns/X", "other", "purpose"),
    ],
)
def test_check_url_refuses(url, purpose, kind):
    with pytest.raises(FetchError) as caught:
        check_url(url, HostPolicy(), purpose)
    assert caught.value.kind == kind


def test_check_url_allows_feeds_and_allowlisted_advisories():
    policy = HostPolicy(extra_advisory_hosts=("advisories.example.org",))
    check_url(FEED, policy, PURPOSE_FEED)
    check_url("https://ubuntu.com/security/notices/USN-6859-1", policy, PURPOSE_ADVISORY)
    check_url("https://advisories.example.org/anything", policy, PURPOSE_ADVISORY)
    assert normalise_url(" http://mailman.nginx.org/x ") == "https://mailman.nginx.org/x"


def test_a_refused_url_is_never_requested(tmp_path):
    fetcher, calls = make(lambda request: httpx.Response(200, content=b"{}"), tmp_path)
    with pytest.raises(FetchError):
        fetcher.get("https://www.tenable.com/x", max_bytes=100, purpose=PURPOSE_ADVISORY)
    assert calls == []


def test_get_returns_body_hash_and_time(tmp_path):
    clock = lambda: datetime(2026, 12, 25, 8, 0, 0, tzinfo=timezone.utc)  # noqa: E731
    fetcher, calls = make(
        lambda request: httpx.Response(200, content=b'{"id": 1}', headers={"content-type": "application/json"}),
        tmp_path, clock=clock,
    )
    result = fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    assert result.body == b'{"id": 1}' and result.sha256 == sha256_hex(b'{"id": 1}')
    assert result.fetched_at == "2026-12-25T08:00:00Z" and result.content_type == "application/json"
    assert not result.from_cache and calls == [FEED]


def test_cache_serves_within_ttl_then_refetches(tmp_path):
    now = [datetime(2026, 12, 25, 8, 0, 0, tzinfo=timezone.utc)]
    fetcher, calls = make(lambda request: httpx.Response(200, content=b"body"), tmp_path, ttl_seconds=3600, clock=lambda: now[0])
    first = fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    second = fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    assert second.from_cache and second.body == first.body and second.fetched_at == first.fetched_at
    assert len(calls) == 1
    now[0] += timedelta(hours=2)
    third = fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    assert not third.from_cache and len(calls) == 2


def test_cache_entry_that_was_tampered_with_is_not_used(tmp_path):
    fetcher, calls = make(lambda request: httpx.Response(200, content=b"body"), tmp_path)
    fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    body_file = next((tmp_path / "cache").glob("*.body"))
    body_file.write_bytes(b"changed")
    again = fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    assert not again.from_cache and again.body == b"body" and len(calls) == 2


def test_refresh_ignores_the_cache(tmp_path):
    fetcher, calls = make(lambda request: httpx.Response(200, content=b"body"), tmp_path)
    fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    fresh, more = make(lambda request: httpx.Response(200, content=b"new"), tmp_path, refresh=True)
    assert fresh.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED).body == b"new" and len(more) == 1


def test_body_over_the_cap_is_refused_without_partial_data(tmp_path):
    fetcher, _ = make(lambda request: httpx.Response(200, content=b"x" * 5000), tmp_path)
    with pytest.raises(FetchError) as caught:
        fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    assert caught.value.kind == "too_large"
    assert list((tmp_path / "cache").glob("*")) == [] if (tmp_path / "cache").exists() else True


def test_http_errors_carry_the_status(tmp_path):
    fetcher, _ = make(lambda request: httpx.Response(404), tmp_path)
    with pytest.raises(FetchError) as caught:
        fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    assert caught.value.kind == "http_status" and caught.value.status == 404

    def broken(request):
        raise httpx.ConnectError("no route")

    fetcher, _ = make(broken, tmp_path)
    with pytest.raises(FetchError) as caught:
        fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
    assert caught.value.kind == "network"


def test_redirect_to_an_allowlisted_host_is_followed(tmp_path):
    def handler(request):
        if request.url.host == "www.openssh.com":
            return httpx.Response(302, headers={"location": "https://www.openssh.org/txt/release-9.8"})
        return httpx.Response(200, content=b"release notes", headers={"content-type": "text/plain"})

    fetcher, calls = make(handler, tmp_path)
    result = fetcher.get("https://www.openssh.com/txt/release-9.8", max_bytes=1000, purpose=PURPOSE_ADVISORY)
    assert result.url == "https://www.openssh.com/txt/release-9.8"
    assert result.final_url == "https://www.openssh.org/txt/release-9.8" and result.body == b"release notes"
    assert len(calls) == 2


@pytest.mark.parametrize("target, kind", [
    ("https://evil.example.org/x", "redirect_host"),
    ("https://www.rapid7.com/x", "denied_host"),
    ("http://127.0.0.1:8080/latest/meta-data", "port"),
    ("https://169.254.169.254/latest/meta-data", "redirect_host"),
])
def test_redirect_off_the_allowlist_is_refused(tmp_path, target, kind):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(301, headers={"location": target})

    fetcher, _ = make(handler, tmp_path)
    with pytest.raises(FetchError) as caught:
        fetcher.get("https://ubuntu.com/security/notices/USN-1-1", max_bytes=1000, purpose=PURPOSE_ADVISORY)
    assert caught.value.kind == kind
    assert seen == ["https://ubuntu.com/security/notices/USN-1-1"]


def test_redirect_loops_end(tmp_path):
    fetcher, calls = make(
        lambda request: httpx.Response(302, headers={"location": str(request.url)}), tmp_path
    )
    with pytest.raises(FetchError) as caught:
        fetcher.get("https://ubuntu.com/security/notices/USN-1-1", max_bytes=1000, purpose=PURPOSE_ADVISORY)
    assert caught.value.kind == "redirect" and len(calls) == 6


def test_offline_serves_the_cache_at_any_age_and_never_connects(tmp_path):
    then = datetime(2026, 1, 1, tzinfo=timezone.utc)
    online, calls = make(lambda request: httpx.Response(200, content=b"{}"), tmp_path, clock=lambda: then)
    online.get(FEED, max_bytes=100, purpose=PURPOSE_FEED)
    offline, offline_calls = make(
        lambda request: httpx.Response(200, content=b"new"), tmp_path, offline=True, clock=lambda: then + timedelta(days=400)
    )
    result = offline.get(FEED, max_bytes=100, purpose=PURPOSE_FEED)
    assert result.from_cache and result.body == b"{}" and result.fetched_at == "2026-01-01T00:00:00Z"
    with pytest.raises(FetchError) as caught:
        offline.get(FEED + "0", max_bytes=100, purpose=PURPOSE_FEED)
    assert caught.value.kind == "offline"
    with pytest.raises(FetchError) as caught:
        offline.get("https://www.tenable.com/x", max_bytes=100, purpose=PURPOSE_ADVISORY)
    assert caught.value.kind == "denied_host"  # the host policy still comes first
    assert offline_calls == [] and len(calls) == 1
    with pytest.raises(ValueError):
        HttpFetcher(HostPolicy(), tmp_path, offline=True, refresh=True)


# --- what the policy judges is what is requested ------------------------------------------------


LISTS = "https://lists.debian.org/debian-lts-announce/2023/10/msg00020.html"


@pytest.mark.parametrize("path", [
    "debian-lts-announce/../debian-user/2024/01/msg1.html", "debian-lts-announce/./x", "debian-lts-announce/%2e%2e/debian-user/x",
    "debian-lts-announce/%2E./debian-user/x", "debian-lts-announce/..%2fdebian-user/x", "debian-lts-announce/%252e%252e/debian-user/x",
    "debian-lts-announce/..\\debian-user/x",
])
def test_a_path_that_climbs_out_of_a_rule_is_refused(tmp_path, path):
    """The HTTP client resolves dot segments after the check, so the rule has to see through them."""
    fetcher, calls = make(lambda request: httpx.Response(200, content=b"x"), tmp_path)
    check_url(LISTS, HostPolicy(), PURPOSE_ADVISORY)
    with pytest.raises(FetchError) as caught:
        fetcher.get(f"https://lists.debian.org/{path}", max_bytes=1000, purpose=PURPOSE_ADVISORY)
    assert caught.value.kind == "url" and calls == []


@pytest.mark.parametrize("target, kind", [
    ("https://lists.debian.org/debian-user/2024/01/msg00001.html", "redirect_host"),
    ("https://ubuntu.com/pricing", "redirect_host"),
    ("https://github.com/acme/app/raw/main/file", "redirect_host"),
    ("/debian-lts-announce/../debian-user/x", "redirect_host"),
])
def test_a_redirect_has_to_match_a_path_rule_too(tmp_path, target, kind):
    fetcher, calls = make(lambda request: httpx.Response(302, headers={"location": target}), tmp_path)
    with pytest.raises(FetchError) as caught:
        fetcher.get(LISTS, max_bytes=1000, purpose=PURPOSE_ADVISORY)
    assert caught.value.kind == kind and calls == [LISTS]


def test_a_cached_redirect_is_judged_by_the_policy_of_today(tmp_path):
    def handler(request):
        if request.url.host == "ubuntu.com":
            return httpx.Response(302, headers={"location": "https://advisories.example.org/x"})
        return httpx.Response(200, content=b"text", headers={"content-type": "text/plain"})

    url = "https://ubuntu.com/security/notices/USN-1-1"
    now = datetime(2026, 12, 25, 1, tzinfo=timezone.utc)  # an hour after the page was fetched, so the cache still holds it
    wide = HttpFetcher(HostPolicy(extra_advisory_hosts=("advisories.example.org",)), tmp_path / "cache", transport=httpx.MockTransport(handler), clock=lambda: now)
    # The transport of this test returns read responses; only the cache matters here.
    wide._to_cache(FetchResult(url=url, final_url="https://advisories.example.org/x", status=200, content_type="text/plain", body=b"text",
                               fetched_at="2026-12-25T00:00:00Z", sha256=sha256_hex(b"text")))
    assert wide.get(url, max_bytes=100, purpose=PURPOSE_ADVISORY).final_url == "https://advisories.example.org/x"
    narrow = HttpFetcher(HostPolicy(), tmp_path / "cache", offline=True)
    with pytest.raises(FetchError) as caught:
        narrow.get(url, max_bytes=100, purpose=PURPOSE_ADVISORY)
    assert caught.value.kind == "redirect_host"


@pytest.mark.parametrize("url", [
    "https://[broken/", "https://ubuntu.com:99999/security/notices/USN-1-1", "https://ubuntu.com:abc/x", "https://\u2100.example/x",
    "https://ubuntu.com/security/notices/USN-1-1\x00", "https://" + "a" * 70 + ".example/x", "https://xn--\u00e4.example/",
])
def test_an_unusable_url_is_a_fetch_error(tmp_path, url):
    fetcher, calls = make(lambda request: httpx.Response(200, content=b"x"), tmp_path)
    with pytest.raises(FetchError):
        fetcher.get(url, max_bytes=1000, purpose=PURPOSE_ADVISORY)
    assert calls == []


@pytest.mark.parametrize("location", ["https://[broken/", "https://ubuntu.com:99999/", "https://\u2100.example/".encode().decode("latin-1")])
def test_an_unusable_redirect_is_a_fetch_error(tmp_path, location):
    fetcher, _ = make(lambda request: httpx.Response(302, headers={"location": location.encode("latin-1", "replace")}), tmp_path)
    with pytest.raises(FetchError):
        fetcher.get("https://ubuntu.com/security/notices/USN-1-1", max_bytes=1000, purpose=PURPOSE_ADVISORY)


# --- compressed bodies ----------------------------------------------------------------------------


def coded(body, coding):
    return lambda request: httpx.Response(200, stream=httpx.ByteStream(body), headers={"content-encoding": coding})


def test_gzip_is_decoded_and_hashed_after_decoding(tmp_path):
    plain = b'{"a": 1}' * 100
    for body in (gzip.compress(plain), gzip.compress(plain[:300]) + gzip.compress(plain[300:])):
        fetcher, _ = make(coded(body, "gzip"))
        result = fetcher.get(FEED, max_bytes=1000, purpose=PURPOSE_FEED)
        assert result.body == plain and result.sha256 == sha256_hex(plain)


def test_a_compressed_bomb_stays_within_the_cap():
    """200 MB of zeros in 200 KB. Decoding stops at the cap instead of after the fact."""
    bomb = gzip.compress(b"\0" * 200_000_000, 1)
    assert len(bomb) < 2_000_000
    fetcher, _ = make(coded(bomb, "gzip"))
    tracemalloc.start()
    try:
        with pytest.raises(FetchError) as caught:
            fetcher.get(FEED, max_bytes=2_000_000, purpose=PURPOSE_FEED)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert caught.value.kind == "too_large" and peak < 20_000_000


@pytest.mark.parametrize("body, coding", [
    (gzip.compress(gzip.compress(b"\0" * 1000)), "gzip, gzip"),  # a layer in a layer
    (b"x", "br"), (b"x", "deflate"), (b"x", "zstd"),
    (b"not gzip at all", "gzip"),
    (gzip.compress(b"x" * 1000)[:-9], "gzip"),
])
def test_other_codings_and_damaged_bodies_are_refused(body, coding):
    fetcher, _ = make(coded(body, coding))
    with pytest.raises(FetchError) as caught:
        fetcher.get(FEED, max_bytes=100_000, purpose=PURPOSE_FEED)
    assert caught.value.kind == "encoding"
