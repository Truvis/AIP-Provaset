"""One address: who wrote it, and whether its text may be read (sources.yaml).

A page of the internet is hostile until it is shown to be dull. Everything here is
decided before a reader sees one word: the address, the type, the first bytes, the
size, who wrote it, and signs that it means harm. Nothing is unpacked, decoded,
run or followed.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

import yaml

from ...config import DENIED_HOST_SUFFIXES, HostPolicy, host_is_denied
from ...fetch import PURPOSE_ADVISORY, FetchError, FetchResult, HttpFetcher
from ...htmltext import body_to_text, hidden_text
from ...util import normalize_ws, split_url
from .. import packets
from ..front import pages

RANKS = ("repair", "vendor", "research", "unknown")  # from the most trusted one
DECIDING = ("repair", "vendor")  # only these can say that an answer decides
CODE_HOSTS = ("github.com", "raw.githubusercontent.com", "gitlab.com", "codeberg.org", "gist.github.com", "gist.githubusercontent.com", "api.github.com")

# The first bytes of archives, programs and documents, whatever the server calls them.
MAGIC = ((b"PK\x03\x04", "an archive"), (b"PK\x05\x06", "an archive"), (b"\x1f\x8b", "an archive"), (b"BZh", "an archive"), (b"\xfd7zXZ", "an archive"),
         (b"7z\xbc\xaf", "an archive"), (b"Rar!", "an archive"), (b"\x28\xb5\x2f\xfd", "an archive"), (b"MZ", "a program"), (b"\x7fELF", "a program"),
         (b"\xca\xfe\xba\xbe", "a program"), (b"\xcf\xfa\xed\xfe", "a program"), (b"!<arch>", "an archive"), (b"%PDF", "a PDF"), (b"\xd0\xcf\x11\xe0", "an old Office file"))


@lru_cache(maxsize=1)
def table() -> dict[str, Any]:
    return yaml.safe_load((Path(__file__).resolve().parent / "sources.yaml").read_text(encoding="utf-8"))


class Refused(Exception):
    """A source is not read. The message says why, in our words and never in its own."""


@dataclass
class Source:
    """One text that may be read. It lives in memory and in a temporary folder, and never longer than the reading."""

    url: str
    what: str  # repair, advisory, write-up, checker
    rank: str
    text: str
    sha256: str
    fetched_at: str
    bytes: int
    signs: list[str] = field(default_factory=list)
    hidden_text: list[str] = field(default_factory=list)

    def document(self) -> dict[str, Any]:
        """As the packets and the checks of the front half know a page."""
        return {"id": self.sha256[:8], "url": self.url, "kind": self.rank, "text": self.text, "sha256": self.sha256,
                "fetched_at": self.fetched_at, "hidden_text": self.hidden_text, "total_chars": len(self.text)}


# --- who wrote it -----------------------------------------------------------------


def repository(url: str) -> tuple[str, str, str] | None:
    """(host, owner, name) of an address inside a repository."""
    parts = split_url(url)
    if parts is None:
        return None
    host, path = (parts.hostname or "").lower(), [p for p in unquote(parts.path).split("/") if p]
    if host == "raw.githubusercontent.com":
        host = "github.com"
    if host == "api.github.com" and path[:1] == ["repos"]:
        host, path = "github.com", path[1:]
    if host in CODE_HOSTS and len(path) >= 2:
        return host, path[0], path[1].removesuffix(".git")
    return None


def _starts(url: str, entries: list[str]) -> bool:
    parts = split_url(url)
    here = f"{(parts.hostname or '').lower()}{parts.path}" if parts else ""
    return any(here == e or here.startswith(e if e.endswith("/") else e + "/") for e in entries)


def _inside(url: str) -> list[str]:
    """The parts of an address behind owner and name of its repository."""
    parts = split_url(url)
    path = [p for p in unquote(parts.path).split("/") if p] if parts else []
    return path[3:] if path[:1] == ["repos"] else path[2:]


NUMBER = re.compile(r"[0-9a-f]{7,64}")
SPEAKS = "speaks to a program that reads it"
BY_NUMBER = "nobody has shown that this change was taken over by the project"


def _of_project(url: str) -> str:
    """The rank of an address in the repository of a project. Everybody can write there: issues, pull requests, comments,
    and commits of a copy, which GitHub shows under the address of the original. Only what stands under the name of a
    branch or a tag, the first page, releases and advisories are the project's own."""
    raw = (split_url(url).hostname or "").lower() == "raw.githubusercontent.com"  # type: ignore[union-attr]
    path = _inside(url)
    if raw:
        named = bool(path) and not NUMBER.fullmatch(path[0]) and (path[0] != "refs" or path[1:2] in (["heads"], ["tags"]))
        return "repair" if named else "unknown"
    if not path or path[0] == "releases" or path[:2] == ["security", "advisories"]:
        return "vendor"
    if path[0] in ("blob", "raw", "tree", "blame") and len(path) > 1:
        return "unknown" if NUMBER.fullmatch(path[1]) or path[1] == "refs" and path[2:3] not in (["heads"], ["tags"]) else "vendor"
    return "unknown"


def rank_of(url: str) -> str:
    """The rank of an address. The words of a page never raise it."""
    known, place, parts = table(), repository(url), split_url(url)
    if place:
        host, owner, name = place
        if f"{host}/{owner}/{name}".lower() in {p.lower() for p in known["projects"]}:
            return _of_project(url)
        return "research" if host == "github.com" and owner.lower() in {o.lower() for o in known["research_owners"]} else "unknown"
    here = f"{(parts.hostname or '').lower()}{unquote(parts.path)}" if parts else ""
    if _starts(url, known["vendors"]):
        return next((e["rank"] for e in known["strangers"] if re.search(e["pattern"], here)), "vendor")
    return "research" if _starts(url, known["research"]) else "unknown"


def change_of(url: str) -> tuple[str, str, str] | None:
    """(owner/name, commit or pull, number) when an address names a change in the repository of a project by its number."""
    place, path = repository(url), _inside(url)
    if place is None or f"{'/'.join(place)}".lower() not in {p.lower() for p in table()["projects"]}:
        return None
    if (split_url(url).hostname or "").lower() == "raw.githubusercontent.com":  # type: ignore[union-attr]
        path = ["commit", *path]
    number = path[1].removesuffix(".patch").removesuffix(".diff") if len(path) > 1 else ""
    if path[:1] == ["commit"] and NUMBER.fullmatch(number) or path[:1] == ["pull"] and number.isdigit():
        return f"{place[1]}/{place[2]}", path[0], number
    return None


MOST_BRANCHES = 8


def taken_over(change: tuple[str, str, str], get: Any) -> bool:
    """Whether the project has this change: the commit is part of its main branch or of one for a release, or the pull request was merged. No answer means no."""
    where, kind, number = change

    def ask(what: str) -> Any:
        try:
            return json.loads(get.get(f"https://api.github.com/repos/{where}/{what}", max_bytes=table()["max_bytes"]["page"], purpose=PURPOSE_ADVISORY).body.decode("utf-8", errors="replace"))
        except (FetchError, ValueError, RecursionError):
            return None

    def inside(branch: str) -> bool:
        found = ask(f"compare/{quote(branch, safe='')}...{number}?per_page=1")
        return isinstance(found, dict) and found.get("status") in ("behind", "identical")

    if kind == "pull":
        found = ask(f"pulls/{number}")
        return isinstance(found, dict) and found.get("merged") is True
    if inside("HEAD"):
        return True
    listed = ask("branches?per_page=100")
    names = [b["name"] for b in listed if isinstance(b, dict) and isinstance(b.get("name"), str) and re.search(r"[0-9]", b["name"])] if isinstance(listed, list) else []
    return any(inside(name) for name in sorted(names, reverse=True)[:MOST_BRANCHES])


def named_by_the_maker(change: tuple[str, str, str], texts: list[str]) -> bool:
    """Whether a page of the maker names the commit, with at least eight characters of its number (Tomcat writes eight) and none that is another one."""
    if change[1] != "commit" or len(change[2]) < 8:
        return False
    return any(said[:len(change[2])] == change[2][:len(said)] for text in texts for said in re.findall(r"\b[0-9a-f]{8,64}\b", text))


def never(url: str) -> str | None:
    """Why an address is not even asked: the clean room, or a name that no text has."""
    known, parts, place = table(), split_url(url), repository(url)
    if parts is None or parts.scheme != "https" or not parts.hostname:
        return "it is no address that can be fetched"
    if host_is_denied(parts.hostname):
        return "another maker of scanners wrote it"
    path, whole = (unquote(unquote(t)).lower() for t in (parts.path, f"{parts.path}?{parts.query}#{parts.fragment}"))
    if place and place[1].lower() in known["never_owners"] or set(re.split(r"[/?&=:#]+", whole)) & {*known["never_owners"]} or any(host in whole for host in DENIED_HOST_SUFFIXES):
        return "another maker of scanners wrote it"
    for pattern in known["never_paths"]:
        if re.search(pattern, path, re.IGNORECASE):
            return "another maker of scanners wrote it"
    if re.search(known["never_names"], path, re.IGNORECASE) or re.search(r"/(?:releases/download|archive|zipball|tarball)/", path):
        return "it is a file to unpack or to run, and no text"
    return None


# --- the way to it ----------------------------------------------------------------


class OpenPolicy(HostPolicy):
    """Any public host, but for the clean room and for addresses inside of a network."""

    def advisory_rank(self, host: str, path: str) -> int | None:
        host = host.lower().rstrip(".")
        if host_is_denied(host) or not _public(host):
            return None
        return 0 if never(f"https://{host}{path}") is None else None

    def allows_feed(self, host: str) -> bool:
        return False


def _public(host: str) -> bool:
    """A name with a dot that is not one of a private network. A redirect must not lead the engine to a machine of ours."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False  # no page has a bare address
    except ValueError:
        pass
    # 127.1 and 0x7f.1 are addresses too, and a proxy would ask them.
    if "." not in host or not re.search(r"[a-z]", host.rsplit(".", 1)[-1]) or host.rsplit(".", 1)[-1].startswith("0x") or host.endswith((".local", ".internal", ".lan", ".home", ".corp", ".intranet", ".localhost", ".test", ".invalid", ".onion")):
        return False
    if any(os.environ.get(name) for name in ("HTTPS_PROXY", "https_proxy")):
        return True  # the proxy resolves the name
    try:
        found = {entry[4][0] for entry in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError:
        return True  # the fetch says what is wrong
    return all(ipaddress.ip_address(address.split("%")[0]).is_global for address in found)


def fetcher(transport: Any = None) -> HttpFetcher:
    """Without a cache: a page is never kept."""
    return HttpFetcher(OpenPolicy(advisory_rules=(), feed_hosts=()), cache_dir=None, transport=transport)


def take(url: str, what: str, get: Any) -> Source:
    """The text of one address, or Refused."""
    why = never(url)
    if why:
        raise Refused(why)
    limits = table()["max_bytes"]
    try:
        got: FetchResult = get.get(url, max_bytes=limits["repository" if repository(url) else "page"], purpose=PURPOSE_ADVISORY)
    except FetchError as exc:
        raise Refused({"too_large": "it is larger than a text of this kind is", "encoding": "its coding was not asked for"}.get(exc.kind, f"it could not be fetched ({exc.kind}{f' {exc.status}' if exc.status else ''})")) from exc
    why = never(got.final_url)
    if why:
        raise Refused(why)
    change = change_of(got.final_url)
    return look(got, what, confirmed=change is not None and taken_over(change, get))


def look(got: FetchResult, what: str, *, confirmed: bool = False) -> Source:
    """Decides about a body. Nothing of it is decoded further than to text. confirmed: the project has taken this change over."""
    known = table()
    kind = got.content_type.split(";")[0].strip().lower()
    for start, name in MAGIC:
        if got.body.startswith(start):
            raise Refused(f"it is {name}, whatever its type says")
    if kind and kind not in known["types"]:
        raise Refused("its type is no text")
    sample = got.body[:65536]
    if b"\x00" in got.body or sample and sum(b < 9 or 13 < b < 32 for b in sample) * 100 > len(sample):
        raise Refused("it is binary, whatever its type says")
    raw = got.body.decode("utf-8", errors="replace")
    for entry in known["never_text"]:
        if re.search(entry["pattern"], raw, re.IGNORECASE | re.MULTILINE):
            raise Refused(f"{entry['who']} wrote it, and that is not read")
    rank = "repair" if confirmed else rank_of(got.final_url)
    text = body_to_text(got.body, got.content_type)
    signs = sorted({entry["why"] for entry in known["hostile"] if re.search(entry["pattern"], text if entry.get("where") == "text" else raw, re.IGNORECASE | re.MULTILINE)})
    if pages.orders(text) and SPEAKS not in signs:
        signs.append(SPEAKS)
    if packets.hidden_characters([{"text": text}]):
        signs.append("has characters that nobody sees")
    unseen = hidden_text(got.body, got.content_type)
    if not normalize_ws(text):
        raise Refused("it has no text")
    if rank == "unknown" and [s for s in signs if s != "has characters that nobody sees"]:
        raise Refused("it shows signs of a trap: " + ", ".join(signs))
    if rank == "unknown" and change_of(got.final_url):
        signs.append(BY_NUMBER)
    return Source(got.final_url, what, rank, text, got.sha256, got.fetched_at, len(got.body), signs, unseen)


__all__ = ["DECIDING", "DENIED_HOST_SUFFIXES", "RANKS", "OpenPolicy", "Refused", "Source", "change_of", "fetcher", "look", "never", "rank_of", "repository", "table", "take", "taken_over"]
