"""The change in the source of a program that ended a flaw, as one more page that a reader can quote.

An advisory often says that "some configurations" are open and not which ones. The repair says it: what the new code
refuses, and what its manual and its comments say about that. For the RewriteRule of CVE-2024-38475 no page names the
dangerous form of a line, and the manual in the change does.

Where the address of a change comes from, and nowhere else:

    the record of the flaw, and what Red Hat and OSV refer to
    the notes of Debian's tracker. They name a change by what it did. One that brought the flaw in is no repair
    a page that was read, only for a repository that one of the three has named, or whose own advisory the page is

Git fetches the one commit and its parent, without history, and nothing is checked out, so nothing of it can run. Files
of tests are left out: they can hold what triggers the flaw, and nobody needs that here. The change stays in the work
directory and never gets into this repository.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from html import unescape
from pathlib import Path
from typing import Callable, Iterable

from .fetch import FetchError, FetchResult
from .htmltext import html_to_text, tidy_text
from .util import read_json, rfc3339, sha256_hex, utc_now, write_json

MOST = 3  # different changes that are read for one flaw: a repair, and what was put right afterwards
ASKED = 8  # that are fetched at most, to find out which ones are different
MANY = 3  # repositories. A flaw that more than these had to repair is one of a protocol
LINES_AROUND = 12
MAX_BYTES = 4 * 1024 * 1024  # of one change
MAX_DISK = 300 * 1024 * 1024  # of what git fetches for one. A server that ignores the filter sends whole trees
SECONDS = 120
PAUSE = 1.0  # seconds between two changes
LEFT_OUT = "[... text left out by the pipeline ...]"  # research.OMISSION_MARK, over which no quote may run

KERNEL = "https://github.com/gregkh/linux"  # the mirror of the stable tree
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
_SHA = r"([0-9a-f]{40})"
# How the page of a change is addressed, and from where git can fetch it. Both hosts send one commit without the rest.
# The kernel's own host sends whole trees to git and refuses programs on its pages. Its stable tree has this mirror.
FORMS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(rf"https?://(?:www\.)?github\.com/({_NAME}/{_NAME})/(?:commit|pull/[0-9]+/commits)/{_SHA}(?![0-9a-f])"), "https://github.com/{0}", "https://github.com/{0}/commit/{1}"),
    (re.compile(rf"https?://(gitlab\.com|salsa\.debian\.org)/({_NAME}(?:/{_NAME}){{1,4}}?)(?:/-)?/commit/{_SHA}(?![0-9a-f])"), "https://{0}/{1}", "https://{0}/{1}/-/commit/{2}"),
    (re.compile(rf"https?://git\.kernel\.org/(?:stable/c|linus)/{_SHA}(?![0-9a-f])"), KERNEL, "https://git.kernel.org/stable/c/{0}"),
)
HOSTS = ("github.com", "gitlab.com", "salsa.debian.org")
_NO_REPAIR = re.compile(r"\b(?:introduc\w*|caused|broke\w*|revert\w*|prerequisites?|tests?|testcase|regression test|poc|exploit|reproducer)\b", re.IGNORECASE)
_TEST_FILE = re.compile(r"(?:^|/)(?:tests?|testing|testsuite|t|regress|spec|fuzz\w*|corpus|fixtures?|examples?|poc)/|(?:^|/)(?:test[_-][^/]*|[^/]*[_-](?:test|spec)\.\w+)$", re.IGNORECASE)
_PROSE = re.compile(r"\.(?:xml|html?|md|rst|txt|adoc|pod|texi|[1-9]|[1-9]\.in)$|(?:^|/)(?:CHANGES|NEWS|README|UPGRADING|RELEASE)[^/]*$", re.IGNORECASE)
_MARKUP = re.compile(r"\.(?:xml|html?)$", re.IGNORECASE)


@dataclass(frozen=True)
class Address:
    page: str  # for a person
    repository: str  # for git
    commit: str


def address(url: str) -> Address | None:
    """Where the change behind an address can be fetched, or None when its form is not one of ours."""
    for pattern, repository, page in FORMS:
        if found := pattern.match(url.strip()):
            return Address(page.format(*found.groups()), repository.format(*found.groups()), found.groups()[-1])
    return None


def in_text(text: str) -> list[str]:
    return [found.group(0) for pattern, _, _ in FORMS for found in pattern.finditer(text)]


def of_the_tracker(page: str) -> list[str]:
    """The changes that the notes of Debian's tracker name as a repair, the first repair first and later corrections behind it."""
    notes = re.search(r"<h2>Notes</h2>(.*?)(?:<form|<hr|</body)", page, re.DOTALL | re.IGNORECASE)
    first, later = [], []
    for line in re.split(r"<br\s*/?>|</?p>|</?li>|</?pre>|\n", notes[1]) if notes else []:
        plain = unescape(re.sub(r"<[^>]+>", " ", line))
        found = in_text(unescape(line.replace("<a href=", " ").replace('"', " ")))
        words = re.sub(r"https?://\S+", " ", plain)
        if found and not _NO_REPAIR.search(words):
            (later if re.search(r"regression|follow-?up|need also", words, re.IGNORECASE) else first).append(found[0])
    return list(dict.fromkeys([*first, *later]))


def named(references: Iterable[str], tracker: str, pages: Iterable[tuple[str, str]] = ()) -> list[Address]:
    """The changes that count as the repair of a flaw. references: the addresses of the record and of the feeds. pages: (address, text) of what
    was read. Whoever can write on a page could name a change of his own, so a page is believed only about a repository that is known."""
    known = [a for a in map(address, [*of_the_tracker(tracker), *references]) if a]
    places = {a.repository.lower() for a in known}
    for url, text in pages:
        own = re.match(rf"https://github\.com/({_NAME}/{_NAME})/security/advisories/", url)
        mine = places | ({f"https://github.com/{own[1]}".lower()} if own else set())
        known += [a for a in map(address, in_text(text)) if a and a.repository.lower() in mine]
    if len({a.repository.lower() for a in known}) > MANY:
        # A flaw of a protocol, or of a part that many carry. Of these only the programs count whose settings the engine can read.
        known = [a for a in known if of_a_known_program(a.repository)]
    # A flaw of the kernel has one repair, and its record names it once for every branch. The last one is that of the main line.
    kernel = [a for a in known if a.repository == KERNEL]
    known = [a for a in known if a.repository != KERNEL or a is kernel[-1]]
    return list({a.commit: a for a in reversed(known)}.values())[::-1]


def of_a_known_program(repository: str) -> bool:
    """Whether the name of a repository is that of a program in forge/programs.yaml: apache/httpd, nginx/nginx, apache/tomcat."""
    from .forge import library

    names = {name.lower() for program, entry in library.programs().items() for name in (program, *entry["names"], *(p for some in entry["packages"].values() for p in some))}
    return repository.rsplit("/", 1)[-1].lower().removesuffix("-portable") in names | {"openssh", "php-src", "mongo", "moby"}


# --- fetching one -----------------------------------------------------------------


class Git:
    """Fetches one change with git. It is a public repository, so no account is used, and nothing is asked on the terminal."""

    def __init__(self, cache: Path, *, offline: bool = False) -> None:
        self.cache, self.offline, self.asked = Path(cache) / "repairs", offline, -PAUSE

    def __call__(self, wanted: Address) -> FetchResult:
        kept = self.cache / f"{wanted.commit}.json"
        if not kept.is_file():
            if self.offline:
                raise FetchError("offline", f"{wanted.page}: the change is not in the cache")
            time.sleep(max(0.0, self.asked + PAUSE - time.monotonic()))
            self.asked = time.monotonic()
            write_json(kept, {"repository": wanted.repository, "fetched_at": rfc3339(utc_now()), "change": self._fetch(wanted)})
        found = read_json(kept)
        raw = found["change"].encode("utf-8")
        return FetchResult(wanted.page, wanted.page, 200, "text/x-diff; charset=utf-8", raw, found["fetched_at"], sha256_hex(raw), True)

    def _fetch(self, wanted: Address) -> str:
        self.cache.mkdir(parents=True, exist_ok=True)
        place = Path(tempfile.mkdtemp(prefix="git-", dir=self.cache))
        try:
            self._git(place, wanted, "init", "-q", "--bare", ".")
            self._git(place, wanted, "remote", "add", "origin", wanted.repository)
            self._git(place, wanted, "fetch", "-q", "--depth=2", "--no-tags", "--no-recurse-submodules", "--filter=blob:none", "origin", wanted.commit)
            if sum(path.stat().st_size for path in place.rglob("*") if path.is_file()) > MAX_DISK:
                raise FetchError("too_large", f"{wanted.page}: git sent more than {MAX_DISK >> 20} MB for one change")
            message = self._git(place, wanted, "log", "-1", "--format=%B", wanted.commit)
            change = self._git(place, wanted, "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", f"-U{LINES_AROUND}", f"{wanted.commit}^1", wanted.commit)
            return f"{message.strip()}\n\0{change}"
        finally:
            shutil.rmtree(place, ignore_errors=True)

    @staticmethod
    def _git(place: Path, wanted: Address, *words: str) -> str:
        import os

        argv = ["git", "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", *words]
        try:
            done = subprocess.run(argv, cwd=place, env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CEILING_DIRECTORIES": str(place.parent)}, stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=SECONDS)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FetchError("git", f"{wanted.page}: git {words[0]}: {type(exc).__name__}") from None
        if done.returncode:
            raise FetchError("git", f"{wanted.page}: git {words[0]} says {done.stderr.decode('utf-8', 'replace').strip()[-200:]}")
        if len(done.stdout) > MAX_BYTES:
            raise FetchError("too_large", f"{wanted.page}: the change has more than {MAX_BYTES >> 20} MB")
        return done.stdout.decode("utf-8", "replace")


# --- as a page --------------------------------------------------------------------


def _files(change: str) -> list[tuple[str, list[tuple[str, list[str]]]]]:
    """[(file, [(what stands behind the numbers of a hunk, its lines)])]"""
    out: list[tuple[str, list[tuple[str, list[str]]]]] = []
    for part in re.split(r"(?m)^diff --git ", change)[1:]:
        lines = part.splitlines()
        name = next((line[6:] for line in lines if line.startswith("+++ b/")), None) or next((line[6:] for line in lines if line.startswith("--- a/")), None)
        if name is None:
            continue  # a picture, or a file that only moved
        hunks: list[tuple[str, list[str]]] = []
        for line in lines:
            if found := re.match(r"@@ [^@]* @@ ?(.*)$", line):
                hunks.append((found[1], []))
            elif hunks and line[:1] in ("+", "-", " ", ""):
                hunks[-1][1].append(line)
        out.append((name, hunks))
    return out


def added(change: str) -> set[str]:
    """What is new in a change, without blanks: two branches get one repair, and it is read once."""
    lines = ("".join(line[1:].split()) for name, hunks in _files(change) if not _TEST_FILE.search(name) for _, some in hunks for line in some if line.startswith("+"))
    return {line for line in lines if len(line) > 4}


def text(found: FetchResult) -> str:
    """One change as a page: its message, then what its manuals say now, then its code with the lines before and after."""
    message, _, change = found.body.decode("utf-8", "replace").partition("\0")
    prose, code, tests = [], [], []
    for name, hunks in _files(change):
        if _TEST_FILE.search(name):
            tests.append(name)
        elif _PROSE.search(name):
            # A sentence that was added can be quoted as it reads now, without signs in front of its lines.
            now = ["\n".join(line[1:] for line in lines if line[:1] in ("+", " ", "")) for _, lines in hunks if any(line.startswith("+") for line in lines)]
            if now:
                prose.append(f"Text of {name} after the change:\n\n" + f"\n\n{LEFT_OUT}\n\n".join(html_to_text(part) if _MARKUP.search(name) else tidy_text(part) for part in now))
        else:
            code.append((sum(line[:1] in "+-" for _, lines in hunks for line in lines if line), f"Code of {name}, - before, + after:\n\n"
                         + f"\n\n{LEFT_OUT}\n\n".join(tidy_text(f"{where}\n" + "\n".join(lines) if where else "\n".join(lines)) for where, lines in hunks)))
    parts = [f"Change {found.url.rsplit('/', 1)[-1]}\n\nMessage of the change:\n\n{_message(message)}", *prose, *(part for _, part in sorted(code, key=lambda pair: -pair[0]))]
    return "\n\n".join(parts) + (f"\n\n{len(tests)} files of tests are not shown." if tests else "")


def _message(message: str) -> str:
    """Without the names of people."""
    return tidy_text("\n".join(line for line in message.splitlines() if not re.match(r"\s*(?:[A-Z][\w-]+-by|CC|Cc|Reported|Submitted by|Reviewed by|git-svn-id|From|Author)\b.*[:@]", line)))


def gather(addresses: list[Address], fetch: Callable[[Address], FetchResult]) -> tuple[list[FetchResult], list[tuple[Address, FetchError]]]:
    """(the different changes, in the order of their addresses, those that nobody could fetch)"""
    kept: list[tuple[FetchResult, set[str]]] = []
    failed = []
    for wanted in addresses[:ASKED]:
        if len(kept) >= MOST:
            break
        try:
            found = fetch(wanted)
        except FetchError as exc:
            failed.append((wanted, exc))
            continue
        new = added(found.body.decode("utf-8", "replace").partition("\0")[2])
        if len(new) < 3 and kept or not new or any(len(new & old) * 5 >= 4 * min(len(new), len(old)) for _, old in kept if old):
            continue  # tests and removals, a line or two beside a repair that is there, or the same one for another branch
        kept.append((found, new))
    return [found for found, _ in kept], failed


__all__ = ["Address", "Git", "HOSTS", "address", "gather", "named", "of_the_tracker", "text"]
