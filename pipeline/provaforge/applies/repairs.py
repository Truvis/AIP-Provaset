"""Where the repair of a flaw can be read: in a patch of a distribution, in a commit that a list names, or in a commit of the
makers that says the same as the flaw does.

The first two are known to be the repair, because somebody wrote the number of the flaw beside it. The third is a guess of this
program from the words, and a reader is told so. Nothing that is fetched is run. Of git only the objects are used: no file of a
foreign repository comes to the disk as a file.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ..util import PipelineError, info
from .pages import Page
from .sources import Tree, changes, is_code, outside

GIVEN, SAID, GUESSED = "patch", "commit", "guess"
# Sites that answer git itself, without a login.
HOSTS = ("github.com", "gitlab.com", "gitlab.freedesktop.org", "gitlab.gnome.org", "gitlab.isc.org", "git.savannah.gnu.org", "sourceware.org", "git.openssl.org", "git.samba.org", "git.launchpad.net", "codeberg.org", "git.libssh.org", "git.infradead.org", "git.kernel.org", "gitlab.archlinux.org", "git.busybox.net", "thekelleys.org.uk", "code.videolan.org")
_COMMIT = re.compile(r"https://(" + "|".join(map(re.escape, HOSTS)) + r")/((?:[\w.+~-]+/)+?)(?:-/)?commit/([0-9a-f]{7,40})\b")
_CGIT = re.compile(r"https://(git\.[\w.-]+|sourceware\.org)/(?:cgit/|git/\?p=)?((?:[\w.+~-]+/)*[\w.+~-]+(?:\.git)?)/?(?:commit/)?[?;&](?:[a-z]=[\w./-]+[;&])*(?:id|h)=([0-9a-f]{7,40})\b")
_REPOSITORY = re.compile(r"https?://((?:" + "|".join(map(re.escape, HOSTS)) + r")(?:/(?!(?:-|tree|tags|releases|issues|archive|blob|raw|wiki)\b)[\w.+~-]+){1,4})")
_PULL = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/pull/(\d+)\b")
_WORD = re.compile(r"[a-z_][a-z0-9_]{2,}")
_NUMBER_ONLY = re.compile(r"(?:^|/)(?:version|_version|config|configure|setup|package)\.\w+$")  # files that change with every release
_COMMON = frozenset("the and for with that this from when not are was can could may which into has have its via use used using before through allows attacker attackers issue flaw vulnerability found fix fixes fixed add adds make check checks code file files function value data version versions server client user users remote local arbitrary service denial crafted".split())
MAX_DIFF = 400_000
# How like a flaw a commit has to be to be shown as a guess, and how close behind it a second one is shown too. Chosen with 14
# flaws of rsyslog: by its title the first guess fits 11 of them, and one of the two 13. Nobody has confirmed these.
LIKE, CLOSE = 0.15, 0.8
# Repositories with so many files that even their directories are hundreds of MB. Of them only the words of each commit are fetched.
LARGE = re.compile(r"/(?:server|php-src|glibc|glibc\.git|gcc|llvm-project|samba|systemd|qemu|linux|mysql-server|cpython|moby|snapd|perl5|nss|squid|sqlite|containerd|openssl|bind9)$")
MOST_RANGE = 1500  # commits of a release. With more of them it says nothing


@dataclass(frozen=True)
class Repair:
    """What changes the code of a flaw."""

    how: str  # GIVEN, SAID, GUESSED
    where: str  # for people: the patch of a package, or the address of the commit
    diff: str


def of_patches(cve: str, trees: Iterable[Tree]) -> list[Repair]:
    """The patches of the distributions that name the flaw, those of one package together. Every version is asked: where one system
    has the repair already, another one waits for the same."""
    out = []
    number = re.compile(rf"CVE[-_ ]{re.escape(cve)}(?![0-9])", re.I)
    for tree in trees:
        mine = []
        for name, text in tree.patches.items():
            head = re.split(r"^(?:--- |diff --git |Index: )", text, maxsplit=1, flags=re.M)[0]
            if number.search(name) or number.search(head) and len(set(re.findall(r"CVE-\d{4}-\d{4,}", head))) < 4:
                mine.append((name, text))
        if mine:
            out.append(Repair(GIVEN, f"{', '.join(name for name, _ in mine)} of {tree.package} {tree.version}", "\n".join(text[-MAX_DIFF:] if len(text) > MAX_DIFF else text for _, text in mine)))
    return out


def commits_of(page: Page) -> list[tuple[str, str]]:
    """(repository, commit) that the lists name for a flaw. "Introduced by" is no repair."""
    wrong = {address for note in page.notes if re.search(r"introduced|regression|caused", note, re.I) and not re.search(r"fix", note, re.I) for address in re.findall(r"https?://\S+", note)}
    out = []
    for address in page.addresses:
        if address in wrong:
            continue
        if found := _COMMIT.match(address):
            out.append((f"https://{found[1]}/{found[2].rstrip('/')}", found[3]))
        elif found := _CGIT.match(address):
            name = re.sub(r"^(?:cgit|git)/|/(?:commit|patch|diff)(?:/.*)?$", "", found[2])
            savannah = found[1] in ("sourceware.org", "git.savannah.gnu.org", "git.savannah.nongnu.org")
            out.append((f"https://{found[1].replace('nongnu', 'gnu')}/{'git/' if savannah else ''}{name}", found[3]))
    return list(dict.fromkeys(out))


def home(tree: Tree, listed: dict[str, str]) -> str:
    """The repository of the makers, from a list of ours, and else as the package names it. "" when it names none that answers git."""
    if tree.package in listed:
        return listed[tree.package]
    for name in ("debian/upstream/metadata", "debian/watch", "debian/control", "debian/copyright"):
        text = tree.text(name) or ""
        if found := _REPOSITORY.search(text if name != "debian/upstream/metadata" else "\n".join(re.findall(r"^Repository:.*$", text, re.M)) or text):
            parts = found[1].split("/")
            where = "https://" + "/".join(parts[:3] if parts[0] == "github.com" else parts)
            return where.removesuffix(".git") if parts[0] == "github.com" or parts[0].startswith("gitlab.") else where
    return ""


class Repository:
    """A repository of the makers: every commit with its words, and single commits when they are asked for."""

    def __init__(self, work: Path, url: str, program: str = "") -> None:
        """program: two runs beside each other can need the same repository, and each deletes its own."""
        self.url = url
        self.filter = "tree:0" if LARGE.search(url) else "blob:none"
        self.diffs = work / "upstream" / "diffs"  # they never change, and every run can use them
        self.place = work / "upstream" / (program or "one") / (re.sub(r"[^A-Za-z0-9.-]+", "-", url.removeprefix("https://")) + ".git")
        self._logs: dict[str, list[tuple[str, str, Counter[str]]]] = {}
        self._rare: dict[str, dict[str, float]] = {}

    def _git(self, *args: str, seconds: int = 600) -> bytes:
        done = subprocess.run(["git", "-C", str(self.place), "-c", "core.hooksPath=/dev/null", *args], capture_output=True, check=False, timeout=seconds, env=_environment())
        if done.returncode:
            raise PipelineError(f"{self.url}: git {args[0]}: {done.stderr.decode('utf-8', 'replace').strip()[-200:]}")
        return done.stdout

    def fetch(self) -> None:
        """Commits without one file. git asks for the rest of the commits that are looked at."""
        whole = self.place / "provaset-whole"
        if not whole.is_file():
            shutil.rmtree(self.place, ignore_errors=True)  # a few commits that diff() has asked for
            self.place.parent.mkdir(parents=True, exist_ok=True)
            done = subprocess.run(["git", "clone", "-q", "--bare", f"--filter={self.filter}", self.url, str(self.place)], capture_output=True, check=False, timeout=900, env=_environment())
            if done.returncode:
                raise PipelineError(f"{self.url}: {done.stderr.decode('utf-8', 'replace').strip()[-200:]}")
            whole.touch()

    def diff(self, commit: str) -> str:
        """The change of one commit, for code alone."""
        kept = self.diffs / f"{self.place.stem}-{commit}.diff"
        if not kept.is_file():
            if not self.place.is_dir():  # one commit with the one before it, and nothing else of the history
                self.place.mkdir(parents=True)
                self._git("init", "-q", "--bare")
                self._git("config", "remote.origin.url", self.url)
            if self._git("rev-parse", "--is-bare-repository").strip() and not self._has(commit):
                if len(commit) < 40:
                    self.fetch_all()
                else:
                    self._git("fetch", "-q", "--depth", "2", "--filter=blob:none", self.url, commit)
            raw = self._git("show", "--format=%B", "--no-color", "--no-ext-diff", "-M", "-m", "--first-parent", commit)
            kept.parent.mkdir(parents=True, exist_ok=True)
            kept.write_bytes(raw[:4 * MAX_DIFF])
        return kept.read_bytes().decode("utf-8", "replace")

    def _has(self, commit: str) -> bool:
        return subprocess.run(["git", "-C", str(self.place), "cat-file", "-e", f"{commit}^{{commit}}"], capture_output=True, check=False, env={**_environment(), "GIT_NO_LAZY_FETCH": "1"}).returncode == 0

    def fetch_all(self) -> None:
        self._git("fetch", "-q", f"--filter={self.filter}", self.url, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*")

    def log(self, some: str) -> list[tuple[str, str, Counter[str]]]:
        """(commit, first line, its words) of the commits since a day, or between two tags. The names of its files are words too, where they are at hand."""
        names = self.filter == "blob:none"
        if some not in self._logs:
            which = [some] if ".." in some else ["--all", f"--since={some}"]
            raw = self._git("log", *which, "--no-merges", *(["--name-only"] if names else []), "--format=%x01%H%x00%s%x00%b%x00").decode("utf-8", "replace")
            out = []
            for one in raw.split("\x01")[1:]:
                commit, title, body, files = (*one.split("\x00"), "", "", "")[:4]
                paths = [path for path in files.split() if is_code(path) and not outside(path) and not _NUMBER_ONLY.search(path)]
                if names and not paths:
                    continue  # it changes no code
                out.append((commit, title, _words(title) + _words(title) + _words(body[:3000]) + _words(" ".join(paths[:20]))))
            seen: Counter[str] = Counter(word for _, _, words in out for word in words)
            self._logs[some] = out
            self._rare[some] = {word: math.log(1 + len(out) / (1 + count)) for word, count in seen.items()}
        return self._logs[some]

    def release(self, version: str) -> str:
        """The commits of the release that brought a repair: "TAG BEFORE..TAG". "" when no tag has this number."""
        want = _numbers(version)
        tags = {tag: _numbers(tag) for tag in self._git("tag").decode().split() if not re.search(r"(?i)rc|alpha|beta|pre|dev|test", tag)}
        mine = [tag for tag, number in tags.items() if number == want]
        older = [tag for tag, number in tags.items() if number and number < want and len(number) == len(want) and number[:-1] == want[:-1]] or [tag for tag, number in tags.items() if number and number < want]
        if not mine or not older:
            return ""
        before = max(older, key=lambda tag: (tags[tag], tag))
        some = f"{before}..{mine[0]}"
        return some if int(self._git("rev-list", "--count", "--no-merges", some)) <= MOST_RANGE else ""

    def named(self, what: str, since: str) -> list[str]:
        """The commits whose words have a number, such as that of a flaw."""
        return self._git("log", "--all", f"--since={since}", "-E", "-i", f"--grep={what}([^0-9]|$)", "--format=%H").decode().split()[:4]

    def like(self, text: str, some: str, program: str = "") -> list[str]:
        """The commits whose words are those of a flaw: the best one, and a second one when it is as good. They are guesses."""
        log, mine = self.log(some), _words(text)
        for word in _words(f"{program} {self.url.rpartition('/')[2]}"):
            del mine[word]  # the name of the program says nothing about one flaw of it
        rare, most = self._rare[some], math.log(1 + len(log))
        weight = lambda words: math.sqrt(sum((rare.get(w, most) * min(n, 3)) ** 2 for w, n in words.items()))  # noqa: E731
        size = weight(mine)
        scored: dict[str, tuple[float, str]] = {}  # by title: a repair stands in several branches
        for commit, title, words in log:
            both = sum(rare[w] ** 2 * min(n, 3) * min(words[w], 3) for w, n in mine.items() if w in words)
            if both and size and (score := both / size / (weight(words) or 1)) > scored.get(title, (0.0, ""))[0]:
                scored[title] = (score, commit)
        best = sorted(scored.values(), reverse=True)[:2]
        return [commit for score, commit in best if score >= LIKE and score >= CLOSE * best[0][0]]


def _numbers(text: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", text)]


def _environment() -> dict[str, str]:
    keep = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "LANG") or k.upper().endswith("_PROXY") or k.startswith(("SSL_", "GIT_SSL", "GIT_CONFIG", "CURL_CA"))}
    return {**keep, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true"}


def _words(text: str) -> Counter[str]:
    """The words of a text. A name such as ForwardX11Timeout or process_get counts as a whole and with its parts."""
    out: Counter[str] = Counter()
    for word in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", text):
        parts = {word.lower(), *(p.lower() for p in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", word))}
        out.update(re.sub(r"(?:ing|ed|es|s)$", "", p) if len(p) > 5 else p for p in parts if len(p) > 2 and p not in _COMMON and not p.isdigit())
    return out


def fixed_in(page: Page) -> str:
    """The version of the makers that has the repair, as the page of Debian or the text of the flaw says."""
    for place, state in page.debian.items():
        if place.endswith("/sid") and state.startswith("fixed "):
            return re.sub(r"[+~](?:dfsg|ds|git|really).*$", "", state[6:].rpartition(":")[2].rpartition("-")[0] or state[6:])
    found = re.search(r"\b(?:before|prior to)\s+(?:version\s+)?v?(\d+(?:\.\d+)+(?:p\d+)?)", page.text)
    return found[1] if found else ""


def of_commits(work: Path, page: Page, url: str, kept: dict[str, Repository], program: str = "") -> list[Repair]:
    """The repair of a flaw among the commits: those that a list names, those that name the flaw, and else the one that says the same."""
    since = f"{int(page.cve[:4]) - 1}-01-01"
    told = [(where, commit) for where, commit in commits_of(page)]
    words = page.text if len(page.text) > 60 else " ".join([page.text, *page.posts.values()])
    try:
        pulls = [(f"https://github.com/{name}", number) for address in page.addresses for name, number in _PULL.findall(address)]
        if not told:
            for where, number in pulls[:2]:
                repository = kept.setdefault(where, Repository(work, where, program))
                repository.fetch()
                told += [(where, commit) for commit in repository.named(f"pull request #{number}", since)[-1:]]
        if out := [Repair(SAID, f"{where}/commit/{commit}", kept.setdefault(where, Repository(work, where, program)).diff(commit)) for where, commit in told[:4]]:
            return out
    except (PipelineError, subprocess.TimeoutExpired) as exc:
        info(f"CVE-{page.cve}: {str(exc)[:200]}")
    if not url:
        return []
    repository = kept.setdefault(url, Repository(work, url, program))
    try:
        repository.fetch()
        if found := repository.named(f"CVE-{page.cve}", since):
            return [Repair(SAID, f"{url}/commit/{commit}", repository.diff(commit)) for commit in reversed(found)]
        version = fixed_in(page)
        some = repository.release(version) if version else ""
        found = repository.like(words, some, program) if some and words.strip() else []
        return [Repair(GUESSED, f"{url}/commit/{commit}", repository.diff(commit)) for commit in found or (repository.like(words, since, program) if words.strip() else [])]
    except (PipelineError, subprocess.TimeoutExpired) as exc:
        info(f"CVE-{page.cve}: {str(exc)[:200]}")
    return []


def code_only(diff: str) -> str:
    """A diff without tests, documents and what a program has made."""
    parts = re.split(r"(?m)^(?=diff --git |Index: )", diff)
    if len(parts) == 1:
        parts = re.split(r"(?m)^(?=--- .*\n\+\+\+ )", diff)
    out = []
    for part in parts:
        if found := re.search(r"^\+\+\+ (\S+)", part, re.M) or re.search(r"^--- (\S+)", part, re.M):
            old = re.search(r"^--- (\S+)", part, re.M)
            path = next((p for p in (found[1], old[1] if old else "") if p and p != "/dev/null"), "")
            path = path.partition("/")[2] or path
            if path and is_code(path) and not outside(path):
                out.append(part if part.endswith("\n") else part + "\n")
    return "".join(out)


_REMARK = re.compile(r"\s*(?:/\*.*\*/|//.*|\*.*|#(?!\s*(?:include|define|if|ifdef|ifndef|else|elif|endif|undef|pragma|error)\b).*)?\s*$")


def without_remarks(diff: str) -> str:
    """A diff without the pieces that change comments alone, such as the line with the number of a file."""
    out: list[str] = []
    for part in re.split(r"(?m)^(?=@@ |--- )", diff):
        rows = part.splitlines()
        if part.startswith("@@ ") and all(_REMARK.match(row[1:]) for row in rows[1:] if row[:1] in "+-"):
            continue
        out.append(part)
    return re.sub(r"(?m)^--- \S+.*\n\+\+\+ \S+.*\n(?=--- |diff --git |\Z)", "", "".join(out))


def paths_of(diff: str) -> list[str]:
    try:
        return list(dict.fromkeys(name.partition("/")[2] or name for change in changes(diff) for name in (change.old or change.new,)))
    except ValueError:
        return []
