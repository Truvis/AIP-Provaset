"""maker-*: what the makers of programs say themselves about their versions. One list for each maker.

    maker-atlassian    Confluence, Jira, Bitbucket, Bamboo, Crowd and others: every version, with every flaw (API)
    maker-tomcat       Apache Tomcat (pages per line)
    maker-httpd        Apache HTTP Server (page)
    maker-postgresql   PostgreSQL (page, and one for each line whose support has ended)
    maker-curl         curl and libcurl (OSV records)
    maker-mozilla      Firefox, Firefox ESR, Thunderbird and others (files of the advisories)
    maker-zimbra       Zimbra (page)
    maker-jenkins      Jenkins and its plugins (warnings of the update center)
    maker-apple        macOS (SOFA, which reads the pages of Apple)

They are for programs that no distribution has packaged: an archive, an
installer, a container, Windows. A line is a program, and it says how its
versions are compared (SCHEMES). A flaw has up to three statements, and what
none of them says about a version is unknown:

    ranges     every version in it is affected, according to the maker
    versions   these versions are affected, by name
    fixed      the maker names these as the first repaired ones, one for each line of versions

"complete" means that the maker looks at all versions, so that one outside of
the ranges does not have the flaw. Only curl says that. Everywhere else a
version that nobody names may be old, and its maker has not looked at it.

Text from a page is never guessed at. A sentence in a form that is not known is
counted, and the flaw stays without a statement.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any, Iterable

import yaml

from .. import config
from ..bundles.meta import level
from ..bundles.model import FeedError, short_id
from ..util import parse_json
from .model import Made, day, put, version, web
from .stream import tar_members

DOTTED, TOMCAT, ZIMBRA, JENKINS = "dotted", "tomcat", "zimbra", "jenkins"
SCHEMES = {
    DOTTED: "Numbers between dots, compared one by one",
    TOMCAT: "As dotted. 9.0.0.M1, 9.0.0-RC2 and the like come before 9.0.0",
    ZIMBRA: "As dotted. 9.0.0-P41 is patch 41 of 9.0.0 and comes after it",
    JENKINS: "Two numbers are a weekly release and three a long term one. The two are never compared with each other",
}
_NUMBERS = re.compile(r"[0-9]+(?:\.[0-9]+)*", re.ASCII)
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}", re.ASCII)
_SEVERITY = {"critical": "critical", "high": "high", "important": "high", "moderate": "medium", "medium": "medium", "low": "low"}
_LOADER: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _json(path: Path, what: str) -> Any:
    try:
        return parse_json(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise FeedError(f"{what}: not readable JSON: {exc}") from None


def _page(path: Path) -> str:
    return Path(path).read_bytes().decode("utf-8", "replace")


def _plain(markup: str) -> str:
    """The text of a piece of a page, on one line."""
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", markup)).split())


def numbers(value: str) -> tuple[int, ...]:
    """What a version is sorted by. Words in it do not count, so this never decides whether something is affected."""
    return tuple(int(n) for n in re.findall(r"[0-9]+", value))


class _Programs:
    """Collects the statements of one maker, flaw by flaw."""

    def __init__(self, scheme: str) -> None:
        self.made = Made()
        self._scheme = scheme
        self._programs: dict[str, tuple[str, dict[str, dict[str, Any]]]] = {}

    def add(self, program: str, name: str, identifier: str, **fields: Any) -> None:
        """Add a statement. One flaw can be told in several places, each with its own lines of versions."""
        flaws = self._programs.setdefault(program, (name, {}))[1]
        line = flaws.setdefault(identifier, {"id": identifier, "cve": [s] if (s := short_id(identifier)) else []})
        for key, value in fields.items():
            if key in ("ranges", "versions", "fixed", "cve"):
                line[key] = line.get(key, []) + [v for v in value if v not in line.get(key, [])]
            elif value:
                line.setdefault(key, value)

    def lines(self) -> Made:
        for program, (name, flaws) in self._programs.items():
            out = []
            for identifier in sorted(flaws):
                flaw = flaws[identifier]
                put(ordered := {"id": identifier}, cve=sorted(set(flaw["cve"])), severity=flaw.get("severity"), ranges=flaw.get("ranges"),
                    versions=sorted(set(flaw.get("versions", [])), key=lambda v: (numbers(v), v)), fixed=sorted(set(flaw.get("fixed", [])), key=lambda v: (numbers(v), v)),
                    on=flaw.get("on"), url=flaw.get("url"))
                if flaw.get("complete"):
                    ordered["complete"] = True
                if ordered.keys() & {"ranges", "versions", "fixed"}:
                    out.append(ordered)
            if out:
                self.made.add({"id": program, "name": name, "scheme": self._scheme, "flaws": out})
        return self.made


# --- Atlassian -------------------------------------------------------------------------------


def read_atlassian(path: Path) -> Made:
    """Every version of a product with the flaws that it has (AFFECTED) or that were repaired in it (FIXED).

    A version that the API does not name for a flaw has no statement. The API
    begins in 2023, so an older flaw is missing and not repaired.
    """
    document = _json(path, "maker-atlassian")
    products = document.get("products") if isinstance(document, dict) else None
    if not isinstance(products, dict):
        raise FeedError("maker-atlassian: the answer has no products")
    about = document.get("cve_metadata") if isinstance(document.get("cve_metadata"), dict) else {}
    programs = _Programs(DOTTED)
    made = programs.made
    for name in sorted(products):
        slug = re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")
        said: dict[str, dict[str, set[str]]] = {}
        for number, flaws in sorted(products[name]["versions"].items()):
            for item in flaws:
                for cve, status in item.items():
                    made.entries += 1
                    if short_id(cve) is None or version(number) is None or status not in ("AFFECTED", "FIXED"):
                        made.unusable.add("statement in another form", f"{name} {number}: {cve} {status}"[:120])
                        continue
                    said.setdefault(cve, {}).setdefault(status, set()).add(number)
        for cve, by in said.items():
            affected, repaired = by.get("AFFECTED", set()), by.get("FIXED", set())
            if affected & repaired:
                made.notes.add("version that is called affected and repaired at once, affected stands", f"{name} {cve}: {', '.join(sorted(affected & repaired)[:3])}")
            score = (about.get(cve) or {}).get("cve_severity")
            programs.add(slug, str(name), cve, versions=affected, fixed=repaired - affected, severity=level(float(score)) if isinstance(score, (int, float)) and 0 < score <= 10 else None)
    return programs.lines()


# --- Apache ----------------------------------------------------------------------------------

_TOMCAT_VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:[.-](?:M|RC|alpha|beta)[0-9]*)?"
_TOMCAT_AFFECTS = re.compile(rf"({_TOMCAT_VERSION})(?:(?: to |-)({_TOMCAT_VERSION}))?", re.ASCII)


def _tomcat_affects(words: str) -> list[dict[str, str]] | None:
    """"9.0.0.M1 to 9.0.98", "7.0.0-7.0.53" or several of them with commas. None for anything else.

    A sentence for users of a special setup can stand behind it.
    """
    out = []
    for part in re.split(r"\s+(?=Users |\()", words, maxsplit=1)[0].split(", "):
        match = _TOMCAT_AFFECTS.fullmatch(part.strip())
        if match is None:
            return None
        first, last = match.group(1), match.group(2) or match.group(1)
        if numbers(first)[0] != numbers(last)[0] or numbers(last)[:3] < numbers(first)[:3]:
            return None  # it ends before it begins, or runs over two lines
        out.append({"introduced": first, "last_affected": last})
    return out


def read_tomcat(paths: Iterable[Path]) -> Made:
    """The pages security-<line>.html. A flaw stands below the release that repairs it, with "Affects: 9.0.0.M1 to 9.0.98"."""
    programs = _Programs(TOMCAT)
    made = programs.made
    for path in paths:
        page = _page(path)
        begins = [(m.start(), m.group(1)) for m in re.finditer(r'<h3 id="([^"]+)"', page)]
        if not any(name.startswith("Fixed_in_Apache_Tomcat") for _, name in begins):
            raise FeedError(f"maker-tomcat: {Path(path).name} has no release that repairs something")
        for (start, name), (end, _) in zip(begins, [*begins[1:], (len(page), "")]):
            release = re.fullmatch(rf"Fixed_in_Apache_Tomcat_({_TOMCAT_VERSION})(?:\S*)", name)
            if not release:
                continue  # the head of the page, and what the project calls no flaw of Tomcat
            # A release that was voted down has the repair, and nobody can install it. The one after it stands in no field.
            shipped = not re.search(r"not (?:yet )?released", page[start:start + 200])
            # An entry begins with a paragraph that has its title in bold and its number, and ends with the next one.
            paragraphs = re.findall(r"<p>(.*?)</p>", page[start:end], re.DOTALL)
            heads = [n for n, words in enumerate(paragraphs) if re.match(r"\s*<strong>", words) and _CVE.search(_plain(words))]
            for begin, stop in zip(heads, [*heads[1:], len(paragraphs)]):
                made.entries += 1
                title, body = _plain(paragraphs[begin]), [_plain(words) for words in paragraphs[begin + 1:stop]]
                cves, affects = sorted(set(_CVE.findall(title))), [words.removeprefix("Affects:").strip() for words in body if words.startswith("Affects:")]
                ranges = _tomcat_affects(affects[0]) if len(affects) == 1 else None
                if ranges is None:
                    made.unusable.add("entry with versions in another form", f"{release.group(1)}: {', '.join(cves)} {' '.join(affects)}"[:120])
                    continue
                for cve in cves:
                    programs.add("tomcat", "Apache Tomcat", cve, ranges=ranges, fixed=[release.group(1)] if shipped else [], severity=_SEVERITY.get(title.split()[0].rstrip(":").lower()))
    return programs.lines()


_HTTPD = r"[12]\.[0-9]+(?:\.[0-9]+)?(?:-(?:alpha|beta))?"


def _httpd_affects(words: str) -> dict[str, list[Any]] | None:
    """The forms of the field "Affects" on the pages of httpd. None for another one."""
    words = words.strip()
    if re.fullmatch(rf"{_HTTPD}(?:, {_HTTPD})*", words):
        return {"versions": words.split(", ")}
    for form in (
        rf"(?P<first>{_HTTPD})? ?through (?P<last>{_HTTPD})", rf"<=(?P<last>{_HTTPD})", rf"<=(?P<last>{_HTTPD}), !<(?P<first>{_HTTPD})", rf">=(?P<first>{_HTTPD}), <=(?P<last>{_HTTPD})",
        rf"(?:(?P<first>{_HTTPD}) )?before (?P<fixed>{_HTTPD})",
    ):
        if match := re.fullmatch(form, words):
            found = match.groupdict()
            limits = {"introduced": found.get("first") or "0", **({"last_affected": found["last"]} if found.get("last") else {"fixed": found["fixed"]})}
            return {"ranges": [limits]}
    return None


def read_httpd(paths: Iterable[Path]) -> Made:
    """The pages vulnerabilities_2x.html."""
    programs = _Programs(DOTTED)
    made = programs.made
    for path in paths:
        page = _page(path)
        begins = [(m.start(), m.group(1)) for m in re.finditer(r'<h1 id="([0-9.]+)">Fixed in Apache HTTP Server', page)]
        if not begins:
            raise FeedError(f"maker-httpd: {Path(path).name} has no release that repairs something")
        for (start, release), (end, _) in zip(begins, [*begins[1:], (len(page), "")]):
            for entry in re.split(r"(?=<dt><h3 id=)", page[start:end])[1:]:
                made.entries += 1
                head = re.match(r'<dt><h3 id="(CVE-[0-9-]+)">.*?</a>\s*\(([a-z]+)\)|<dt><h3 id="(CVE-[0-9-]+)">(.*?)</h3>', entry, re.DOTALL)
                cve = (head.group(1) or head.group(3)) if head else ""
                field = re.search(r'<td class="cve-header">Affects</td>\s*<td class="cve-value">(.*?)</td>', entry, re.DOTALL)
                said = _httpd_affects(_plain(field.group(1))) if field else None
                if short_id(cve) is None or said is None:
                    made.unusable.add("entry without a CVE or with versions in another form", f"{release}: {cve} {_plain(field.group(1))[:80] if field else ''}")
                    continue
                programs.add("httpd", "Apache HTTP Server", cve, fixed=[release], severity=_SEVERITY.get(head.group(2) or ""), **said)  # type: ignore[union-attr]
    return programs.lines()


# --- PostgreSQL ------------------------------------------------------------------------------


def _postgresql_rows(path: Path) -> list[str]:
    return re.findall(r"<tr>(.*?)</tr>", _page(path), re.DOTALL)


def postgresql_ended(path: Path) -> list[str]:
    """The lines that the security page links to and leaves out of its table: their support has ended. Each has a page of its own."""
    named = {line for row in _postgresql_rows(path) for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, re.DOTALL)[1:2] for line in _plain(cell).split(", ")}
    linked = re.findall(r'href="/support/security/([0-9]{1,2}(?:\.[0-9])?)/"', _page(path))
    oldest = min((numbers(line) for line in named if _NUMBERS.fullmatch(line)), default=())
    return [line for line in dict.fromkeys(linked) if line not in named and numbers(line) < oldest][:MAX_ENDED]


MAX_ENDED = 40


def read_postgresql(*paths: Path) -> Made:
    """The table of the security page: "18, 17" are affected and "18.7, 17.12" repair it.

    The first page names only lines with support: on the day after PostgreSQL 14 ended it was gone, and 101 flaws of 14
    with it. The page of an ended line has the same table with that line in it.
    """
    programs = _Programs(DOTTED)
    made = programs.made
    seen: set[str] = set()
    for row in (row for path in paths for row in _postgresql_rows(path)):
        if row in seen:
            continue  # the pages of two lines have the same row about both
        seen.add(row)
        cells = [_plain(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.DOTALL)]
        if len(cells) != 5:
            continue  # the head, and tables about other things
        made.entries += 1
        cves, lines, fixes = _CVE.findall(cells[0]), cells[1].split(", "), cells[2].split(", ")
        pairs = [(line, fix) for line, fix in zip(lines, fixes) if _NUMBERS.fullmatch(line) and _NUMBERS.fullmatch(fix) and fix.startswith(line + ".")]
        if len(set(cves)) != 1 or not len(lines) == len(fixes) == len(pairs):
            made.unusable.add("row in another form", " | ".join(cells[:3])[:120])
            continue
        score = re.search(r"([0-9]+(?:\.[0-9])?) AV:", cells[3])
        part = re.match(r"core server|client|contrib module|packaging", cells[3])
        programs.add(
            "postgresql-client" if part and part.group(0) == "client" else "postgresql", "PostgreSQL client programs" if part and part.group(0) == "client" else "PostgreSQL",
            cves[0], ranges=[{"introduced": line, "fixed": fix} for line, fix in pairs], severity=level(float(score.group(1))) if score else None,
        )
    return programs.lines()


# --- curl ------------------------------------------------------------------------------------


def read_curl(path: Path) -> Made:
    """The only maker here that looks at all versions for every flaw. Tool and library are told apart."""
    records = _json(path, "maker-curl")
    if not isinstance(records, list):
        raise FeedError("maker-curl: the file is no list")
    programs = _Programs(DOTTED)
    made = programs.made
    every = {v for r in records if isinstance(r, dict) for a in r.get("affected") or [] for v in a.get("versions") or [] if _NUMBERS.fullmatch(str(v))}
    for record in records:
        made.entries += 1
        try:
            cves = [a for a in record["aliases"] if short_id(a)]
            events = [e for r in record["affected"][0]["ranges"] if r["type"] == "SEMVER" for e in r["events"]]
            pairs = list(zip(events[::2], events[1::2]))
            limits = [{"introduced": a["introduced"], "fixed": b["fixed"]} for a, b in pairs]
            part = record["database_specific"]["affects"]
            # Every flaw has its versions twice, as ranges and one by one. Only when both say the same may a version outside count as good.
            inside = {v for v in every if any(numbers(r["introduced"]) <= numbers(v) < numbers(r["fixed"]) for r in limits)}
            if inside != set(record["affected"][0]["versions"]):
                raise ValueError("the ranges and the list of versions do not agree")
            limits = [r for r in limits if r["introduced"] != r["fixed"]]  # an end without a beginning, no version is in it
            if len(cves) != 1 or len(record["affected"]) != 1 or not limits or len(events) % 2 or part not in ("lib", "tool", "both") or not all(_NUMBERS.fullmatch(v) for r in limits for v in r.values()):
                raise ValueError("another form")
        except (KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
            made.unusable.add("record in another form", f"{str(record.get('id') if isinstance(record, dict) else record)[:60]}: {exc}")
            continue
        severity = _SEVERITY.get(str(record["database_specific"].get("severity")).lower())
        for program, name in (("curl", "curl, the program"), ("libcurl", "libcurl, the library")):
            if part == "both" or (part == "lib") == (program == "libcurl"):
                programs.add(program, name, cves[0], ranges=limits, complete=True, severity=severity, on=day(record.get("published")))
    return programs.lines()


# --- Mozilla ---------------------------------------------------------------------------------

_MOZILLA = {
    "Firefox": "firefox", "Firefox ESR": "firefox-esr", "Thunderbird": "thunderbird", "Thunderbird ESR": "thunderbird-esr", "SeaMonkey": "seamonkey", "Seamonkey": "seamonkey",
    "NSS": "nss", "Firefox for Android": "firefox-android", "Firefox for iOS": "firefox-ios", "Mozilla VPN": "mozilla-vpn",
}
_MFSA = re.compile(r"announce/[0-9]{4}/(mfsa[0-9]{4}-[0-9]{2,3})\.(yml|md)", re.ASCII)


def read_mozilla(path: Path) -> Made:
    """One file per advisory since 2005. It names the releases that repair its flaws and says nothing about when they came in."""
    programs = _Programs(DOTTED)
    made = programs.made
    names = {slug: name for name, slug in reversed(_MOZILLA.items())}
    for member, raw in tar_members(path, config.MAX_REPOSITORY_UNPACKED_BYTES, wanted=lambda n: bool(_MFSA.fullmatch(n)), max_member=config.MAX_REPOSITORY_FILE_BYTES):
        made.entries += 1
        text = raw.decode("utf-8", "replace")
        number, form = _MFSA.fullmatch(member).groups()  # type: ignore[union-attr]
        try:
            head = yaml.load(text if form == "yml" else text.split("---", 2)[1], Loader=_LOADER)  # noqa: S506  a safe loader
            releases = [str(r) for r in head["fixed_in"]]
            advisories = head.get("advisories") if form == "yml" else None
            if form == "yml":
                flaws = {str(cve): (body or {}).get("impact") for cve, body in (advisories or {}).items()}
            else:
                flaws = {cve: head.get("impact") for cve in _CVE.findall(text.split("---", 2)[2])}
        except (yaml.YAMLError, KeyError, IndexError, TypeError, AttributeError) as exc:
            made.unusable.add("file in another form", f"{member}: {type(exc).__name__}")
            continue
        fixes: dict[str, list[str]] = {}
        for release in releases:
            match = re.fullmatch(r"(.+?)\s+([0-9]+(?:\.[0-9]+)*)", release)
            if match and match.group(1) in _MOZILLA:
                fixes.setdefault(_MOZILLA[match.group(1)], []).append(match.group(2))
            else:
                made.notes.add("product that Provaset does not look at, or a version in another form", f"{number}: {release}"[:100])
        for cve, impact in flaws.items():
            if short_id(cve) is None:
                made.notes.add("flaw without a CVE", f"{number}: {cve}"[:80])
                continue
            for slug, repaired in fixes.items():
                programs.add(slug, names[slug], cve, fixed=repaired, severity=_SEVERITY.get(str(impact).lower()), url=f"https://www.mozilla.org/security/advisories/{number}/")
    return programs.lines()


# --- Zimbra ----------------------------------------------------------------------------------

_ZIMBRA = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+)(?:[ _]?Patch ?([0-9]+)(?![0-9.]))?", re.ASCII)


def _zimbra_fixes(words: str) -> list[str] | None:
    """"9.0.0 Patch 41 10.0.9" as ["9.0.0-P41", "10.0.9"]. None when something is left over."""
    words = re.sub(r"^Daffodil ", "", words.replace("\xa0", " "))
    if _ZIMBRA.sub(" ", words).strip(" ,"):
        return None
    return [f"{number}-P{patch}" if patch else number for number, patch in _ZIMBRA.findall(words)] or None


def read_zimbra(path: Path) -> Made:
    """The table of advisories: a flaw and the first repaired release or patch of each line. The reporter is not read."""
    page = _page(path)
    programs = _Programs(ZIMBRA)
    made = programs.made
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", page, re.DOTALL):
        cells = [_plain(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.DOTALL)]
        if len(cells) != 7:
            continue
        made.entries += 1
        cves, fixes = sorted(set(_CVE.findall(cells[2]))), _zimbra_fixes(cells[5])
        if fixes and not all(5 <= numbers(fix)[0] <= 20 for fix in fixes):
            # "4.38.0" is the version of another program of the maker. As a repair of the server it would clear every server.
            made.notes.add("version of another program of the maker", f"{', '.join(cves)}: {cells[5]}"[:120])
            continue
        if not cves:
            made.notes.add("flaw without a CVE", f"{cells[0]} {cells[1]}"[:100])
        elif fixes is None:
            # Beta releases and "8.7.x" are in here. The flaw is known and its repair is not.
            made.notes.add("release or patch in another form", f"{', '.join(cves)}: {cells[5]}"[:120])
        else:
            for cve in cves:
                programs.add("zimbra", "Zimbra Collaboration", cve, fixed=fixes, severity=_SEVERITY.get(cells[4].lower()) or {"major": "high", "minor": "low"}.get(cells[4].lower()))
    return programs.lines()


# --- Jenkins ---------------------------------------------------------------------------------


def read_jenkins(path: Path) -> Made:
    """The warnings of the update center. Jenkins itself shows them to its administrator.

    The pattern of a warning decides for Jenkins, and the versions beside it are
    for people. So a range is written only when the pattern agrees with its two
    ends. A warning has the number of Jenkins (SECURITY-3314) and no CVE.
    """
    document = _json(path, "maker-jenkins")
    warnings = document.get("warnings") if isinstance(document, dict) else None
    if not isinstance(warnings, list):
        raise FeedError("maker-jenkins: the file has no warnings")
    programs = _Programs(JENKINS)
    made = programs.made
    for warning in warnings:
        made.entries += 1
        try:
            kind, name, identifier = warning["type"], warning["name"], warning["id"]
            if kind not in ("core", "plugin") or not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", name) or not re.fullmatch(r"[A-Za-z0-9._ ()/-]{1,120}", identifier):
                raise ValueError("a name in another form")
            said = [_jenkins_range(item, kind == "core") for item in warning["versions"]]
        except (KeyError, TypeError, ValueError, re.error) as exc:
            made.unusable.add("warning in another form", f"{str(warning.get('id') if isinstance(warning, dict) else warning)[:60]}: {str(exc)[:60]}")
            continue
        program = "jenkins" if kind == "core" else f"jenkins-plugin/{name}"
        programs.add(program, "Jenkins" if kind == "core" else f"Jenkins plugin {name}", identifier.replace(" ", "-"), url=web(warning.get("url")),
                     ranges=[limits for limits in said if isinstance(limits, dict)], versions=[number for number in said if isinstance(number, str)])
    return programs.lines()


def _jenkins_range(item: dict[str, Any], core: bool) -> dict[str, str] | str:
    """A range, or one version when the pattern leaves out what is older."""
    first, last, pattern = item.get("firstVersion"), item.get("lastVersion"), item["pattern"]
    if core and isinstance(last, str):
        last = last.removeprefix("LTS ")  # its three numbers say so too
    # The patterns are short lists of digits. A long or nested one could keep the machine busy for hours.
    if not isinstance(pattern, str) or len(pattern) > 2000 or re.search(r"[+*}]\)[+*{]", pattern):
        raise ValueError("a pattern that is not looked at")
    if (first is not None and version(first) is None) or (last is not None and version(last) is None):
        raise ValueError("a version in another form")
    wanted = re.compile(pattern)
    for end in (first, last):
        if end is not None and not wanted.fullmatch(end):
            raise ValueError(f"the pattern does not agree with {end}")
    if last is None:
        return {"introduced": first or "0"}  # nothing repairs it
    if core and first is None and not wanted.fullmatch("1.500"):
        return last
    return {"introduced": first or "0", "last_affected": last}


# --- Apple -----------------------------------------------------------------------------------


def read_apple(path: Path) -> Made:
    """Which release of a line of macOS repairs which flaw. A flaw that a line does not name may be open there or not exist: unknown."""
    document = _json(path, "maker-apple")
    systems = document.get("OSVersions") if isinstance(document, dict) else None
    if not isinstance(systems, list):
        raise FeedError("maker-apple: the file has no systems")
    programs = _Programs(DOTTED)
    made = programs.made
    for system in systems:
        for release in system.get("SecurityReleases") or []:
            made.entries += 1
            try:
                number, on, flaws = release["ProductVersion"], day(release["ReleaseDate"]), release["CVEs"]
                if release["ProductName"] != "macOS" or release["ReleaseType"] != "OS" or not _NUMBERS.fullmatch(number) or not isinstance(flaws, dict):
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                made.unusable.add("release in another form", json.dumps({k: release.get(k) for k in ("ProductName", "ProductVersion", "ReleaseType")})[:120])
                continue
            major = number.split(".")[0]
            for cve in flaws:
                if short_id(cve) is None:
                    made.notes.add("flaw without a usable CVE", f"macOS {number}: {str(cve)[:40]}")
                    continue
                programs.add(f"macos-{major}", f"macOS {major}", cve, fixed=[number], on=on, url=web(release.get("SecurityInfo")))
    return programs.lines()

