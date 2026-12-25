"""What the head of a report proves about a CVE (docs/INTEL.md section 1).

A report names a CVE for many reasons: because it was used, because it was not, because
an attacker invented it. So a mention is never enough, and the rule has three answers:

    proven   the report says "exploited in the wild", gives an address as proof, and its
             CVEs line begins with the CVE
    waits    a person has to read the sentence
    never    the report says that the CVE was not used, or that nobody has seen any use

Everything the rule does not understand waits. It is written so that a new way to say
"not" makes a link wait and does not make one appear: a CVEs line that begins with the
CVE is proven when every other word of it is known in words.py. The list of words of
doubt below only gives the better reason, and catches a word that is written like a name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, timedelta

from ..util import normalize_ws, sha256_hex
from .addresses import is_cited, is_proof
from .head import ACTIVITY, CVE_RE, CVES, DENIAL_RE, STATUS, Head, cves_in
from .words import unknown_in, without_set_phrases

PROVEN, WAITS, NEVER = "proven", "waits", "never"

EXPLOITED = "exploited in the wild"
OBSERVED = "observed in the wild"
NOT_SEEN = "no in-the-wild use reported"
ACTIVITIES = (EXPLOITED, OBSERVED, NOT_SEEN)
# The two words that the site uses for a report that holds. Any other one, for example
# one for a report that was taken back, makes everything in the report wait.
STATUSES = ("Active", "Monitoring")

MAX_PROOFS = 10
MAX_SAID = 1500

_ACTIVITY_RE = re.compile(
    rf"({EXPLOITED}|{OBSERVED}|{NOT_SEEN})(?:; latest reported activity ([0-9]{{4}}-[0-9]{{2}}(?:-[0-9]{{2}})?|undated))?; as of ([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})(?![0-9A-Za-z-])(.*)",
    re.ASCII | re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"\[(VERIFIED|INFERENCE|ASSUMPTION|SPECULATION)\b:?([^\[\]]*)\]")
_TAG_BEFORE_MARK_RE = re.compile(rf"(?:\s*{_TAG_RE.pattern})+(?=\s*[.,;])")
_BROKEN_TAG_RE = re.compile(r"VERIFIED|INFERENCE|ASSUMPTION|SPECULATION")
# Anything that looks like a CVE id, also with other dashes, other case or too few digits.
_LOOSE_ID_RE = re.compile(r"CVE\W{0,3}[0-9]{2,}", re.IGNORECASE)
# Nothing but ids. "CVE-1 (way in), CVE-2 (patched in the same release)" tells them apart,
# and then only a person can say which of them was used.
_LIST_RE = re.compile(rf"{CVE_RE.pattern}(?:(?:, and |, | and | & ){CVE_RE.pattern})*(?=$|[ ,.;:])", re.ASCII)
_SENTENCE_END_RE = re.compile(r"(?<=[.;!?])\s+")

# "CVE-1 and CVE-2 (fixed in October)", "CVE-1, CVE-2, a flaw in the client": of which one?
_OF_THE_LAST_RE = re.compile(r" ?\(| [^(]|, (?:an?|the|which|that|this|its?)\b", re.IGNORECASE)
# "The way in is a user who runs an installer" says what was used, and it was not the CVE.
_WAY_IN_RE = re.compile(r"\b(?:way in|initial access|entry point)\b", re.IGNORECASE)
_USED_RE = re.compile(r"\b(?:exploit(?:s|ed|ation|ing)|(?:ab)?us(?:es|ed|ing)|chained)\b", re.IGNORECASE)
_DOUBT_RE = re.compile(
    r"\b(?:not|no|none|nobody|nothing|never|neither|nor|without|cannot|\w+n['\u2019]t|un(?:known|clear|confirmed|proven|likely|used|exploited|related|verified)"
    r"|allege[ds]?|allegedly|reportedly|claim(?:s|ed)?|suspect(?:s|ed)?|suspicion|believ\w+|appear(?:s|ed)?|seem(?:s|ed)?|possib(?:le|ly)|potential(?:ly)?|probabl[ey]|likely|may|might|could|would|should"
    r"|if|whether|until|attempt(?:s|ed)?|tried|tries|fail(?:s|ed)?|failure|lab|laboratory|test(?:s|ed)?|proof[- ]of[- ]concept|poc|demonstrat\w+|theor\w+|hypothe\w+|simulat\w+"
    r"|context|background|mention\w*|only|separate|different|earlier|similar|analogue|compar\w+|versus|instead|rather|except|but|however|although|though|unless|yet"
    r"|disput\w+|reject\w+|withdraw\w*|withdrawn|retract\w+|den(?:y|ies|ied)|hoax|false|wrong\w*|mistak\w+|incorrect\w*|error|duplicate|invent\w*|prevent\w*|block(?:s|ed)?|stopped|out of scope|honeypots?|researchers?|scanners?|metasploit|nuclei|pwn2own|ctf|contest)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Activity:
    """The Activity line. problem says why it cannot be used, and is empty otherwise."""

    words: str = ""
    last_reported: str | None = None  # YYYY-MM-DD or YYYY-MM. None: the report says that it is undated
    as_of: str = ""
    rest: str = ""
    problem: str = ""


@dataclass(frozen=True)
class Decision:
    """What a report proves about one CVE of its CVEs line."""

    cve: str
    answer: str  # proven, waits or never
    reason: str
    # The CVEs line without its tags. For the change report only: a person has to see all of
    # it, because the sentence behind the one with the CVE often takes something back.
    said: str
    # What the Activity line says behind its dates. A doubt often stands there and not in the CVEs line.
    activity_said: str
    # Digest of the statement a person reads: the CVEs line, the words of the activity with
    # what follows its dates, and the status. A confirmation holds for this statement and no other.
    statement: str
    activity: Activity
    proofs: tuple[str, ...] = ()
    # Addresses of vendors that Provaset does not name.
    not_cited: int = 0


def _day(text: str) -> date | None:
    try:
        return date.fromisoformat(text if len(text) == 10 else text + "-01")
    except ValueError:
        return None


def read_activity(text: str | None, read_on: date) -> Activity:
    if text is None:
        return Activity(problem="the report has no Activity line that can be read")
    match = _ACTIVITY_RE.fullmatch(text)
    if match is None:
        if text.lower().startswith(NOT_SEEN):
            return Activity(NOT_SEEN)  # it can only keep a link away, so its dates do not matter
        return Activity(problem="the Activity line does not have the form that the rule knows")
    words, last, as_of, rest = match.group(1).lower(), match.group(2), match.group(3), match.group(4)
    problem = ""
    stated, latest = _day(as_of), _day(last) if last and last.lower() != "undated" else None
    if last is None and words != NOT_SEEN:
        problem = "the Activity line does not say when the latest activity was"
    elif stated is None or (last and last.lower() != "undated" and latest is None):
        problem = "the Activity line has a date that is no day"
    elif stated > read_on + timedelta(days=1):
        problem = f"the Activity line is as of {as_of}, and that is in the future"
    elif latest and (latest > stated):
        problem = "the latest activity is later than the day of the statement"
    return Activity(words, last if latest else None, as_of, rest, problem)


def without_tags(text: str) -> str:
    return normalize_ws(_TAG_RE.sub(" ", _TAG_BEFORE_MARK_RE.sub("", text)))


def verified_in(text: str) -> tuple[list[str], int]:
    """(the addresses in [VERIFIED: address], how many were left out because Provaset does not name their publisher)."""
    out: list[str] = []
    not_cited = 0
    for kind, body in _TAG_RE.findall(text):
        address = body.strip()
        if kind != "VERIFIED" or not is_proof(address):
            continue
        if not is_cited(address):
            not_cited += 1
        elif address not in out:
            out.append(address)
    return out, not_cited


def _sentences(line: str) -> list[str]:
    """The sentences of a line with their tags. A dot in a tag, a version or a file name ends none."""
    kept: list[str] = []

    def hide(match: re.Match[str]) -> str:
        kept.append(match.group(0))
        return f"\x00{len(kept) - 1}\x00"

    hidden = _TAG_RE.sub(hide, line)
    # A tag behind the dot belongs to the sentence before it, one in front of the dot as well.
    parts = _SENTENCE_END_RE.split(hidden)
    return [re.sub(r"\x00([0-9]+)\x00", lambda m: kept[int(m.group(1))], part) for part in parts if part.strip()]


def activity_said(activity: Activity) -> str:
    """What the Activity line says behind its dates, with the conclusions of the author and without addresses."""
    kept = _TAG_RE.sub(lambda m: " " if m.group(1) == "VERIFIED" else m.group(0), _TAG_BEFORE_MARK_RE.sub(lambda m: m.group(0) if _guesses(m.group(0)) else "", activity.rest))
    return normalize_ws(kept).lstrip(" .,;")


def statement_of(head: Head, activity: Activity) -> str:
    """Digest of what a person confirms. Dates and proof addresses of the activity may go on."""
    parts = (normalize_ws(head.lines.get(CVES, "")), activity.words, normalize_ws(head.lines.get(STATUS, "")), activity_said(activity))
    return sha256_hex("\n".join(parts).encode("utf-8"))


def _clip(text: str) -> str:
    return text if len(text) <= MAX_SAID else text[: MAX_SAID - 3].rstrip() + "..."


def _guesses(text: str) -> bool:
    """True when a line marks something in it as a conclusion or a guess of its author."""
    return any(kind != "VERIFIED" for kind, _ in _TAG_RE.findall(text))


def _sources(cve: str, sentences: list[str]) -> tuple[list[str], int]:
    """verified_in for what the CVEs line says about one CVE.

    When the line names no other CVE, all of it is about this one, but a sentence that takes
    something back ("CISA does not list it") gives no source for a use.
    """
    alone = {found for s in sentences for found in cves_in(without_tags(s))} == {cve}
    about = [s for s in sentences if cve in cves_in(without_tags(s)) or (alone and not _DOUBT_RE.search(without_set_phrases(without_tags(s))))]
    return verified_in(" ".join(about))


def unreadable_ids(head: Head, read_on: date) -> bool:
    """True when the CVEs line holds something like a CVE id that is none."""
    text = without_tags(head.lines.get(CVES, ""))
    odd_year = any(not 1999 <= int(cve[4:8]) <= read_on.year + 1 for cve in cves_in(text))
    return odd_year or bool(_LOOSE_ID_RE.search(CVE_RE.sub(" ", text)))


def decide(head: Head, read_on: date) -> list[Decision]:
    """One decision for every CVE that the CVEs line names outside of its tags."""
    line = head.lines.get(CVES, "")
    plain = without_tags(line).replace("`", "").replace("*", "")
    activity = read_activity(head.lines.get(ACTIVITY), read_on)
    statement = statement_of(head, activity)
    activity_proofs, activity_not_cited = verified_in(head.lines.get(ACTIVITY, ""))
    status = head.lines.get(STATUS, "")
    leading = _LIST_RE.match(plain)
    in_list = set(cves_in(leading.group(0))) if leading else set()
    behind = plain[leading.end():] if leading else plain
    rest = without_tags(activity.rest)
    sentences = _sentences(line)

    # What keeps every CVE of the line from being proven.
    general = ""
    doubt = _DOUBT_RE.search(without_set_phrases(plain))
    activity_doubt = _DOUBT_RE.search(without_set_phrases(rest))
    if head.problems:
        general = f"the head of the report cannot be read: {head.problems[0]}"
    elif status not in STATUSES:
        general = f"the status is none of {', '.join(STATUSES)}"
    elif activity.problem:
        general = activity.problem
    elif unreadable_ids(head, read_on):
        general = "the CVEs line has something like a CVE id that cannot be read"
    elif _BROKEN_TAG_RE.search(without_tags(line) + without_tags(head.lines.get(ACTIVITY, ""))):
        general = "a tag such as [VERIFIED: address] is broken"
    elif activity.words == OBSERVED:
        general = "the report says that the attack was observed, and not that this CVE was exploited"
    elif _guesses(line) or _guesses(head.lines.get(ACTIVITY, "")):
        general = "the CVEs or the Activity line marks something as a conclusion or a guess"
    elif activity.words == EXPLOITED and not activity_proofs:
        general = "the only proof is from a publisher that Provaset does not name" if activity_not_cited else "the Activity line gives no address as proof"
    elif doubt:
        general = f"the CVEs line holds the word \"{doubt.group(0).lower()}\", so it may take something back"
    elif activity_doubt:
        general = f"the Activity line holds the word \"{activity_doubt.group(0).lower()}\", so it may take something back"
    elif leading and (cves_in(behind) or (len(in_list) > 1 and _OF_THE_LAST_RE.match(behind))):
        general = "the CVEs line says something about single CVEs, so it may tell them apart"
    elif leading and unknown_in(behind):
        general = f"the CVEs line holds \"{unknown_in(behind)}\", which the rule does not know"
    elif cves_in(rest):
        general = "the Activity line names a CVE of its own"
    elif unknown_in(rest):
        general = f"the Activity line holds \"{unknown_in(rest)}\", which the rule does not know"
    elif any(_WAY_IN_RE.search(text) and not _USED_RE.search(text) for text in (behind, rest)):
        general = "a line names a way in and does not say that the CVE was used for it"

    out = []
    for cve in cves_in(plain):
        about = [s for s in sentences if cve in cves_in(without_tags(s))]
        words = [without_tags(s).replace("`", "").replace("*", "") for s in about]
        denied = any(DENIAL_RE.search(s) and cves_in(s) == [cve] for s in words)
        proofs, not_cited = activity_proofs, activity_not_cited
        if re.match(r"none\b", plain, re.IGNORECASE):
            answer, reason = NEVER, "the CVEs line begins with \"none\""
        elif activity.words == NOT_SEEN:
            answer, reason = NEVER, "the report knows no use in the wild"
        elif denied:
            answer, reason = NEVER, "the sentence about the CVE says that it was not used"
        elif general:
            answer, reason = WAITS, general
        elif cve not in in_list:
            answer, reason = WAITS, "the CVE does not stand in the list at the beginning of the line"
        elif activity.words == EXPLOITED:
            answer, reason = PROVEN, "exploited in the wild, with an address as proof"
        else:
            answer, reason = WAITS, "the rule has no answer for this report"
        if answer == WAITS:
            # A person confirms what the line says, so its sources are the proof. Those of the
            # Activity line are about the attack as a whole. "Observed in the wild" there does
            # not prove the use of the CVE, so they stand in only when the line has none at all.
            own, own_not_cited = _sources(cve, sentences)
            if activity.words == EXPLOITED:
                proofs, not_cited = list(dict.fromkeys(own + activity_proofs)), own_not_cited + activity_not_cited
            elif own or own_not_cited:
                proofs, not_cited = own, own_not_cited
        out.append(Decision(cve, answer, reason, _clip(plain), _clip(activity_said(activity)), statement, activity, tuple(proofs[:MAX_PROOFS]), not_cited))
    return out
