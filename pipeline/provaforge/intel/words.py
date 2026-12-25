"""The words that may stand beside a CVE without a person having to read them.

A rule that looks for words of doubt misses the next way to say it: "ruled out", "left
alone", "whose exploit is for sale", "patched in the same release". So this module works
the other way round. A text passes only when every word of it is known here, or is a name
in a place where a name stands. Everything else makes the link wait (docs/INTEL.md
section 1). To add a word, ask: can it stand in a sentence that takes the use back? If so,
it does not belong here, however often it makes a link wait.
"""

from __future__ import annotations

import re

_KNOWN = frozenset("""
a an the that which it its this these who
in into inside of on onto for to by with at from through via after as and so
is are was were has have been being be
exploit exploits exploited exploiting exploitation use uses used using abuse abuses abused abusing chain chained chains
allow allows give gives gain gains reach reaches run runs ran
way initial access entry point
flaw flaws vulnerability vulnerabilities bug bugs weakness
buffer heap stack integer memory overflow corruption injection code-injection use-after-free out-of-bounds type confusion race condition
command sql path directory traversal deserialization authentication authorization bypass privilege privileges escalation
information disclosure arbitrary file files read write upload server-side request forgery cross-site scripting
remote local code execution unauthenticated authenticated critical high severity
rce ssrf xss lpe cvss cwe base score rated
driver kernel client server servers service application applications public-facing internet-facing web framework library decoder
runtime compilation pipeline gateway gateways firewall firewalls portal portals management interface component module plugin
engine parser handler host hosts system process browser
user users actor actors attacker attackers operator operators group campaign ransomware malware loader implant installer payload shell
fetch attack attacks against
fix fixes fixed patch patched update updates release releases version versions commit security
cve cisa kev catalog catalogue added listed marked known due date
january february march april june july august september october november december
""".split())

# Sentences that say nothing about the use, as the site writes them.
_SAID_ELSEWHERE_RE = (
    # "Plex Media Server 1.43.3 and later are not affected". Without a version it could be about anybody.
    # The two kinds of words in front of it must not overlap, or a long line takes for ever.
    re.compile(r"(?:(?:[A-Z][A-Za-z.+-]*|versions?) ){0,8}[0-9][0-9A-Za-z.+-]* (?:and|or) (?:later|newer|higher|above)(?: versions?| releases?)? (?:is|are) not affected\b"),
    re.compile(r", so this page is an operator-directed exception to the tracker['\u2019]s scope rule \(Changelog\)"),
    re.compile(r"\b(?:in )?May (?=[0-9]{4}\b)"),
    # "fake" and "second" could also stand before "vulnerability" and "campaign".
    re.compile(r"\ba fake installer\b"),
    re.compile(r"\ba (?:new|second|third) wave\b"),
)
# "Exploited in" a contest, "exploited by" a researcher, "used in" 2019: a name or a year
# behind these words can turn them around, and no list says which names do.
_WHERE_RE = re.compile(r"\b(?i:exploit(?:s|ed|ing|ation)?|(?:ab)?us(?:e|es|ed|ing)|chained) (?:by|in|at|on|against|with|from|through|via|inside|for)(?: an?| the)? (\.?[A-Z0-9][^\s]*)")
_CHARACTERS_RE = re.compile(r"[A-Za-z0-9 .,;:()/'\u2019+#_-]*")
_NAME_RE = re.compile(r"\.?[A-Z][A-Za-z0-9.+#_-]*(?:['\u2019]s)?")
# A number, a version, a day, a commit, "CWE-94". Not "n0t".
_NUMBER_RE = re.compile(r"v?[0-9][0-9A-Za-z.+-]*|[A-Z]{2,6}-?[0-9]+(?:-[0-9]+)*|(?=[a-f]*[0-9])[0-9a-f]{7,40}")
_FILE_RE = re.compile(r"[A-Za-z0-9_-]+\.(?:sys|dll|exe|js|py|php|so|jar)")
# A name stands behind one of these, or behind another part of the name.
_BEFORE_A_NAME = frozenset("a an the in of on for to by with at from through via against and".split())


def without_set_phrases(text: str) -> str:
    for phrase in _SAID_ELSEWHERE_RE:
        text = phrase.sub(" ", text)
    return text


def unknown_in(text: str) -> str:
    """The first word or character of a text that nobody approved, "" when all of it is known."""
    text = without_set_phrases(text)
    known = _CHARACTERS_RE.match(text)
    if known is not None and known.end() < len(text):
        return text[known.end()]
    where = _WHERE_RE.search(text)
    if where is not None:
        return where.group(1).rstrip(".,;:)")
    name_may_follow = False
    for part in text.split():
        word = part.lstrip("(,;:/'\u2019").rstrip(".,;:)/'\u2019")
        ends = part[-1] in ".,;:)/"
        if not word:
            if part not in (".", ",", ";"):  # left behind by a tag or by a set phrase
                return part
            name_may_follow = False
            continue
        if name_may_follow and part[0] not in "(,;:/" and _NAME_RE.fullmatch(word):
            name_may_follow = not ends  # also "Point" in "Check Point", which is a word of its own elsewhere
        elif word.lower() in _KNOWN:
            name_may_follow = word.lower() in _BEFORE_A_NAME and not ends
        elif _NUMBER_RE.fullmatch(word) or _FILE_RE.fullmatch(word):
            name_may_follow = name_may_follow and not ends  # "Media Server 1.43", a date, a commit
        else:
            return word
    return ""
