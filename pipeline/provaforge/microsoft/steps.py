"""Flaws that an update alone does not end, in Microsoft's own words.

Some repairs are switched off when they arrive: a setting has to be made, a
policy given out, a certificate revoked, the recovery image updated. A build
then proves nothing. Microsoft writes that into the questions and answers of the
flaw, in three forms that this module knows: the protection is "not enabled by
default", the question "are there additional steps ..." is not answered with no,
or a page tells "how to manage the changes" of the flaw.
"""

from __future__ import annotations

import re

from .months import Flaw

_OFF = re.compile(r"\b(?:protections?|mitigations?|solution|settings|fix|security update)\b.{0,160}\b(?:not enabled|turned off|disabled) by default\b|\bHow to manage\b.{0,80}\bchanges? related to CVE\b", re.IGNORECASE)
# "The WSUS Server Role is not enabled by default" is about the part with the flaw and not about its repair.
_PART = re.compile(r"\b(?:role|feature|option)\b.{0,60}\bby default\b", re.IGNORECASE)
_MORE = re.compile(r"\b(?:additional|further|anything else|anything additional|any more|other)\b.{0,60}\b(?:steps?|actions?|do|done)\b.*\b(?:protect\w*|install\w*|address\w*)\b|\bwhat steps (?:are required|I need to take)\b", re.IGNORECASE)
_SETTING = re.compile(r"To be protected, apply the fix as follows", re.IGNORECASE)
_NO = re.compile(r"\W*(?:No\b|For systems with KB)")
_STACK = re.compile(r"Windows Server 2016 or older.*install both the Servicing Stack Update", re.IGNORECASE)
_END = re.compile(r"(?<=[.?!])\**\s+")
# Answers that begin with yes and are about releases before Windows 10 only.
_OLD_ONLY = {"2016-3375", "2017-0008"}
# Flaws whose document does not say it in one of these forms, with the page that does.
_BY_HAND = {
    # learn.microsoft.com/exchange/plan-and-deploy/post-installation-tasks/security-best-practices/exchange-extended-protection:
    # an update of Exchange does not protect while Extended Protection is off. Cumulative update 14 switches it on, and an
    # administrator can switch it off again.
    "2024-21410": "Extended Protection has to be on for every virtual directory of Exchange. The build does not show whether it is",
}
MAX_WORDS = 400


def step(flaw: Flaw) -> str:
    """The sentence that says that more than the update is needed, "" when there is none."""
    if flaw.id in _OLD_ONLY:
        return ""
    if flaw.id in _BY_HAND:
        return _BY_HAND[flaw.id]
    for text in (*flaw.answers, *flaw.mitigations):
        sentences = _END.split(text)
        for i, sentence in enumerate(sentences):
            if _OFF.search(sentence) and not _PART.search(sentence) or _SETTING.search(sentence):
                return _cut(sentences[i:])
            if sentence.rstrip("* ").endswith("?") and _MORE.search(sentence):
                answer = sentences[i + 1 :]
                if answer and not _NO.match(answer[0]) and not any(map(_STACK.search, answer)):
                    return _cut(answer)
    return ""


def needs_stack(flaw: Flaw) -> bool:
    """Whether Microsoft says that Server 2016 needs the servicing stack as well, which no build of Windows shows."""
    return any(_STACK.search(sentence) for text in flaw.answers for sentence in _END.split(text))


def _cut(sentences: list[str]) -> str:
    text = " ".join(" ".join(sentences[:4]).split())
    return text if len(text) <= MAX_WORDS else text[:MAX_WORDS].rsplit(" ", 1)[0] + " ..."
