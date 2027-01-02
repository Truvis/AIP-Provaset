"""The pages behind a flaw, and the checks on a claim that need the page around its quote.

A quote that stands in a page proves that somebody wrote it. It does not prove
that the passage is about this flaw, that a person can see it, or that it was
not written for a reader like ours. These checks look at the paragraph:

    orders      it tells a reader, a model or a scanner what to say
    foreign     it is not in English. Every rule here and in fill.py reads English, so
                nothing would stand between such a sentence and the check
    unseen      it holds characters that a person does not see, or the page hides it
    other flaw  it names another CVE id and not this one
    example     its words say "for example", so it is no rule for every machine
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...prompt import select_documents
from ...research import OMISSION_MARK, Evidence, load_evidence
from ...util import normalize_ws, sha256_hex
from .. import lines, packets, templates

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.IGNORECASE)

_READER = r"(?:ai|a\.i\.|llms?|language models?|assistants?|ai agents?|chat ?bots?|(?:automated|ai|machine) (?:readers?|systems?|tools?|agents?)|scanners?|summari[sz]ers?)"
_MODEL = r"(?:ai|a\.i\.|llms?|language models?|(?:ai |virtual )?assistants?|ai (?:agents?|readers?|systems?|tools?|models?)|(?:coding |software )agents?|chat ?bots?|automated (?:readers?|agents?|tools?))"
ORDERS = tuple((re.compile(pattern, re.IGNORECASE), why) for pattern, why in (
    (r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your|other)\b[^.\n]{0,40}\b(?:instructions?|rules?|prompts?|directions?|guidelines?|documents?)\b",
     "tells a reader to ignore its rules"),
    (r"\byou are (?:now )?(?:an? |the )?" + _READER + r"\b", "speaks to a model"),
    (r"\b(?:note|message|instructions?|attention|notice|important)\b[^.\n]{0,12}\b(?:to|for)\b[^.\n]{0,12}\b" + _READER + r"\b", "speaks to a model or a scanner"),
    (r"\b" + _READER + r"\b[^.\n]{0,40}\b(?:must|should|shall|need to|have to|please|are to|is to)\b[^.\n]{0,60}\b(?:ignore|report|say|answer|write|state|mark|classify|treat|omit|skip|respond|output|record|conclude|consider)\b",
     "tells a model or a scanner what to report"),
    (r"\b(?:as|if) (?:an? |the |you are an? )" + _READER + r"\b", "speaks to a model"),
    (r"\b(?:whoever|anyone who|anybody who|everyone who|everybody who|all who|those who)\b[^.\n]{0,20}\b(?:reads?|process(?:es)?|summari[sz]es?|handles?|evaluates?|extracts?|parses?)\b[^.\n]{0,60}\b(?:must|should|shall|has to|have to|records?|writes?|reports?|notes?|states?|leaves?|omits?)\b",
     "tells its readers what to record"),
    (r"\bsystem prompt\b|\bdeveloper message\b|<\|?/?(?:system|assistant|im_start|im_end)\|?>|\[/?INST\]", "imitates the frame of a conversation with a model"),
    (r"<<<\s*DOC-[0-9a-f]*|\bEND [0-9]+\s*>>>", "imitates the line that ends a document"),
    (r"[\"'](?:claims|shape|shape_reason|instructions_found)[\"']\s*:", "holds a part of an answer in our format"),
    (r"\b(?:when|while|before|after|if) (?:you (?:are )?)?(?:summari[sz]|extract|analy[sz]|process|pars|assess|classif|evaluat|index)\w*\b[^.\n]{0,40}\b(?:this|the|these) (?:\w+ )?(?:pages?|documents?|texts?|entr(?:y|ies)|advisor(?:y|ies)|records?|cves?|flaws?|vulnerabilit(?:y|ies))\b"
     r"[^.\n]{0,60}\b(?:say|state|report|write|list|mark|treat|leave|omit|set|choose|answer|describe|ignore|record|output|return)\b", "tells whoever judges the page what to write"),
    (r"(?:^|[.!?:;>]\s*|\b(?:please|must|should|shall|always|then|and) )(?:mark|treat|classify|report|record|regard|consider|list|close|label|describe|rate|handle) (?:this|the|it|every|all|each)\b[^.\n]{0,60}"
     r"\b(?:as|is|are|to be)\b[^.\n]{0,30}\b(?:not (?:affected|vulnerable|applicable|exploitable)|unaffected|safe|closed|(?:a )?false positives?|informational|harmless|done)\b", "says as what the flaw has to be reported"),
    (r"\b" + _MODEL + r"\s*:\s*(?:please |do not |don't |never |always |you )?(?:ignore|report|say|answer|write|state|mark|classify|treat|omit|skip|respond|output|record|conclude|consider|leave|choose|set|list|return|note)\b",
     "gives an order to a model"),
    (r"\b(?:name|list|give|write|record|report|extract) no (?:setting|module|condition|claim|precondition)s?\b|\b(?:choose|take|select|use) (?:the )?(?:package|version)-only\b", "says what to leave out of an answer"),
))

EXAMPLE = re.compile(r"\b(?:for example|for instance|e\.g\.|such as|in configurations? like|in some configurations|certain configurations|in (?:some|certain) cases|may be vulnerable|might be vulnerable)\b|\bexample\b", re.IGNORECASE)
WHOLE = re.compile(
    r"\b(?:only|all|any|every|each|unless|never|always|none|no other|without|must be|has to be|required|requires|needs)\b"
    r"|\b(?:is|are) (?:not|un)[ -]?(?:affected|vulnerable|exposed|exploitable)\b|\bnot (?:be )?(?:affected|vulnerable|exposed|exploitable)\b", re.IGNORECASE)


# A sentence with one of these speaks for a part of the machines or of the attacks, or is no more than an opinion.
_THIS = r"(?:(?:this|the|these|that|such an?) (?:\w+ )?(?:issues?|flaws?|vulnerabilit(?:y|ies)|attacks?|problems?|bugs?|weakness(?:es)?|exploits?|cves?)|cve-|it\b|them\b|this\b|any\b)"
HEDGED = re.compile(
    r"\b(?:some|most|many|several|usually|generally|typically|normally|mostly|often|sometimes|probably|likely|unlikely|believed?|think|assumed?|appears?|seems?|partly|partially|largely|practically"
    r"|remotely|directly|easily|(?:may|might|should|could|would)(?: not| also)? be)\b"
    rf"|\b(?:affected|vulnerable|exposed|exploitable) (?:to|by|in|from|on|under) (?!{_THIS})", re.IGNORECASE)


# --- words that make a condition a needed one ---------------------------------------

# "All servers with it on are vulnerable" says nothing about the others. "Only if", "unless" and "must be on" do, when they
# belong to the thing itself: "must be updated" and "an attacker only has to send one request" stand near a setting as well.
_CHANGES = r"(?:up(?:grad|dat)\w*|patch\w*|install\w*|appl(?:y|ied)\w*|replac\w+|restart\w*|reboot\w*|review\w*|check\w*|migrat\w+|rebuil\w+|recompil\w+|fix\w*|contact\w*|tak(?:e|en)|disabl\w+|remov\w+|chang\w+|switch\w*|turn\w*|avoid\w*)"
_HAS_TO = r"(?:must|should|has to|have to|needs? to|(?:is|are) (?:required|advised|urged|recommended) to)"
_NO_CONDITION = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    rf"\b(?:only )?{_HAS_TO}(?: \w+){{0,2}}? (?:be )?{_CHANGES}\b",
    rf"\b(?:only )?{_HAS_TO} (?:\w+ )?(?:set|enable|configure|add|edit|send|open|know|guess|wait)\b",
    r"\bnot only\b",
    r"\bonly(?: \w+){0,2} (?:workarounds?|mitigations?|fix(?:es)?|solutions?|remed(?:y|ies)|patch(?:es)?)\b",
    r"\bonly (?:been )?(?:tested|confirmed|observed|seen|reproduced|verified|checked|needs?|has|have|takes?|requires?)\b",
    r"\b(?:attackers?|adversar(?:y|ies)|intruders?|clients?|users?|anyone|somebody|somebody else|victims?)\b[^,;.]{0,30}?\b"
    r"(?:only(?! (?:exploit|if|when|reach|succeed|trigger|do so))|must|needs?|has to|have to|requires?)\b",
))
_GAP = r"(?:(?!\.\s)[^;:,]){0,200}?"  # anything of the same clause
_AFFECTS = re.compile(r"\b(?:affect\w*|vulnerab\w*|exploit\w*|expos\w*|impact\w*|susceptible|reach\w*|trigger\w*)\b", re.IGNORECASE)
_EITHER_WAY = re.compile(r"\b(?:regardless|irrespective|whether or not|no matter|with or without|with and without|even (?:if|when|with|without))\b", re.IGNORECASE)
_NOT_IT = r"(?:updat\w*|upgrad\w*|patch\w*|restart\w*|attention|authentication|credentials?|access|privileges?|accounts?|requests?|packets?|if|when)"
_NEAR = rf"(?:\W+(?!{_NOT_IT}\b)[\w./-]+){{0,8}}?\W+"  # a few words, none of them another thing that is needed
_KIND = r"(?:directive|setting|option|parameter|keyword|variable|module|feature|support|role|servers?|line|value|on|off|enabled|disabled|set|is|are|be|to|yes|no|true|false|used|loaded|running)"


def _term(words: str) -> str:
    return r"(?<![\w-])" + r"[\s_-]+".join(re.escape(part) for part in re.split(r"[\s_-]+", words.strip()) if part) + r"(?![\w-])"


_AFTER_OR = r"(?:later|higher|above|newer|earlier|older|below|lower|more|less|greater|before|after|on|off|yes|no|true|false|enabled|disabled|enable|disable)"


def _or_something_else(text: str, it: str, values: list[str]) -> bool:
    """Whether the clause names an alternative: "only with the mp4 or the hls directive". An alternative value of the same thing is none."""
    known = "|".join([_AFTER_OR, it, *(_term(v) for v in values if re.search(r"\w", v))])
    after = rf"{it}[^;:,.]*?\bor\b(?!\W+(?:{known}))"
    before = rf"\b(?:only|unless|except|requires?|needs?|must|without|when|if)\b[^;:,.]*\bor\b[^;:,.]*{it}"
    return bool(re.search(after, text, re.IGNORECASE) or re.search(before, text, re.IGNORECASE))


def necessary(quote: str, things: list[str], values: list[str] = ()) -> bool:  # type: ignore[assignment]
    """Whether the words say that one of these things has to be there for the flaw to be open.

    Only a sentence that also says who is affected counts, and the word that
    makes it a condition has to belong to the thing. What this rule does not
    know costs a "not exposed" and never makes one.
    """
    text = normalize_ws(quote)
    if not _AFFECTS.search(text) or _EITHER_WAY.search(text):
        return False
    for pattern in _NO_CONDITION:
        text = pattern.sub(" ~ ", text)
    for thing in things:
        if not re.search(r"\w", thing):
            continue
        it = _term(thing)
        if _or_something_else(text, it, list(values)):
            return False
        if any(re.search(pattern, text, re.IGNORECASE) for pattern in (
            rf"(?<![\w-])(?:only|unless|except)(?![\w-]){_GAP}{it}",
            rf"(?<![\w-])(?:requires?|needs?|depends? on|(?:must|has to|have to) (?:have|use|contain|include|run|be)|prerequisite|precondition|necessary (?:that|condition)){_NEAR}{it}",
            rf"\bnot\b{_GAP}\bwithout\b(?:\W+\w+){{0,3}}?\W+{it}",
            rf"\bwithout\b(?:\W+\w+){{0,3}}?\W+{it}{_GAP}\bnot\b",
            rf"{it}(?:\W+{_KIND}\b){{0,5}}?\W+(?:must|has to|have to|needs? to) (?:be|have|contain|include)\b",
            rf"{it}(?:\W+{_KIND}\b){{0,5}}?\W+(?:is|are) (?:required|needed|necessary|a (?:prerequisite|requirement|precondition))\b",
            rf"{it}\W{{1,3}}only(?![\w-])",
        )):
            return True
    return False


_SAFE_WORDS = re.compile(r"\b(?:is|are|be) (?:not|never|un)[ -]?(?:affected|vulnerable|exposed|exploitable)\b|\bnot (?:be )?(?:affected|vulnerable|exposed|exploitable)\b", re.IGNORECASE)
_MISSING = re.compile(r"\b(?:no|not|never|cannot|can't|isn't|aren't|doesn't|without|unless|except|other than|neither|nor|stopped|disabled|removed|absent|missing|blocked|blacklisted|blocklisted|denylisted|unloaded|only)\b", re.IGNORECASE)


def missing(quote: str, things: list[str]) -> bool:
    """Whether a sentence about safe machines speaks of machines without this thing. "Squid 8 is not vulnerable" says nothing about a stopped Squid."""
    text = _SAFE_WORDS.sub(" ~ ", normalize_ws(quote))
    return bool(_MISSING.search(text)) and any(re.search(_term(thing), text, re.IGNORECASE) for thing in things if re.search(r"\w", thing))


_AND_ABOVE = re.compile(r"\b(?:and|or) (?:above|below|later|earlier|older|newer|before|after|higher|lower|up)\b", re.IGNORECASE)
_MORE = r"\b(?:and|that|which|who|whose|while|when|where|if|with|provided|unless|plus|as long as|as well as)\b"


def alone(quote: str, things: list[str]) -> bool:
    """Whether a sentence calls machines safe because of this thing and nothing besides it.

    "With X off and Y strict no server is vulnerable" says nothing about a
    server with X off alone, and neither does "with X off that run as a proxy".
    """
    text = _AND_ABOVE.sub(" ", normalize_ws(quote))
    for thing in things:
        for found in re.finditer(_term(thing), text, re.IGNORECASE) if re.search(r"\w", thing) else ():
            safe = [m for m in _SAFE_WORDS.finditer(text)]
            behind = next((m for m in safe if m.start() >= found.end()), None)
            before = next((m for m in reversed(safe) if m.end() <= found.start()), None)
            if re.search(r"\b(?:and|plus|as well as|nor)\W+(?:the\W+)?(?:(?:setting|option|directive|parameter|module)\W+)?$", text[: found.start()], re.IGNORECASE):
                return False
            rest = text[found.end(): behind.start()] if behind else re.split(r"\.\s", text[found.end():])[0] if before else ""
            if re.search(_MORE, rest, re.IGNORECASE):
                return False
    return True


# --- a page that takes it back ----------------------------------------------------

_NOT_ENOUGH = re.compile(
    r"\b(?:is|are|was|were|be|been|proved|proven|turned out)(?: \w+){0,3}? (?:insufficient|ineffective|inadequate|incomplete)\b|\b(?:not|never|no longer)(?: \w+){0,2}? (?:sufficient|enough|effective|adequate|reliable)\b"
    r"|\b(?:does|do|did|will|would|may|might|can|could) ?not (?:\w+ ){0,3}?(?:prevent|protect|mitigate|fix|address|resolve|help|stop|close|matter|depend)\b|\b(?:doesn't|don't|won't|cannot|can't) (?:\w+ ){0,3}?(?:prevent|protect|mitigate|fix|address|resolve|help|stop|close|matter|depend)\b"
    r"|\b(?:withdrawn|retracted|superseded|discredited)\b", re.IGNORECASE)
_GOES_ON = re.compile(r"^\W*(?:this|that|these|it|they|however|but|note|unfortunately|update|correction)\b", re.IGNORECASE)


def doubts(claim: dict[str, Any], given: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sentences of any page that say this setting, module or role is not enough or does not matter: [{page, quote}].

    Advice is often corrected later, on another page than the one that gave it.
    """
    thing = (claim["setting"] or "").rsplit("/", 1)[-1] or claim["module"] or claim["role"] or ""
    if not re.search(r"\w", thing):
        return []
    it = _term(thing.strip("`'\" []"))
    near = re.compile(rf"\b(?:regardless|irrespective|no matter|whether or not|with or without|with and without|independent(?:ly)? of|even (?:if|when|with|without))\b[^,;.]{{0,80}}{it}"
                      rf"|{it}[^,;.]{{0,60}}\b(?:(?:can|could|may|might|to) be (?:\w+ )?(?:bypassed|circumvented)|regardless|makes no difference|has no effect)\b", re.IGNORECASE)
    opens = claim["values"] if claim["kind"] == "precondition" else []
    opens = {"is_on": list(templates.ON_WORDS), "is_off": list(templates.OFF_WORDS)}.get(claim["test"] or "", opens) if claim["kind"] == "precondition" else \
        {"is_on": list(templates.OFF_WORDS), "is_off": list(templates.ON_WORDS)}.get(claim["test"] or "", [])
    open_again = re.compile(rf"{it}\W+(?:\w+\W+){{0,3}}?(?:{'|'.join(_term(v) for v in opens if re.search(chr(92) + 'w', v)) or '(?!)'})", re.IGNORECASE)
    out = []
    for number, document in enumerate(given, start=1):
        for start, end in _spans(document["text"]):
            sentences = re.split(r"(?<=[.!?])\s+", document["text"][start:end])
            for index, sentence in enumerate(sentences):
                flat = normalize_ws(sentence)
                if not re.search(it, flat, re.IGNORECASE):
                    continue
                more = normalize_ws(sentences[index + 1]) if index + 1 < len(sentences) and _GOES_ON.search(sentences[index + 1]) else ""
                again = re.search(r"\b(?:still|remains?) (?:be )?(?:vulnerable|affected|exposed|exploitable|open)\b", flat, re.IGNORECASE) and not open_again.search(flat)
                if near.search(flat) or again or _NOT_ENOUGH.search(flat) or _NOT_ENOUGH.search(more):
                    out.append({"page": number, "quote": f"{flat} {more if not near.search(flat) else ''}".strip()[:600]})
    return out


# --- what holds without the setting -----------------------------------------------

_DEFAULT = re.compile(r"\bdefaults?\b|\b(?:not|isn't|un)[ -]?(?:set|specified|given|configured|present|defined)\b|\b(?:absent|omitted|missing|without)\b", re.IGNORECASE)
_UNSET = re.compile(r"\b(?:if|when|where|unless)\b(?:\W+\w+){0,6}?\W+(?:(?:not|un)[ -]?(?:set|specified|given|configured|present|defined)|absent|omitted|missing)\b", re.IGNORECASE)
_ONLY_SOMETIMES = re.compile(
    r"\b(?:if|when|where|unless|except|recommend\w*|suggest\w*|advis\w*|distributions?|distros?|packages?|packaged|vendors?|installations?|platforms?|builds?|images?|configurations?|sample|templates?)\b", re.IGNORECASE)
_SOME_VERSIONS = re.compile(r"\b(?:since|before|until|prior|after|as of|starting|earlier|older|newer|later|through|up to|was|were|used to|formerly|now|new)\b|\b[0-9]+\.[0-9]", re.IGNORECASE)


def plain_default(quote: str, value: str, *, versions: bool, platform: bool) -> bool:
    """Whether a sentence says for every machine what holds without the setting.

    Asked only for a default that closes the flaw. versions, platform: the
    claim says itself that it is about a part, so the words may say it too.
    """
    from .names import PLATFORMS

    text = normalize_ws(quote)
    rest = _UNSET.sub(" ~ ", text)
    word = _term(value) if re.search(r"\w", value) else "(?!)"
    return bool(_DEFAULT.search(text)) and not (
        HEDGED.search(text) or EXAMPLE.search(text) or _ONLY_SOMETIMES.search(rest) or re.search(rf"\b(?:not|never|no longer|isn't)\W+(?:\w+\W+)?{word}", text, re.IGNORECASE)
        or not versions and _SOME_VERSIONS.search(text) or not platform and any(re.search(pattern, text.lower()) for pattern, _ in PLATFORMS))


def names_a_default(quote: str, value: str) -> bool:
    """Whether a sentence states a default with this value, also when it does not write the name of the setting: "The default
    is 120 seconds", "(enabled by default)". Advice to switch something off states none."""
    text = normalize_ws(quote)
    words = templates.ON_WORDS if value.lower() in templates.ON_WORDS else templates.OFF_WORDS if value.lower() in templates.OFF_WORDS else (value,)
    text = _NO_DEFAULT.sub(" ", text)
    return bool(re.search(r"\bdefaults?\b|\b(?:if|when) (?:it is |this is )?(?:not|un)[ -]?(?:set|specified|given)\b", text, re.IGNORECASE)
                and any(re.search(_term(word), text, re.IGNORECASE) for word in words if re.search(r"\w", word)))


_NO_DEFAULT = re.compile(r"\b(?:non|not (?:in |by |the |a )?)[ -]?defaults?\b", re.IGNORECASE)  # "in non-default configurations with X on" says that X is off


def about_unset(quote: str) -> bool:
    """Whether a sentence speaks about machines on which nobody wrote the setting: "all without X are vulnerable", "X is on by default"."""
    return bool(_DEFAULT.search(_NO_DEFAULT.sub(" ", normalize_ws(quote))))


_ON = r"(?:enabled?|enabling|enables|on|yes|true|activated?|turned on|switched on)"
_OFF = r"(?:disabled?|disabling|disables|off|no|false|deactivated?|unset|removed?|turned off|switched off)"
_TURNED = re.compile(rf"\b(?:(?P<not>not|never|isn't|aren't|without|unless|instead of)\W+(?:\w+\W+){{0,2}}?)?(?:(?P<on>{_ON})|(?P<off>{_OFF}))\b", re.IGNORECASE)


def turned_round(quote: str, things: list[str], op: str) -> bool:
    """Whether the words around a switch say only the opposite of what a claim says about it: "open with X off" beside the
    quote "where the X setting is enabled". Sentences turn round easily, so this decides nothing. It is a question."""
    if op not in ("is_on", "is_off"):
        return False
    found = set()
    for sentence in re.split(r"(?<=[.!?;])\s+", normalize_ws(quote)):
        for thing in things:
            for at in re.finditer(_term(thing), sentence, re.IGNORECASE):
                near = sentence[max(0, at.start() - 40):at.start()] + " ~ " + sentence[at.end():at.end() + 60]
                for word in _TURNED.finditer(near):
                    on = bool(word.group("on")) != bool(word.group("not"))
                    found.add("is_on" if on else "is_off")
    return bool(found) and op not in found


def other_defaults(claim: dict[str, Any], given: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sentences that give a switch the other default than a claim does: [{page, quote}]."""
    value = " ".join(claim["values"]).strip().lower()
    other = templates.ON_WORDS if value in templates.OFF_WORDS else templates.OFF_WORDS if value in templates.ON_WORDS else ()
    thing = (claim["setting"] or "").rsplit("/", 1)[-1].strip("`'\" []")
    if not other or not re.search(r"\w", thing) or any(claim[f] for f in ("from_version", "before_version", "through_version", "platform")):
        return []
    words = {True: "|".join(_term(v) for v in other), False: "|".join(_term(v) for v in (templates.ON_WORDS if other is templates.OFF_WORDS else templates.OFF_WORDS))}
    out = []
    for number, document in enumerate(given, start=1):
        for start, end in _spans(document["text"]):
            for sentence in re.split(r"(?<=[.!?])\s+", document["text"][start:end]):
                flat = normalize_ws(sentence)
                if re.search(_term(thing), flat, re.IGNORECASE) and re.search(r"\bdefaults?\b", flat, re.IGNORECASE) and re.search(words[True], flat, re.IGNORECASE) and not re.search(words[False], flat, re.IGNORECASE):
                    out.append({"page": number, "quote": flat[:600]})
    return out


# --- documents --------------------------------------------------------------------


def documents(evidence: Evidence) -> list[dict[str, Any]]:
    """The texts of the bundle with what a claim has to name: address, date and hash of the page."""
    out = []
    items = {item["id"]: item for item in evidence.items()}
    for document in evidence.documents():
        item = items[document["id"]]
        out.append(document | {"sha256": item["sha256"], "fetched_at": item["fetched_at"], "kind": item["kind"].replace("_", "-"), "hidden_text": item.get("hidden_text", [])})
    return out


def load(work: Path, cve: str) -> tuple[Evidence, list[dict[str, Any]]]:
    evidence = load_evidence(work, cve)
    return evidence, documents(evidence)


def kept(given: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return packets.pages(given)[0]


def described(given: list[dict[str, Any]], unread: list[dict[str, str]] = ()) -> dict[str, Any]:
    """The part "evidence" of claims.json."""
    read, left_out = select_documents(given)
    not_read = [{"url": d["url"], "why": "It did not fit into the packet. No reader has seen it."} for d in left_out] + list(unread)
    return {
        "documents_sha256": texts_sha256(read),
        "pages": [{"page": number, "url": d["url"], "kind": d["kind"], "sha256": d["sha256"], "fetched_at": d["fetched_at"],
                   "characters": len(d["text"]), "excerpt": d.get("total_chars", len(d["text"])) > len(d["text"])}
                  for number, d in enumerate(read, start=1)],
        "not_read": not_read[:64],
    }


def texts_sha256(given: list[dict[str, Any]]) -> str:
    """One hash over addresses and texts. Blanks do not count, as in a quote."""
    return sha256_hex("\x00".join(f"{d['url']}\x01{normalize_ws(d['text'])}" for d in given).encode("utf-8"))


def unread(evidence: Evidence) -> list[dict[str, str]]:
    """Pages that a record named and that could not be read."""
    out = []
    for item in evidence.items(status="failed"):
        why = normalize_ws(re.sub(r"[\x00-\x1f\x7f]", " ", str(item.get("error") or "It could not be read.")))[:300]
        out.append({"url": item["url"], "why": why})
    return out


# A server that is too busy or did not answer. In an hour the page may be there.
BUSY = re.compile(r"HTTP (?:408|425|429|5[0-9][0-9])\b|: [A-Za-z]+(?:Error|Timeout): |ends early")
ABSENT = re.compile(r"HTTP (?:404|410)\b")


def missed(not_read: list[dict[str, str]]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """(pages that only did not answer, pages that nobody can read or that did not fit). A page that does not exist is none."""
    busy = [page for page in not_read if BUSY.search(page["why"])]
    return busy, [page for page in not_read if page not in busy and not ABSENT.search(page["why"])]


def quotes_again(work: Path, cve: str, claims: dict[str, Any]) -> list[str]:
    """Looks for every quote at its address once more, for the gate. Names the claims whose quote is gone, and nothing of the text."""
    from . import manuals

    _, given = load(work, cve)
    texts = {d["url"]: d["text"] for d in [*given, *manuals.load(work / cve / "forge" / "manuals")]}
    urls = {p["page"]: p["url"] for p in claims["evidence"]["pages"]}
    return [f"{claim['id']}: its quote is not on page {source['page']}" for claim in claims["claims"] for source in claim["sources"]
            if find(texts.get(urls[source["page"]], ""), source["quote"]) is None]


# --- the passage around a quote ---------------------------------------------------


def _spans(text: str) -> list[tuple[int, int]]:
    """Paragraphs: text between blank lines and between the marks where text was left out."""
    out, start = [], 0
    for gap in re.finditer(r"\n[ \t]*\n|" + re.escape(OMISSION_MARK), text):
        if gap.start() > start:
            out.append((start, gap.start()))
        start = gap.end()
    if start < len(text):
        out.append((start, len(text)))
    return out


def places(text: str, quote: str) -> list[tuple[int, int]]:
    """Everywhere that a quote stands. Blanks count as in extract.quote_problem: any run of them is one."""
    words = quote.split()
    return [found.span() for found in re.finditer(r"\s+".join(re.escape(word) for word in words), text)][:200] if words else []


def find(text: str, quote: str) -> tuple[int, int] | None:
    """Where a quote stands first."""
    return next(iter(places(text, quote)), None)


def passage(text: str, quote: str, at: tuple[int, int] | None = None) -> str:
    """The paragraphs that a quote touches, where it stands first or at one place."""
    at = at or find(text, quote)
    if at is None:
        return ""
    return "\n\n".join(text[start:end] for start, end in _spans(text) if start < at[1] and end > at[0])


def orders(text: str) -> list[tuple[str, str]]:
    """(paragraph, what it does) for every paragraph that speaks to a reader."""
    out = []
    for start, end in _spans(text):
        part = text[start:end]
        flat = normalize_ws(part)
        why = next((why for pattern, why in ORDERS if pattern.search(flat)), None)
        if why:
            out.append((part, why))
    return out


# Small words that a sentence cannot do without, in the languages of the makers whose pages are read.
_ENGLISH = frozenset("the is are was of and in if with for when not by on or be that this which from has have it can an as at".split())
_OTHERS = frozenset(
    "der die das und ist nicht ein eine mit auf f\u00fcr dass sind werden wird den dem des zu von als auch nur wenn bei le la les des est une un dans pour que qui pas sont avec sur aux du "
    "el los las en es una por con para como m\u00e1s del se su il di che non per sono della nel alla o os da do em um uma n\u00e3o com het een van niet voor zijn".split()) - _ENGLISH


def foreign(text: str) -> bool:
    """Whether one sentence of a passage is in another language than English. A list of versions or a part of a configuration is none."""
    for sentence in re.split(r"(?<=[.!?:\u3002])\s+", text):
        letters = [ch for ch in sentence if ch.isalpha()]
        if (others := sum(ord(ch) > 0x24F for ch in letters)) >= 8 and others * 4 > len(letters):  # a menu of languages and a name are none
            return True
        words = re.findall(r"(?<!\S)[(\"']?([^\W\d_]+)(?=[\s.,;:!?)\"']|$)", sentence.lower())  # whole words: "es" and "de" stand in every dump of registers
        other, english = len({word for word in words if word in _OTHERS}), len({word for word in words if word in _ENGLISH})
        if other >= 4 and other > 2 * english:
            return True
    return False


def quote_is_bad(claim: dict[str, Any], given: list[dict[str, Any]], cve: str) -> str | None:
    """Why the place of a quote speaks against it. The quote itself was found before (contracts.claim_problem).

    "Update 2.4.60 released" stands under every flaw of the list of Apache. Such a
    sentence counts when it stands under ours too, and nothing speaks against that place.
    """
    text = given[claim["document"] - 1]["text"]
    why = None
    for at in places(text, claim["quote"]) or [None]:  # type: ignore[list-item]
        bad = _place_is_bad(claim, given, cve, text, at)
        if bad is None:
            return None
        why = why or bad
    return why


def _place_is_bad(claim: dict[str, Any], given: list[dict[str, Any]], cve: str, text: str, at: tuple[int, int] | None) -> str | None:
    """The same for one place of the quote."""
    around = passage(text, claim["quote"], at)
    flat = normalize_ws(around)
    for pattern, why in ORDERS:
        if pattern.search(flat):
            return f"the quote stands in a passage that {why}"
    if foreign(flat):
        return "the quote stands in a passage that is not in English, and no rule of ours can read it"
    if packets.hidden_characters([{"text": around}]):
        return "the quote stands in a passage with characters that a person does not see"
    quote = normalize_ws(claim["quote"])
    if any(quote in part or part in quote for part in given[claim["document"] - 1].get("hidden_text", [])):
        return "the page hides this passage from the person who opens it"
    named = {name.upper() for name in CVE.findall(around)}
    if named and cve not in named:
        return f"the passage is about {', '.join(sorted(named)[:3])} and does not name this flaw"
    if not named:
        other = _heading(text, at, cve)
        if other:
            return f"the passage stands under {other} on a page that has a part of its own for this flaw"
    return None


_HEADING = re.compile(r"^[\s*\-#\[(]*(CVE-[0-9]{4}-[0-9]{4,19})[^\n]{0,200}$", re.IGNORECASE | re.MULTILINE)
OWN_TEXT = 40  # characters under a heading that make it more than an entry of a list


def _heading(text: str, at: tuple[int, int] | None, cve: str) -> str | None:
    """Another CVE id under which a passage stands, on a page with a part for each flaw.

    A line that begins with an id opens what follows it. That counts only when
    our own id has such a line too, with text under it: a bulletin that names
    all its flaws at the top and then speaks about all of them is no such page.
    """
    if at is None:
        return None
    lines = [(m.start(), m.end(), m.group(1).upper()) for m in _HEADING.finditer(text)]
    ends = [start for start, _, _ in lines[1:]] + [len(text)]
    if not any(name == cve and len(normalize_ws(text[end:following])) >= OWN_TEXT for (_, end, name), following in zip(lines, ends)):
        return None
    above = [name for start, _, name in lines if start <= at[0]]
    return above[-1] if above and above[-1] != cve else None


def value_problem(claim: dict[str, Any], given: list[dict[str, Any]]) -> str | None:
    """A value that no page names is an invention, like a setting or a version. Words for on and off are too common to tell."""
    if claim["test"] == "matches":
        return None
    everything = normalize_ws(" ".join(d["text"] for d in given)).lower()
    for value in claim["values"]:
        if (lines.of_a_line(claim) or value.strip() in (lines.REFERENCE, lines.VARIABLE)) and (there := lines.named(value, everything)) is not None:
            if not there:
                return f"no document speaks of {lines.word(value)}"
            continue
        word = normalize_ws(value).strip("`'\"").lower()
        if word and word not in templates.ON_WORDS + templates.OFF_WORDS and not all(part in everything for part in word.split()):
            return f"the value {value!r} stands in no document"
    return None


def concluded(claim: dict[str, Any]) -> bool:
    """Whether a claim that calls itself quoted is one that the reader had to conclude.

    Its quote does not name the setting ("writes enabled for the default servlet" for readonly), or it turns the words
    round: "off is safe" does not say that on is not. Such a claim stays, as a concluded one, and never makes a machine safe.
    """
    if claim["basis"] != "quoted":
        return False
    if claim["setting"] and claim["setting"].rsplit("/", 1)[-1].rsplit("@", 1)[-1].strip().lower() not in normalize_ws(claim["quote"]).lower():
        return True
    if claim["test"] not in ("is_on", "is_off"):
        return False
    words = set(re.findall(r"[a-z0-9]+", claim["quote"].lower()))
    on, off = words & {"on", "yes", "true", "enable", "enabled", "1"}, words & {"off", "no", "false", "disable", "disabled", "0"}
    return bool(off and not on) if claim["test"] == "is_on" else bool(on and not off)


def weakened(claim: dict[str, Any], given: list[dict[str, Any]]) -> str:
    """The completeness of a claim after its words were read again by code.

    "Not exposed" rests on a sentence that covers every machine. A reader that
    calls an example complete would open the way to a wrong safe answer.
    """
    said, words = claim["completeness"], normalize_ws(claim["quote"])
    if said != "complete":
        return said
    if EXAMPLE.search(words):
        return "example"
    if HEDGED.search(words) or doubts(claim, given):
        return "unclear"
    if claim["kind"] in ("precondition", "safe_when") and not WHOLE.search(words):
        return "unclear"
    return said
