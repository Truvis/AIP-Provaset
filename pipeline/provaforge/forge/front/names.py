"""Names in one form, so that two readers who mean the same thing are found to agree.

A document says "OpenSSH server", a package is called openssh-server and the
command is sshd. Only names that programs.yaml or the lists here know are
changed. Everything else is compared as it stands, in lower case.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from ...util import normalize_ws
from .. import library, lines, templates

# How documents write the programs of programs.yaml. Only whole names count.
SPOKEN = {
    "openssh": "sshd", "openssh server": "sshd", "openssh daemon": "sshd", "ssh server": "sshd",
    "apache": "httpd", "apache httpd": "httpd", "apache http server": "httpd", "apache2": "httpd", "httpd": "httpd",
    "nginx open source": "nginx", "nginx oss": "nginx",
    "redis": "redis-server", "valkey": "redis-server", "valkey-server": "redis-server",
    "mongodb": "mongod", "mongodb server": "mongod",
    "bind": "named", "bind 9": "named", "bind9": "named", "webmin": "miniserv", "miniserv.pl": "miniserv",
    "docker": "dockerd", "docker engine": "dockerd", "docker daemon": "dockerd", "moby": "dockerd",
    "apache tomcat": "tomcat", "squid proxy": "squid", "squid cache": "squid", "php": "php-fpm", "inetutils-telnetd": "telnetd",
    "cups browsed": "cups-browsed",
}

PLATFORMS = (
    (r"\b(red ?hat enterprise linux|rhel)\b", "rhel"), (r"\bdebian\b", "debian"), (r"\bubuntu\b", "ubuntu"), (r"\balpine( linux)?\b", "alpine"),
    (r"\bfedora\b", "fedora"), (r"\b(suse|sles|opensuse)\b", "suse"), (r"\bamazon linux\b", "amazon"),
)
# The words that releases of Debian and Ubuntu go by.
RELEASE_WORDS = {
    "wheezy": "7", "jessie": "8", "stretch": "9", "precise": "12.04", "trusty": "14.04", "xenial": "16.04",
    "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14", "bionic": "18.04", "focal": "20.04",
    "jammy": "22.04", "noble": "24.04", "questing": "25.10", "resolute": "26.04",
}


@lru_cache(maxsize=1)
def _by_package() -> dict[str, str]:
    """Package name to program, for packages that only one program has."""
    found: dict[str, set[str]] = {}
    for name, entry in library.programs().items():
        for packages in entry["packages"].values():
            for package in packages:
                found.setdefault(package.lower(), set()).add(name)
        for other in entry["names"]:
            found.setdefault(other.lower(), set()).add(name)
    return {package: programs.pop() for package, programs in found.items() if len(programs) == 1}


def plain(text: str | None) -> str | None:
    """Lower case, single blanks, no marks around it. None and an empty text are the same."""
    out = normalize_ws(text or "").strip("`'\"").lower()
    return out or None


def program(text: str | None) -> str | None:
    word = plain(text)
    if word is None:
        return None
    if word in library.programs():
        return word
    word = re.sub(r"^(/usr)?(/local)?/s?bin/", "", word)
    return SPOKEN.get(word) or (word if word in library.programs() else _by_package().get(word, word))


def platform(text: str | None) -> str | None:
    """"Red Hat Enterprise Linux 9" and "RHEL 9" give rhel-9, "Debian bookworm" gives debian-12."""
    word = plain(text)
    if word is None:
        return None
    for pattern, name in PLATFORMS:
        if re.search(pattern, word):
            number = re.search(r"\b([0-9]+(?:\.[0-9]+)?)\b", word)
            if number:
                return f"{name}-{number.group(1)}"
            named = next((release for spoken, release in RELEASE_WORDS.items() if re.search(rf"\b{spoken}\b", word)), None)
            return f"{name}-{named}" if named else name
    return word


def setting(text: str | None) -> str | None:
    """The name of a setting for comparing. "[global] server role" and "global/server role" are the same."""
    word = plain(text)
    if word is None:
        return None
    section = re.match(r"^\[([^\]]+)\]\s*/?\s*(.+)$", word)
    if section:
        word = f"{section.group(1)}/{section.group(2)}"
    return re.sub(r"\s*/\s*", "/", word.rstrip(":;=")).strip()


def bare(key: str) -> str:
    """A setting without its section."""
    return key.rsplit("/", 1)[-1]


def value(text: str) -> str:
    """on, yes and true are one value, and so are off, no and false."""
    word = plain(text) or ""
    if word in templates.ON_WORDS:
        return "on"
    return "off" if word in templates.OFF_WORDS else word


def module(text: str | None) -> str | None:
    """esp4.ko and esp4 are one module of the kernel, algif-aead and algif_aead too, mod_dav and dav_module one of Apache."""
    word = plain(text)
    if word is None:
        return None
    word = word.removesuffix(".ko").replace("-", "_")
    return f"{word[4:]}_module" if word.startswith("mod_") else word


def letter(text: str | None) -> str | None:
    """The letter of a list of conditions, for comparing: "A" and "a" are one, "A.1" is a list that is an entry of the list A."""
    word = re.sub(r"[^a-z0-9.]", "", (text or "").lower()).strip(".")
    return word if re.fullmatch(r"[a-z]{1,2}[0-9]{0,2}(?:[.][a-z0-9]{1,3}){0,2}", word) else None


def values(claim: dict[str, Any]) -> tuple[str, ...]:
    """The values that a claim compares with. A switch has none: is_on says everything."""
    if claim["test"] in ("is_on", "is_off", "is_set", "is_not_set", "is_not_empty"):
        return ()
    if claim["test"] == "matches":
        return tuple(sorted(claim["values"]))
    if lines.of_a_line(claim):  # "$1" and "a back reference" are one, and "On" in a line is no switch
        return tuple(sorted({lines.word(v) for v in claim["values"]}))
    return tuple(sorted({value(v) for v in claim["values"]}))


def test(claim: dict[str, Any]) -> tuple[str | None, tuple[str, ...]]:
    """Operator and values. "equals yes" is the same as "is on"."""
    op, given = claim["test"], values(claim)
    if lines.of_a_line(claim):
        return f"{op} in word {claim['argument']}", given
    if op == "equals" and given == ("on",):
        return "is_on", ()
    if op == "equals" and given == ("off",):
        return "is_off", ()
    return op, given


SAMBA = ("smbd", "nmbd", "winbindd", "samba")


@lru_cache(maxsize=1)
def _share_settings() -> frozenset[str]:
    import yaml

    return frozenset(yaml.safe_load((Path(__file__).resolve().parent / "share_settings.yaml").read_text(encoding="utf-8"))["settings"])


def in_a_share(name: str) -> bool:
    """Whether Samba takes a setting in the section of a share, so that [global] alone does not say what holds."""
    word = normalize_ws(name).lower()
    return ":" in word or word in _share_settings()


def key_for(program_name: str | None, name: str) -> str:
    """The name of a setting as the scanner's reader of that program wants it."""
    name = normalize_ws(name).strip("`'\"").rstrip(":;=").strip()
    section = re.match(r"^\[([^\]]+)\]\s*/?\s*(.+)$", name)
    if section:
        name = f"{section.group(1)}/{section.group(2)}"
    name = re.sub(r"\s*/\s*", "/", name)
    if program_name in ("sshd", "nginx", "httpd", "squid", "redis-server"):
        return name.lower()
    if program_name in SAMBA:
        if "/" in name:
            return name.lower()
        return f"*/{name.lower()}" if in_a_share(name) else f"global/{name.lower()}"
    return name
