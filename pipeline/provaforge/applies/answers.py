"""What an answer of a reader does on a machine, so that two of them can be compared by code, and the more open one can be made.

An answer is a list of groups. All of them have to be there, and of a group one condition is enough. Two answers are the same when
they let a flaw in on the same machines, whatever their conditions are called. "Somebody does something" is one thing for every
machine, because none can show it.
"""

from __future__ import annotations

import itertools
import json
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..util import read_json
from . import rules

Groups = list[list[str]]
Conditions = dict[str, dict[str, Any]]
PERSON, UNREAD = "?", "!"
CALM = ("protected", "not_in_use")
UNKNOWN = "what-else-it-takes"  # the condition for what nobody has found out
# A flaw that takes nothing but its version. The file wants a condition, and this one is there wherever the line holds: "Yes".
VERSION_ALONE = "the-version-alone"
ALWAYS: dict[str, Any] = {
    "condition": VERSION_ALONE, "shape": "build-part", "fact": {"fact": "build"}, "open": ["read"], "shut": ["another"], "asks": "The program has the version with the flaw", "shown": "version {value}",
    "true": "Nothing else is needed.", "false": "The version is another one.", "unread": "The version could not be read.", "word": "only_if",
    "sources": [{"url": "https://security-tracker.debian.org/tracker/", "says": "the version that has the flaw"}], "read_by": ["reader"], "checked_by": [], "proven": None, "approved_by": None,
}
_ID = re.compile(r"[a-z0-9-]{3,60}")

# What a condition about a program can ask, in words for a reader: the value that it gives, and what it is.
QUESTIONS: dict[str, tuple[str, str]] = {
    "pkg_any": ("some, none", 'is one of these packages installed: {"fact": "pkg_any", "names": ["openssh-server"]}, a * stands for anything'),
    "instances": ("the value of the setting, no server", 'a setting of every running server: {"fact": "instances", "name": "sshd", "key": "permittunnel"}, servers: '),
    "settings": ("some, none", 'one of these single settings: {"fact": "settings", "name": ...}: '),
    "library_users": ("some, none", 'does a program run that uses this library package: {"fact": "library_users", "name": "libcurl4"}'),
    "accounts": ("some, none", "is somebody here who is not root. Exists: `account-here`"),
    "rights": ("some, none", 'has a container or a program without root one of these rights: {"fact": "rights", "names": ["CAP_NET_ADMIN"]}'),
    "applets": ("runs, none", 'does this part of busybox run: {"fact": "applets", "names": ["httpd"]}'),
    "mounts": ("mounted, by a user, on demand, none", 'is such a file system mounted: {"fact": "mounts", "names": ["ntfs"]}'),
    "disk_options": ("on, off", 'is a feature of ext4 on: {"fact": "disk_options", "names": ["verity"]}'),
    "sysctl": ("its value", 'a setting of the kernel: {"fact": "sysctl", "key": "fs.protected_symlinks"}'),
    "virt": ("kvm, xen, microsoft, vmware, other, none", "what the machine runs on"),
    "boot": ("some, none, or on, off", 'how it starts: {"fact": "boot", "name": ...}: '),
    "lsm": ("on, off", 'a module that guards programs: {"fact": "lsm", "name": ...}: '),
    "devices": ("some, none", 'is there such a device: {"fact": "devices", "name": ...}: '),
    "file_mode": ("root only, accounts, none", 'who may open something: {"fact": "file_mode", "name": ...}: '),
    "net_setup": ("some, none", 'a tunnel or a card: {"fact": "net_setup", "name": ...}: '),
}
# What only a reader of the kernel is told. That a part is there and who can have it loaded is asked with `kernel-has-the-part`, which exists.
OF_THE_KERNEL: dict[str, tuple[str, str]] = {
    "kernel_config": ("y, m, not set, not named", 'how the kernel was built: {"fact": "kernel_config", "name": "SCHED_CORE"}, the name without CONFIG_ and as it stands in these files'),
    "kernel_service": ("some, none", 'does a server of the kernel run: {"fact": "kernel_service", "name": ...}: '),
}
KERNEL = "linux"
# The others are about the kernel, or about a version as a whole, which no reader of a program has to ask.
_SETTINGS_OF_KERNEL = ("sysctl", "lsm", "file_mode")  # a program can need them too
OF_KERNEL = ("kernel_config", "kernel_part", "kmod", "kernel_service", "bpf_programs", "build")
# The program behind the name of a server in the fact "instances". A name that is not here is that of the program.
PROGRAMS = {"sshd": "openssh", "rsyslogd": "rsyslog", "avahi-daemon": "avahi", "mariadbd": "mariadb"}
_FOR = {"applets": {"busybox"}, "disk_options": {"e2fsprogs", KERNEL}, "boot": {"grub2", "shim", "efivar", "dracut"}, "file_mode": {KERNEL}, "net_setup": {KERNEL}, "devices": {KERNEL, "bluez", "wpa", "alsa-lib", "cryptsetup", "lvm2", "qemu"}, "mounts": {KERNEL, "util-linux", "ntfs-3g", "nfs-utils", "squashfs-tools", "fuse3", "samba", "e2fsprogs"}}


def shapes_of(fact: str) -> list[str]:
    return [shape for shape, facts in rules.SHAPES.items() if fact in facts and (not shape.startswith("kernel") or fact in _SETTINGS_OF_KERNEL or fact in OF_THE_KERNEL)]


def questions(programs: Iterable[str]) -> str:
    """The questions that a reader of these programs can use."""
    mine = set(programs)
    out = []
    for fact, (values, words) in (QUESTIONS | OF_THE_KERNEL if KERNEL in mine else QUESTIONS).items():
        if fact in _FOR and not _FOR[fact] & mine:
            continue
        names = ", ".join(rules.WORDS.get(fact, ()))
        if fact == "instances":
            servers = {server: getattr(rules, "SERVERS", {}).get(server, ()) for server in rules.WORDS[fact] if PROGRAMS.get(server, server) in mine}
            if not servers:
                continue
            names = "; ".join(f"{server} with {_keys(server, keys)}" if keys else f"{server} with every keyword of its settings, in small letters" for server, keys in servers.items())
        out.append(f"- shape {' or '.join(f'`{s}`' for s in shapes_of(fact))}: {words}{names}. Gives: {values}")
    out.append("- shape `person`: nothing is asked. Somebody has to do something, or a setting that no question here can read")
    return "\n".join(out)


def _keys(server: str, keys: Iterable[str]) -> str:
    """The keys of a server that has a closed list of them, those with the same values together."""
    by_values: dict[tuple[str, ...], list[str]] = {}
    for key in keys:
        by_values.setdefault(tuple(rules.server_values(server, key)), []).append(key)  # type: ignore[attr-defined]
    return ", and ".join(f"the keys {', '.join(some)} (values: {' / '.join(values)})" for values, some in by_values.items())


def question(fact: dict[str, Any]) -> str:
    """A question in a few words: instances sshd permittunnel."""
    return " ".join([fact["fact"], *([fact["name"]] if "name" in fact else []), *([fact["key"]] if "key" in fact else []), *([" ".join(fact["names"])] if "names" in fact else [])])


# --- the same and the more open one --------------------------------------------------------------


def _token(name: str, conditions: Conditions) -> str:
    c = conditions[name]
    if c["shape"] == "person":
        return PERSON
    if c["shape"] == "not-read-yet":
        return UNREAD
    return json.dumps([c["fact"], sorted(c["open"])], sort_keys=True)


def normal(groups: Groups, conditions: Conditions) -> frozenset[frozenset[str]]:
    """What an answer does, without names. A group that holds as soon as another one does is left out."""
    some = {frozenset(_token(name, conditions) for name in group) for group in groups}
    return frozenset(g for g in some if not any(other < g for other in some))


def same(a: Groups | None, b: Groups | None, conditions: Conditions) -> bool:
    if a is None or b is None:
        return a is b
    return normal(a, conditions) == normal(b, conditions)


def lets_in_as_much(a: Groups, b: Groups, conditions: Conditions) -> bool:
    """Whether a lets a flaw in wherever b does."""
    mine, theirs = normal(a, conditions), normal(b, conditions)
    return all(any(other <= group for other in theirs) for group in mine)


def calm(groups: Groups | None, conditions: Conditions, *, code: bool = False) -> bool:
    """Whether an answer can become "Protected" or "Not in use" on a machine: one of its groups is about facts alone, and says so.
    A group that code has added, such as the package that has to be installed, counts only when somebody asks for it."""
    return any(all("fact" in conditions[n] and conditions[n]["word"] in CALM and (code or conditions[n]["read_by"] != ["code"]) for n in group) for group in groups or ())


def _pick(names: Iterable[str], uses: Counter[str]) -> str:
    return min(names, key=lambda n: (-uses[n], n))


def more_open(some: list[Groups | None], conditions: Conditions, uses: Counter[str] | None = None) -> Groups:
    """The answer that lets a flaw in wherever one of these does. Where a reader could not tell, nothing calm is left, and when
    the file has no way to say it, nobody knows."""
    uses = uses or Counter()
    told = [groups for groups in some if groups is not None]
    if not told:
        return [[UNKNOWN]]
    have = [{_token(n, conditions): n for n in group} for group in told[0]]
    for other in told[1:]:
        pairs = []
        for mine, theirs in itertools.product(have, [{_token(n, conditions): n for n in group} for group in other]):
            one = dict(theirs)
            for token, name in mine.items():
                one[token] = _pick([name, one[token]], uses) if token in one else name
            pairs.append(one)
        have = pairs
    out: list[dict[str, str]] = []
    for group in have:
        if not any(set(other) < set(group) for other in have) and not any(set(other) == set(group) for other in out):
            out.append(group)
    unclear = [g for g in out if len(g) > 1 and (PERSON in g or UNREAD in g)]  # the machine cannot show one of several
    groups = [sorted(g.values()) for g in out if g not in unclear]
    if unclear and [UNKNOWN] not in groups:
        groups.append([UNKNOWN])
    if len(told) < len(some) and (calm(groups, conditions) or not groups):
        return [[UNKNOWN]]
    return sorted(groups)


def packed(groups: Groups) -> list[Any]:
    """In the form of the file: a group of one is its name."""
    return [g[0] if len(g) == 1 else g for g in groups]


def unpacked(takes: Iterable[Any]) -> Groups:
    return [[one] if isinstance(one, str) else list(one) for one in takes]


# --- what a reader writes ---------------------------------------------------------------------------


@dataclass
class Reading:
    """What one reader said about one flaw."""

    takes: dict[str, Groups | None]  # the first letter of each case to the answer
    way: str = ""
    needs: str = ""
    line: str = ""
    wrong: str = ""  # why the answer counts as "cannot tell"


@dataclass
class Heard:
    """Everything that one reader said."""

    flaws: dict[str, Reading] = field(default_factory=dict)
    new: Conditions = field(default_factory=dict)
    wrong: list[str] = field(default_factory=list)


def plain(text: Any, most: int) -> str:
    """A sentence of a reader for the file: one line, no sign that is none, no em dash."""
    flat = " ".join("".join(c if c.isprintable() and c not in "\u2013\u2014" else " " for c in str(text or "")).split())
    return flat if len(flat) <= most else flat[: most - 3].rstrip() + "..."


def _row(text: str) -> str:
    return " ".join(text.split()).lstrip("+- ")


def condition(name: str, said: dict[str, Any], source: str, day: str) -> dict[str, Any]:
    """A new condition in the form of the file, from the few words of a reader. ValueError when it breaks a rule."""
    asks, no = plain(said.get("asks"), 120).rstrip("."), plain(said.get("false"), 120)
    shape = said.get("shape")
    if not _ID.fullmatch(name) or not asks or shape not in rules.SHAPES or shape == "not-read-yet" or shape.startswith("kernel") and (said.get("fact") or {}).get("fact") not in (*_SETTINGS_OF_KERNEL, *OF_THE_KERNEL):
        raise ValueError(f"{name}: a condition needs a name of small letters, asks, and one of the shapes")
    out: dict[str, Any] = {"condition": name, "shape": shape}
    if shape != "person":
        fact = said.get("fact")
        if not isinstance(fact, dict) or fact.get("fact") not in QUESTIONS | OF_THE_KERNEL or not all(isinstance(said.get(k), list) and said[k] and all(isinstance(v, str) for v in said[k]) for k in ("open", "shut")):
            raise ValueError(f"{name}: a condition that asks needs fact, open and shut")
        out |= {"fact": fact, "open": said["open"], "shut": said["shut"]}
    out["asks"] = asks
    if shape != "person":
        out["shown"] = f"`{said['fact']['key']} {{value}}`" if "key" in said["fact"] else "{value}"
    word = "only_if" if shape in ("person", "accounts") else "protected" if shape in ("server-setting", "kernel-setting") else "not_in_use"
    out |= {
        "true": f"{asks}.", "false": "Nothing on the machine can show that nobody does it." if shape == "person" else no or f"It is not so: {asks}."[:120],
        "unread": "The machine cannot show it." if shape == "person" else "The machine did not show it.", "word": word,
        "sources": [{"url": source, "says": "what the repair changes, and the code around it", "seen": day}], "read_by": ["reader"], "checked_by": [], "proven": None, "approved_by": None,
    }
    if wrong := rules.condition_errors(out):
        raise ValueError(f"{name}: {wrong[0]}")
    return out


def hear(folder: Path, asked: dict[str, list[str]], known: Conditions, sources: dict[str, str], day: str) -> Heard | None:
    """What a reader wrote into a folder. None: nothing yet. asked: each flaw with the letters that need an answer. What has not its
    form, names a condition that nobody knows, or a line that stands nowhere, counts as "cannot tell" and never as an answer."""
    path = folder / "answer.json"
    if not path.is_file():
        return None
    out = Heard()
    text: set[str] = set()
    code: set[str] = set()  # the lines between fences. What lets a flaw be shut has to stand there, and not in its description
    for file in folder.glob("part-*.md"):
        inside = False
        for line in file.read_text(encoding="utf-8").splitlines():
            inside = not inside if line.startswith("```") else inside
            text.add(_row(line))
            if inside and not line.startswith(("```", "=== ", "--- ", "+++ ", "@@")):
                code.add(_row(line))
    try:
        said = read_json(path)
        flaws = {str(one["flaw"]): one for one in said["flaws"]}
        new = said.get("new") or {}
        if not isinstance(new, dict):
            raise ValueError("new is no object")
    except (ValueError, KeyError, TypeError) as exc:
        out.wrong.append(f"answer.json has another form: {str(exc)[:200]}")
        flaws, new = {}, {}
    for name, one in new.items():
        try:
            users = next((cve for cve, f in flaws.items() if name in json.dumps(f.get("all"))), "")
            out.new[name] = condition(name, one, sources.get(users) or next(iter(sources.values()), "https://security-tracker.debian.org/tracker/"), day)
            if name in known and normal([[name]], known) != normal([[name]], out.new):
                del out.new[name]
                out.wrong.append(f"{name} exists and is something else")
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            out.wrong.append(str(exc)[:300])
    conditions = {**known, **{n: c for n, c in out.new.items() if n not in known}}
    for cve, letters in asked.items():
        one = flaws.get(cve)
        reading = out.flaws[cve] = Reading(dict.fromkeys(letters))
        if one is None:
            reading.wrong = "no answer about it"
            continue
        reading.way, reading.needs, reading.line = (plain(one.get(k), n) for k, n in (("way", 300), ("needs", 300), ("line", 400)))
        try:
            whole = one["all"]
            takes = {letter: None if groups is None else unpacked(groups) for letter, groups in ((letter, whole[groups] if isinstance(groups, str) else groups) for letter, groups in whole.items())}
            if missing := [letter for letter in letters if letter not in takes]:
                raise ValueError(f"no answer for {', '.join(missing)}")
            for groups in takes.values():
                for group in groups or ():
                    if not group or (strange := [n for n in group if n not in conditions]):
                        raise ValueError(f"nobody knows the condition {strange[0]}" if group else "a list without a condition")
                    if len(group) > 1 and any("fact" not in conditions[n] for n in group):
                        raise ValueError("one of several has to be something that a machine can show")
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            reading.wrong = str(exc)[:200]
            continue
        row = _row(reading.line)
        if any(groups is not None for groups in takes.values()) and (len(row) < 8 or row not in text):
            reading.wrong = "the line that shows it stands nowhere"
            continue
        if row not in code and any(calm(groups, conditions) for groups in takes.values()):
            reading.wrong = "a condition that shuts the flaw out, and no line of the code for it"
            continue
        reading.takes = {letter: takes[letter] for letter in letters}
    return out
