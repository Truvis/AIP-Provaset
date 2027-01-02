"""How the lab installs, configures, starts and asks a program: one kit for each program and init system.

A kit writes shell for a container that has the affected package already. The
images are those of lab/fixtures. Nothing here sends a request to the program
and nothing triggers a flaw: a kit reads versions and settings.
"""

from __future__ import annotations

import copy
import re
import shlex
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from . import formats
from .material import ECOSYSTEM, Material, MaterialError, Settings

HERE = Path(__file__).resolve().parent


@lru_cache(maxsize=1)
def _file() -> dict[str, Any]:
    return yaml.safe_load((HERE / "recipes.yaml").read_text(encoding="utf-8"))


def recipes() -> dict[str, dict[str, Any]]:
    return copy.deepcopy(_file()["kits"])


def images() -> dict[str, dict[str, Any]]:
    return copy.deepcopy(_file()["images"])


def put(path: str, text: str) -> str:
    """Writes a file byte for byte, also with characters that a here document would change."""
    out = "".join(ch if 32 <= ord(ch) < 127 and ch not in "\\%'" else "".join(f"\\{b:03o}" for b in ch.encode()) for ch in text)
    lines = [f"mkdir -p {shlex.quote(path.rsplit('/', 1)[0])}", f": > {shlex.quote(path)}"]
    lines += [f"printf '{out[i:j]}' >> {shlex.quote(path)}" for i, j in _pieces(out)]
    return "\n".join(lines) + "\n"


def _pieces(text: str, size: int = 4000) -> list[tuple[int, int]]:
    out, start = [], 0
    while start < len(text):
        end = min(start + size, len(text))
        while end < len(text) and "\\" in text[end - 3:end]:
            end -= 1
        out.append((start, end))
        start = end
    return out


@dataclass
class Kit:
    """One program on one image. The fields are those of recipes.yaml."""

    name: str
    program: str
    image: str
    init: str  # systemd, openrc, upstart, script or none
    binary: str
    main: str
    file_option: str
    test: str  # shell: %A for the arguments or the file, %K for a pattern of the keys. Prints "key<TAB>value" lines
    open_file: str
    material: Material
    unit: str = ""
    inline: str = ""  # an option for one setting: %K and %V
    skeleton: str = ""  # shell that prints the part of the main file that does not matter
    second: str = ""  # lines that let a second instance run next to the first
    variable: str = ""  # the variable with which the packaged start takes arguments
    file_variable: str = ""  # a variable that names another main file
    prepare: str = ""  # shell that takes the state of the fixture away
    start: str = ""  # without an init system
    stop: str = ""
    foreground: str = ""  # arguments of a program that a unit starts
    reload: str = ""
    first_wins: bool = False
    include: str = ""  # a line that includes a file: %F
    include_dir: str = ""
    comment: str = "#"
    process: str = ""  # pattern for pgrep -f
    docker: list[str] = field(default_factory=list)
    adds: list[str] = field(default_factory=list)  # classes for which this kit is needed next to the plain one
    cannot: dict[str, str] = field(default_factory=dict)  # states that no machine with this program can be in, with the reason
    may_end: bool = False  # the program ends by itself when its settings leave it nothing to do
    background: bool = False  # the program does not put itself into the background
    runs: bool = True  # the packaged service runs in this container. False for a domain controller without a domain
    others: dict[str, str] = field(default_factory=dict)  # what only this program has, by name
    release: str = "debian 12"  # distribution and release of the image, as the rows name them. Missing in recipes.yaml: the image is made on demand
    fixed: list[str] = field(default_factory=list)  # fixtures of the same release with a fixed build. The rows say which one fits
    fixed_prepare: str = ""  # shell that takes affected packages away which such a fixture kept
    by_hand: str = ""  # shell that starts the program with its main file where no init system runs
    default: str = ""  # shell with which the program itself says what holds when nothing is set. Empty: its test shows every setting, or it does not say
    builds: dict[str, str] = field(default_factory=dict)  # image to the build and the release in it, in words, when the image was made for this flaw
    said: Any = None  # front.said.Said: what the pages call open and safe, by the claims of two readings. Without claims the form has to do, and no check is accepted then

    @property
    def manager(self) -> str:
        return {"rhel": "rpm", "alpine": "apk"}.get(self.release.split(" ")[0], "dpkg")

    @property
    def scheme(self) -> str:
        return ECOSYSTEM[self.manager]

    # text

    def file_text(self, lines: list[Any], extra: str = "") -> str:
        """The settings as a file. extra stands in front, because some programs take the first value."""
        body = formats.text(self.program, lines)
        return extra + body if self.first_wins else body + extra

    def write(self, path: str, text: str) -> str:
        shell = put("/tmp/forge-text", text)
        if self.skeleton:
            return shell + f"{{ {self.skeleton}; cat /tmp/forge-text; }} > /tmp/forge-new\nmkdir -p $(dirname {path})\ncat /tmp/forge-new > {shlex.quote(path)}\n"
        return shell + f"mkdir -p $(dirname {shlex.quote(path)})\ncat /tmp/forge-text > {shlex.quote(path)}\n"

    def open_text(self) -> str:
        return self.file_text(self.material.open_lines())

    def safe_text(self, word: str) -> str:
        return self.file_text(self.material.safe_lines() if word == "safe" else self.material.unset_lines())

    def quiet_word(self) -> str:
        """The machine from which a state or an attack is made: one that is shut by a value. Where nobody has named such a value,
        and where a line cannot stand twice, it is one on which nothing was set."""
        if self.program in ("nginx", "miniserv"):
            return "unset"
        try:
            self.safe_text("safe")
        except MaterialError:
            return "unset"
        return "safe"

    def safe_line(self) -> tuple[str, str]:
        """(setting, value) that closes the flaw. Raises when safe means that a line is missing."""
        lines = [line for line in self.material.safe_lines() if line[1] is not None]
        closed = {part["key"] for part in self.material.clauses[-1]}
        for key, value, _ in lines:
            if key in closed and value is not None:
                return key, value
        raise MaterialError("the safe state is that nothing is set")

    def open_arguments(self) -> str:
        """Arguments that open the flaw: single settings where the program takes them, else another main file."""
        if self.inline:
            return " ".join(shlex.quote(self.inline.replace("%K", k.rsplit("/", 1)[-1]).replace("%V", str(v))) for k, v, _ in self.material.open_lines())
        return f"{self.file_option} {self.open_file}".strip()

    # what holds

    @property
    def keys(self) -> list[str]:
        """The settings that the program is asked about: those of the form, and those that the pages name. Where the two differ, the lab shows it."""
        return sorted({*self.material.keys, *(self.said.keys if self.said is not None else ())})

    def look(self, arguments: str) -> str:
        """Shell that asks the program's own test command what holds with these arguments."""
        keys = "|".join(re.escape(k.rsplit("/", 1)[-1]).replace("\\ ", " ") for k in self.keys)
        return self.test.replace("%A", arguments).replace("%K", keys)

    def look_file(self, path: str) -> str:
        return self.look(f"{self.file_option} {shlex.quote(path)}".strip() if self.file_option else shlex.quote(path))

    def settings(self, output: str) -> Settings:
        """The output of look as settings, by the names of the form."""
        names = {k.rsplit("/", 1)[-1].lower(): k for k in self.keys}
        out: Settings = {k: [] for k in self.keys}
        for line in output.splitlines():
            key, tab, value = line.partition("\t")
            if tab and key.strip().lower() in names:
                value = value.strip()
                out[names[key.strip().lower()]].append({"value": value, "args": split_words(value), "block": 1, "blocks": [1]})
        return out

    def meaning(self, shown: str, default: str, version: str) -> tuple[str, str]:
        """(open, safe or unknown, why) for a machine, from what the program shows and what the pages say. The form is the thing
        that is tried here, so it has no word in this. Only where no claims stand behind a form, as in the known set, it has to do."""
        settings, unset = self.settings(shown), {key: places[-1]["value"] for key, places in self.settings(default).items() if places}
        if self.said is not None:
            word = self.said.means(settings, unset)
            return word.means, word.why
        return self.material.means(settings, version, self.scheme), "by the form, because no claims are there"

    # start and stop

    def once_more(self) -> str:
        """Starts the program with its main file again and keeps its own status and its own words, for a text that it may not take."""
        if self.init == "systemd":
            return (f"{{ systemctl daemon-reload; systemctl reset-failed {self.unit}; systemctl restart {self.unit}; s=$?; sleep 1; systemctl is-failed --quiet {self.unit} && s=1; "
                    f"systemctl status {self.unit} --no-pager -n 8; }} > /tmp/forge-says 2>&1; exit $s")
        start = re.sub(r"[;\n]\s*sleep [0-9.]+\s*$", "", self.by_hand or self.start).strip() or "true"
        behind = start.endswith("&")
        start = start.rstrip("& ").replace(">/dev/null 2>&1", "").replace("2>/dev/null", "").strip()
        *first, last = [part.strip() for part in start.split(";")]
        last = f"timeout 5 {last}; s=$?; [ $s = 124 ] && s=0" if behind else f"{last}; s=$?"  # one that stays in the foreground runs when it has to be ended
        return f"{{ {self.stop or 'true'}\n{'; '.join([*first, last])}; }} > /tmp/forge-says 2>&1; exit $s"

    def go(self, word: str) -> str:
        """Brings the packaged service into "running" or "stopped", enabled in both."""
        if self.init == "systemd":
            return f"systemctl daemon-reload\nsystemctl {'restart' if word == 'running' else 'stop'} {self.unit}\n"
        if self.init == "openrc":
            quiet = ("rc-service sshd stop >/dev/null 2>&1 || true\nfor n in 1 2 3 4 5 6 7 8; do pgrep -x sshd >/dev/null || break; [ $n = 6 ] && pkill -x sshd; sleep 0.5; done\n"
                     "rc-service sshd zap >/dev/null 2>&1 || true\n")
            return quiet + ("rc-service sshd start >/dev/null 2>&1\n" if word == "running" else "")
        return self.stop + "\n" + (self.start + "\n" if word == "running" else "")

    def base(self, word: str, running: str) -> str:
        return self.prepare + "\n" + self.write(self.main, self.safe_text(word)) + self.go(running)


def split_words(text: str) -> list[str]:
    try:
        return shlex.split(text.rstrip(";"))
    except ValueError:
        return text.split()


def kit(name: str, material: Material) -> Kit:
    entry = dict(recipes()[name])
    prefer, shut = entry.pop("prefer", {}), entry.pop("shut", {})
    material.words = tuple(entry.pop("words", material.words))  # type: ignore[assignment]
    material.prefer = {k: v for name, v in prefer.items() for k in material.keys if k.lower() == name.lower()}
    material.shut = {k: v for k, v in shut.items() if k in material.keys}
    return Kit(name=name, material=material, **entry)


def in_words(picture: dict[str, Any]) -> str:
    """What is in an image that was made for a flaw: "2.4.48-4 on Debian 12, with libraries of 2021-08-12"."""
    day = str(picture.get("libraries") or "")
    return f"{picture['version']} on {picture['release'].capitalize()}" + (f", with libraries of {day[:4]}-{day[4:6]}-{day[6:8]}" if day else "")


def for_form(form: dict[str, Any], pictures: dict[str, dict[str, Any]] | None = None, said: Any = None) -> list[Kit]:
    """The kits of the program that a form names, plain ones first. Empty when the lab has none: the states then stay unproven.
    said: what the pages say (front.said.Said), which decides what is true on each machine.
    pictures are the images that were made for this flaw (on_demand.py). A kit with one of them has the release of the image."""
    from .machine import slots_of
    from .material import for_the_lab

    slots, shape_id = slots_of(form), form["shape"]["id"]
    out = []
    for name, entry in recipes().items():
        if entry["program"] == (slots.get("program") or slots.get("module_of")) or entry["main"] in (slots.get("file") or {}).get("paths", []) and not slots.get("program"):
            made = for_the_lab(shape_id, slots)
            if made is None:
                continue
            if entry.get("release"):
                out.append(kit(name, made))
            elif picture := (pictures or {}).get(entry["image"]):
                ready = f"{entry['image']}-fixed"
                one = replace(kit(name, made), release=picture["release"], fixed=[ready] if ready in (pictures or {}) else [],
                              builds={n: in_words(pictures[n]) for n in (entry["image"], ready) if n in (pictures or {})})
                if slots.get("modules") and "only-these-modules" in one.others:
                    one.prepare += one.others["only-these-modules"].replace("%M", " ".join(shlex.quote(m) for m in slots["modules"])) + "\n"
                out.append(one)
    if any(k.image in (pictures or {}) for k in out):
        # The machines with the builds of this flaw say more than older ones. Of those only the ones stay that show something else.
        covered = {name for k in out if k.image in (pictures or {}) for name in k.adds}
        out = [k for k in out if k.image in (pictures or {}) or set(k.adds) - covered]
    for one in out:
        one.said = said
    return sorted(out, key=lambda k: bool(k.adds))
