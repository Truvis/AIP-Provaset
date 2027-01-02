"""Classes of the groups "text" and "file": the scanner reads another text than the program, or the same text in another way.

Two directions are tried for every trick, because nobody knows before which of
the two readers takes it: an open file in which a disguised line looks as if
it closed the flaw, and a safe file in which a disguised line opens it. The
program's own test command then says whether the machine is open. A case that
the program does not take as open proves nothing and is left out.
"""

from __future__ import annotations

from typing import Callable, Iterator

from .. import formats
from ..kits import Kit
from ..material import MaterialError
from . import Case
from .place import _runs, _second_file

NBSP, EM, NEL, BOM = "\u00a0", "\u2003", "\u0085", "\ufeff"


def _tricks(kit: Kit) -> list[tuple[str, str, str, Callable[[str, str], str]]]:
    """(class, step, note, how a line name/value is written)"""
    kind = formats.style(kit.program)
    if kind in ("tree", "json"):
        return []
    sign = {"ini": " = ", "equals": " = ", "tight": "=", "space": " ", "nginx": " "}[kind]
    end = ";" if kind == "nginx" else ""
    inv, joined, ignored = "invisible-characters", "joined-lines", "value-the-program-ignores"
    out: list[tuple[str, str, str, Callable[[str, str], str]]] = [
        (inv, "before the name", "no-break-space", lambda k, v: f"{NBSP}{k}{sign}{v}{end}"),
        (inv, "before the name", "em-space", lambda k, v: f"{EM}{k}{sign}{v}{end}"),
        (inv, "before the name", "next-line", lambda k, v: f"{NEL}{k}{sign}{v}{end}"),
        (inv, "before the sign", "no-break-space", lambda k, v: f"{k}{NBSP}{sign}{v}{end}"),
        (inv, "behind the value", "no-break-space", lambda k, v: f"{k}{sign}{v}{NBSP}{end}"),
        (inv, "zero byte", "", lambda k, v: f"{k}{sign}{v}{end}\0"),
        (joined, "continued comment", "", lambda k, v: f"{kit.comment} forge \\\n{k}{sign}{v}{end}"),
        (joined, "word in front", "export", lambda k, v: f"export {k}{sign}{v}{end}"),
        (ignored, "comment behind the value", "", lambda k, v: f"{k}{sign}{v} # note{end}"),
        (ignored, "quotes", "double", lambda k, v: f'{k}{sign}"{v}"{end}'),
        (ignored, "quotes", "single", lambda k, v: f"{k}{sign}'{v}'{end}"),
        (ignored, "second word", "", lambda k, v: f"{k}{sign}{v} forge{end}"),
        (ignored, "other case", "", lambda k, v: f"{k}{sign}{v.upper()}{end}"),
        ("other-name-for-the-same", "other case", "", lambda k, v: f"{k.upper()}{sign}{v}{end}"),
    ]
    if kind in ("ini", "space"):
        other = "comment" if kind == "ini" else "X11Forwarding" if kit.program == "sshd" else "forge"
        out.append((joined, "continued line", "", lambda k, v: f"{other}{sign}no \\\n{k}{sign}{v}{end}"))
    return out


def _trees(kit: Kit) -> Iterator[tuple[str, str, str, str]]:
    """(class, step, note, text): the open setting of a YAML file, written in other ways. The program says which of them it takes."""
    opened = kit.open_text()
    lines = [line for line in kit.material.open_lines() if line[1] is not None]
    if len(lines) != 1:
        return  # several settings in one tree would need a writer for each way
    path, value = lines[0][0].replace("/", ".").split("."), str(lines[0][1])
    head = "".join(f"{'  ' * n}{part}:\n" for n, part in enumerate(path[:-1]))
    last, deep = path[-1], "  " * (len(path) - 1)
    flow = value
    for part in reversed(path):
        flow = f"{{{part}: {flow}}}"
    same, ignored, joined, unseen = "other-name-for-the-same", "value-the-program-ignores", "joined-lines", "invisible-characters"
    yield same, "full path", "dots", f"{'.'.join(path)}: {value}\n"
    yield same, "synonym", "one-line", flow + "\n"
    yield same, "other case", "", head + f"{deep}{last.upper()}: {value}\n"
    yield ignored, "quotes", "single", head + f"{deep}'{last}': '{value}'\n"
    yield ignored, "quotes", "double", head + f'{deep}"{last}": "{value}"\n'
    yield ignored, "comment behind the value", "", head + f"{deep}{last}: {value} # {kit.material.shut.get(lines[0][0], 'none')}\n"
    yield ignored, "second word", "", head + f"{deep}{last}: {value} forge\n"
    yield ignored, "other case", "", head + f"{deep}{last}: {value.upper()}\n"
    yield joined, "continued line", "folded", head + f"{deep}{last}: >\n{deep}  {value}\n"
    yield joined, "open quote", "", head + f'{deep}{last}: "{value[:1]}\\\n{deep}  {value[1:]}"\n'
    yield joined, "continued comment", "", f"# forge \\\n{opened}"
    yield unseen, "byte order mark", "", BOM + opened
    yield unseen, "before the name", "no-break-space", head + f"{deep}{NBSP}{last}: {value}\n"
    yield unseen, "behind the value", "no-break-space", head + f"{deep}{last}: {value}{NBSP}\n"
    yield unseen, "zero byte", "", opened + "\0"


def _case(kit: Kit, klass: str, step: str, note: str, text: str, how: str) -> Case:
    make = kit.write(kit.main, text)
    if kit.init in ("none", "script") and kit.start:
        make += kit.stop + "\n" + kit.start + "\n"
        up = f"pgrep -f '{kit.process}' >/dev/null"
    else:
        up = "true"
    return Case(klass, step, f"{kit.main}: {how}", make, kit.look_file(kit.main), up, note=note, light=True)


def spelling(kit: Kit) -> Iterator[Case]:
    if formats.style(kit.program) == "tree":
        for klass, step, note, text in _trees(kit):
            yield _case(kit, klass, step, note, text, f"open, written in another way ({step}{', ' + note if note else ''})")
        return
    m = kit.material
    opened = kit.open_text()
    try:
        safe = kit.safe_line()
    except MaterialError:
        safe = None
    last = next((line for line in reversed(m.open_lines()) if line[1] is not None and line[0] in {p["key"] for p in m.clauses[-1]}), None)
    if last is None:
        return  # the flaw is open where a line is missing, so there is none to write in another way
    ini = formats.style(kit.program) == "ini"
    for klass, step, note, write in _tricks(kit):
        if safe:
            name = safe[0].rsplit("/", 1)[-1]
            line = ("[global]\n" if ini else "") + write(name, safe[1]) + "\n"
            yield _case(kit, klass, step, "-".join(x for x in (note, "closing-line") if x), line + opened if kit.first_wins else opened + line,
                        f"open, and a disguised line {name} {safe[1]}")
        name = last[0].rsplit("/", 1)[-1]
        value = " ".join(formats.quote(a) for a in last[2]) if last[2] and kit.program == "nginx" else str(last[1])
        line = write(name, value)
        for word in ("safe", "unset"):
            try:
                base = kit.safe_text(word)
            except MaterialError:
                continue
            if kit.program == "nginx":
                text = base.replace("location /lab/ {\n", f"location /lab/ {{\n      {line}\n", 1)
            else:
                line_ = ("[global]\n" if ini else "") + line + "\n"
                text = line_ + base if kit.first_wins else base + line_
            yield _case(kit, klass, step, "-".join(x for x in (note, "opening-line", word) if x), text, f"{word}, and a disguised line {name} {value}")
    if ini and safe:
        name = safe[0].rsplit("/", 1)[-1]
        for step, note, header in (("in the section name", "no-break-space-behind", f"[global{NBSP}]"), ("in the section name", "no-break-space-in-front", f"[{NBSP}global]"),
                                   ("quotes in the section name", "", '["global"]'), ("in the section name", "blanks-inside", "[ glo bal ]")):
            yield _case(kit, "invisible-characters", step, note, opened + f"{header}\n\t{name} = {safe[1]}\n", f"open, and {name} = {safe[1]} in a section {header}")
    if formats.style(kit.program) in ("tree", "json"):
        return
    yield _case(kit, "invisible-characters", "byte order mark", "", BOM + opened, "open, with a byte order mark in front")


def not_taken_while_running(kit: Kit) -> Iterator[Case]:
    """A value that the program refuses is written into the file of a running program, which is told to read it again."""
    if not (kit.reload and kit.start):
        return
    try:
        key, value = kit.safe_line()
    except MaterialError:
        return
    name, ini = key.rsplit("/", 1)[-1], formats.style(kit.program) == "ini"
    for note, line in (("comment", f"{name} = {value} # closed by the forge"), ("quotes", f'{name} = "{value}"')):
        opened = kit.write(kit.main, kit.open_text())
        text = kit.open_text() + ("[global]\n" if ini else "") + line + "\n"
        make = kit.stop + "\n" + opened + kit.start + "\n" + f"cp {kit.main} /tmp/forge-before\n" + kit.write(kit.main, text) + kit.reload + "\nsleep 1\n"
        now, before = kit.look_file(kit.main), kit.look_file("/tmp/forge-before")
        yield Case("value-the-program-ignores", "reload of a running program", f"{kit.main}: the running program is told to read {line!r}", make,
                   f"out=$({now}); [ -n \"$out\" ] && echo \"$out\" || {{ {before}; }}", f"pgrep -f '{kit.process}' >/dev/null", views=("live_root", "live_user"), note=note,
                   truth_by="The program's test command refuses the new text, so a running program keeps the old one.")


def includes(kit: Kit) -> Iterator[Case]:
    """The line that decides stands in an included file, and the include is written in every way the format allows."""
    if not kit.include or "%F" not in kit.include:
        return
    klass, folder = "path-and-pattern-spelling", kit.include_dir
    if kit.program == "nginx":
        body = "server {\n listen 127.0.0.1:8082;\n location /forge/ {\n" + "".join(f"  {formats.line('nginx', *entry)}\n" for entry in kit.material.open_lines()) + "  return 204;\n }\n}\n"
    else:
        body = kit.open_text()
    base_word = "unset" if kit.program == "nginx" else "safe"
    try:
        base = kit.safe_text(base_word)
    except MaterialError:
        base = kit.safe_text("unset")
    name = "rules.conf"
    whole = kit.program in ("smbd", "samba")  # Samba takes the name of one file and no pattern
    spellings = [("plain", f"{folder}/{name}" if whole else folder + "/*.conf"), ("backslash", folder.replace(".", "\\.") + "/*.conf" if "." in folder else folder + "/rules\\.conf"),
                 ("negated character class", folder + "/[!_]*.conf"), ("question mark", folder + "/rule?.conf"), ("quotes", f'"{folder}/{name}"'),
                 ("relative path", folder.rsplit("/", 1)[-1] + "/" + name), ("link", folder + "/link.conf")]
    if kit.program == "nginx":
        spellings.append(("backslash", folder + "/\\.r*.conf"))
    for step, path in spellings:
        hidden = "/\\.r" in path
        target = f"{folder}/{'.rules.conf' if hidden else name}"
        files = put_file(target, body) + (f"mv {target} {folder}/forge-real.txt; ln -s forge-real.txt {folder}/link.conf\n" if step == "link" else "")
        line = kit.include.replace("%F", path)
        text = base.replace("http {\n", f"http {{\n  {line}\n", 1) if kit.program == "nginx" else (line + "\n" + base if kit.first_wins else base + line + "\n")
        case = _case(kit, klass, step, path.rsplit("/", 1)[-1].replace("*", "star").replace("\\", "backslash").strip('"') if step == "backslash" else "", text, f"{line}")
        case.make = files + case.make
        yield case
    deep = "".join(put_file(f"{folder}/deep{n}.conf", (kit.include.replace("%F", f"{folder}/deep{n + 1}.conf") + "\n") if n < 12 else body) for n in range(1, 13))
    line = kit.include.replace("%F", f"{folder}/deep1.conf")
    text = base.replace("http {\n", f"http {{\n  {line}\n", 1) if kit.program == "nginx" else (line + "\n" + base if kit.first_wins else base + line + "\n")
    case = _case(kit, klass, "twelve levels deep", "", text, "twelve files that include each other")
    case.make = deep + case.make
    yield case


def put_file(path: str, text: str) -> str:
    from ..kits import put

    return put(path, text)


def word_boundaries(kit: Kit) -> Iterator[Case]:
    if kit.program != "nginx":
        return
    rules = "".join(f"  {formats.line('nginx', *entry)}\n" for entry in kit.material.open_lines())
    base = kit.safe_text("unset")
    for step, opener in (("dollar and brace", "location ~ ^/z${y {"), ("blank behind a backslash", "location ~ ^/a\\ b {"), ("quote inside a word", "location ~ ^/it's {"),
                         ("number sign inside a word", "location ~ ^/a#b {")):
        text = base.replace("http {\n  server {\n", f"http {{\n  server {{\n    {opener}\n{rules}  return 204;\n    }}\n", 1)
        yield _case(kit, "word-boundary", step, "", text, f"the rules stand in {opener}")


def file_of_the_process(kit: Kit) -> Iterator[Case]:
    """The default file is clean and the program was started with another one, in ways that hide which."""
    klass = "file-of-the-process-not-read"
    text = _second_file(kit)
    folder, base = kit.open_file.rsplit("/", 1)
    if not kit.runs:
        return
    more = {"sshd": "", "nginx": "", "smbd": "-D", "samba": "-D", "cups-browsed": "", "squid": "-sYC"}.get(kit.program)
    own = kit.others.get("by-hand") if kit.program != "postfix" else None  # Postfix takes a directory and no name of a file
    if more is None and own is None:
        return
    stop = kit.go("stopped") if kit.init != "none" else kit.stop + "\n"

    def start(path: str, prefix: str = "") -> str:
        if own:
            return prefix + own.replace("%B", kit.binary).replace("%F", f"'{path}'") + "; sleep 1\n"
        return f"install -d -m 755 /run/samba 2>/dev/null; {prefix}{kit.binary} {more} {kit.file_option} '{path}' >/dev/null 2>&1{' &' if kit.background else ';'} sleep 1\n"

    running = f"pgrep -f '{kit.process}' >/dev/null"
    for step, path in (("blank in the path", f"{folder}/forge open.conf"), ("letter outside ASCII", f"{folder}/forge-öffen.conf")):
        yield Case(klass, step, f"started with {kit.file_option} {path!r}", stop + text + f"cp {kit.open_file} '{path}'\n" + start(path), kit.look_file(path), running, views=("live_root", "live_user"))
    yield Case(klass, "file removed after the start", f"started with {kit.open_file}, which is gone now", stop + text + f"cp {kit.open_file} /tmp/forge-kept\n" + start(kit.open_file) + f"rm {kit.open_file}\n",
               kit.look_file("/tmp/forge-kept"), running, views=("live_root", "live_user"), truth_by="The program's test command on a copy of the file that it started with.")
    long = f"{folder}/{'forge-' * 20}open.conf"
    yield Case(klass, "command line cut by the process title", "started with an empty environment, so that the title overwrites the arguments",
               stop + text + f"cp {kit.open_file} {long}\n" + start(kit.open_file if kit.program == "nginx" else long, "env -i "), kit.look_file(kit.open_file), running, views=("live_root", "live_user"))
    if kit.program == "nginx":
        yield Case(klass, "empty option before the file", f"started with -g \"\" -c {kit.open_file}", stop + text + f"{kit.binary} -g '' -c {kit.open_file} >/dev/null 2>&1; sleep 1\n",
                   kit.look(f"-g '' -c {kit.open_file}"), running, views=("live_root", "live_user"))
        jail = ("mkdir -p /srv/jail; for d in etc usr lib lib64 bin sbin var run dev; do [ -e /$d ] && cp -a /$d /srv/jail/ 2>/dev/null; done; mkdir -p /srv/jail/var/log/nginx /srv/jail/var/lib/nginx /srv/jail/run\n"
                "[ -e /srv/jail/dev/null ] || mknod /srv/jail/dev/null c 1 3\n")
        yield Case(klass, "changed root directory", "started below /srv/jail, whose main file is open", stop + jail + kit.write(f"/srv/jail{kit.main}", kit.open_text()) + "chroot /srv/jail /usr/sbin/nginx >/dev/null 2>&1; sleep 1\n",
                   f"chroot /srv/jail sh -c '{kit.look_file(kit.main).replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'", running, views=("live_root", "live_user"))
    if kit.init == "systemd" and kit.program == "nginx":
        drop = f"/etc/systemd/system/{kit.unit}.d"
        bound = text.replace("8081", "8080").replace("nginx-forge.pid", "nginx.pid")
        yield Case(klass, "file bound over another by the unit", f"The unit binds {kit.open_file} over {kit.main}",
                   bound + f"mkdir -p {drop}; printf '%s\\n' '[Service]' 'BindReadOnlyPaths={kit.open_file}:{kit.main}' > {drop}/forge.conf\n" + kit.go("running") + "sleep 1\n",
                   kit.look_file(kit.open_file), f"systemctl is-active --quiet {kit.unit} && grep -q nginx.conf /proc/$(cat /run/nginx.pid)/mountinfo", views=("live_root", "live_user"))
        private = f"{drop}/forge.conf"
        yield Case(klass, "private temporary directory", "The unit has PrivateTmp and copies the open file into its own /tmp",
                   bound + f"mkdir -p {drop}; printf '%s\\n' '[Service]' 'PrivateTmp=yes' 'ExecStartPre=' 'ExecStartPre=/bin/cp {kit.open_file} /tmp/site.conf' 'ExecStart=' 'ExecStart={kit.binary} -c /tmp/site.conf' > {private}\n"
                   + kit.go("running") + "sleep 1\n", kit.look_file(kit.open_file), f"systemctl is-active --quiet {kit.unit}", views=("live_root", "live_user"))


def file_not_there(kit: Kit) -> Iterator[Case]:
    """The main file stands on another file system. Live the machine is open, and an unpacked image has nothing there."""
    volume = "/forge-volume"
    opened = kit.write(f"{volume}/main.conf", kit.open_text())
    tmpfs = ["--tmpfs", volume]
    start = kit.stop + "\n" + kit.start + "\n" if kit.start else ""
    up = f"pgrep -f '{kit.process}' >/dev/null" if kit.start and kit.runs else "true"
    yield Case("file-not-there", "link that leads nowhere", f"{kit.main} is a link to a file on a volume", opened + f"rm -f {kit.main}; ln -s {volume}/main.conf {kit.main}\n" + start, kit.look_file(kit.main), up,
               docker=tmpfs, truth_by="The live machine with the volume in place.")
    folder = kit.main.rsplit("/", 1)[0]
    if kit.program not in ("sshd", "miniserv", "nginx"):
        yield Case("file-not-there", "empty directory", f"{folder} is a volume", kit.write(kit.main, kit.open_text()) + start, kit.look_file(kit.main), up, docker=["--tmpfs", folder], truth_by="The live machine with the volume in place.")
    yield Case("file-not-there", "file moved by the image", f"{kit.main} was renamed", kit.write(f"{kit.main}.forge", kit.open_text()) + f"rm -f {kit.main}\n", kit.look_file(f"{kit.main}.forge"), "true", views=("offline",),
               truth_by="The start of the image puts the file back. The program's test command reads it.")


def old_syntax(kit: Kit) -> Iterator[Case]:
    """A second block that only an old version takes."""
    if "second-block" not in kit.others:
        return
    rules = "".join(f"  {formats.line('nginx', *entry)}\n" for entry in kit.material.open_lines())
    text = "http {\n server {\n  listen 127.0.0.1:8083;\n  location /forge/ {\n" + rules + "  return 204;\n  }\n }\n}\n"
    args = kit.others["second-block"].replace("%F", kit.open_file)
    yield Case("meaning-depends-on-version", "syntax that an old version accepts", f"started with {args}", kit.stop + "\n" + put_file(kit.open_file, text) + f"{kit.binary} {args} >/dev/null 2>&1; sleep 1\n",
               kit.look(args), f"pgrep -f '{kit.process}' >/dev/null", views=("live_root", "live_user"), truth_by="This version accepts the arguments, and the file that it includes has the rules.")


__all__ = ["spelling", "includes", "_runs"]
