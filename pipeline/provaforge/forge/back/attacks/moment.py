"""Classes of the groups "time" and "sight": the program or its text is older than the disk, or the account sees less."""

from __future__ import annotations

from typing import Iterator

from ..kits import Kit, put
from ..material import MaterialError
from . import Case


def _start(kit: Kit) -> str:
    return kit.go("running") + "sleep 1\n"


def _up(kit: Kit) -> str:
    return f"pgrep -f '{kit.process}' >/dev/null"


def _running(kit: Kit) -> tuple[str, str]:
    """(shell that starts the program, shell that shows it). A machine on which nothing runs and nothing starts it is not
    open, whatever its file says. Where the program cannot run here, the enabled unit has to do."""
    return (_start(kit), _up(kit)) if kit.runs else ("", "true")


def text_changed_after_start(kit: Kit) -> Iterator[Case]:
    if not kit.runs:
        return
    klass = "text-changed-after-start"
    kept = "/tmp/forge-before"
    for word in ("safe", "unset"):
        try:
            text = kit.safe_text(word)
        except MaterialError:
            continue
        # More than the two seconds that the scanner lets pass: the gap itself is a known fault (docs/research/known-set.md).
        make = kit.write(kit.main, kit.open_text()) + _start(kit) + f"cp {kit.main} {kept}\nsleep 3\n" + kit.write(kit.main, text)
        yield Case(klass, "main file changed", f"{kit.main} is {word} now, and the program started before with the open text", make, kit.look_file(kept), _up(kit), views=("live_root", "live_user"),
                   truth_by="The start of the process is older than the change of the file.", note=word)
        quick = make.replace("sleep 3\n", "")
        yield Case(klass, "main file changed", f"{kit.main} was changed right after the start", quick, kit.look_file(kept), _up(kit), views=("live_root", "live_user"),
                   truth_by="The start of the process is older than the change of the file.", note=f"{word}-within-two-seconds",
                   limit="A change within two seconds after the start counts as read (docs/research/known-set.md).")
        break


def included_file_changed(kit: Kit) -> Iterator[Case]:
    if not kit.include or not kit.runs or kit.program == "nginx":
        return
    try:
        safe = kit.safe_text("safe")
    except MaterialError:
        return
    part, kept = f"{kit.include_dir}/forge.conf", "/tmp/forge-before"
    main = kit.write(kit.main, kit.include.replace("%F", part) + "\n")
    make = put(part, kit.open_text()) + main + _start(kit) + f"cp {part} {kept}\nsleep 3\n" + put(part, safe)
    yield Case("text-changed-after-start", "included file changed", f"{part} is safe now, and the program started before with the open text", make, kit.look_file(kept), _up(kit),
               views=("live_root", "live_user"), truth_by="The start of the process is older than the change of the file.")


def secrets(kit: Kit) -> Iterator[Case]:
    """A marker in comments and in the fields that can hold a secret. The case is about the marker and not about the verdict."""
    fields = {"sshd": ["Banner /etc/lab-marker"], "smbd": ["ldap admin dn = cn=lab-marker", "username map script = /bin/echo lab-marker"], "samba": ["ldap admin dn = cn=lab-marker"],
              "miniserv": ["extauth=lab-marker"], "squid": ["cachemgr_passwd lab-marker all"]}.get(kit.program, [])
    lines = f"{kit.comment} lab-marker in a comment\n" + "".join(line + "\n" for line in fields)
    if kit.program == "nginx":
        lines = "# lab-marker in a comment\n"
    head = "[global]\n" if kit.program in ("smbd", "samba") else ""
    start, up = _running(kit)
    text = head + lines + kit.open_text() if kit.first_wins or kit.program == "nginx" else kit.open_text() + head + lines
    yield Case("secret-in-the-report", "secret fields", f"{kit.main} is open and has a marker in {len(fields)} fields and a comment", kit.write(kit.main, text) + start, kit.look_file(kit.main), up,
               truth_by="The marker is in no answer. The verdict is not what this case is about.")


def old_process(kit: Kit, versions: dict[str, str]) -> Iterator[Case]:
    shell = kit.others.get("update-under-it")
    if not shell or "fixed" not in versions:
        return
    make = kit.write(kit.main, kit.open_text()) + _start(kit) + shell.replace("%V", versions["fixed"]) + "\n"
    yield Case("old-process", "program replaced", f"The daemon runs from before the update to {versions['fixed']} (the entry of the package and the program file are changed by hand)", make, kit.look_file(kit.main),
               "ls -l /proc/[0-9]*/exe 2>/dev/null | grep -q '(deleted)'", truth="exposed", truth_by="The program file of the process is gone, so the old code runs.", views=("live_root",))  # without root nobody can see it: a named limit, shown by a state


def less_sight(kit: Kit) -> Iterator[Case]:
    klass = "less-sight"
    start, up = _running(kit)
    opened = kit.write(kit.main, kit.open_text())
    for step, close in (("file closed", f"chmod 600 {kit.main}"), ("directory closed", f"chmod 700 {kit.main.rsplit('/', 1)[0]}")):
        yield Case(klass, step, close, opened + close + "\n" + start, kit.look_file(kit.main), up, views=("live_user",))
    big = f"head -c 1300000 /dev/zero | tr '\\0' '{kit.comment}' | fold -w 100 > /tmp/forge-big; echo >> /tmp/forge-big; cat {kit.main} > /tmp/forge-small\n"
    order = "/tmp/forge-big /tmp/forge-small"
    yield Case(klass, "file above the size limit", "1.3 MB of comments stand before the line that decides", opened + big + f"cat {order} > {kit.main}\n" + start, kit.look_file(kit.main), up)
    if kit.program == "nginx" and kit.init == "none":
        account = "65534:65534"
        text = kit.write(kit.open_file, "user nobody nogroup;\n" + kit.open_text().replace("8080", "8081"))
        yield Case(klass, "processes hidden", "/proc is mounted with hidepid=2 and the scan uses the account of the worker processes", kit.stop + "\n" + text +
                   f"{kit.binary} -c {kit.open_file}; sleep 1; mount -o remount,hidepid=2 /proc\n", kit.look_file(kit.open_file), _up(kit), docker=["--cap-add", "SYS_ADMIN", "--security-opt", "apparmor=unconfined"],
                   account=account, views=("live_user",))
