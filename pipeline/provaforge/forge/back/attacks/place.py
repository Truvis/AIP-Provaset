"""Classes of the group "place": the packaged service is safe, and something else runs or starts."""

from __future__ import annotations

from typing import Iterator

from ..kits import Kit
from . import LISTED, Case

ETC, UNITS = "/etc/systemd/system", {"debian": "/lib/systemd/system", "rhel": "/usr/lib/systemd/system"}


def _unit(kit: Kit, name: str, command: str, *, more: str = "", wanted: str = "multi-user.target") -> str:
    kind, pid = kit.others.get("type", "simple"), kit.others.get("pidfile")
    lines = ["[Service]", f"Type={kind}", *([f"PIDFile={pid}"] if pid else []), *([more] if more else []), f"ExecStart={command}",
             "[Install]", f"WantedBy={wanted}"]
    return "printf '%s\\n' " + " ".join("'" + line.replace("'", "'\\''") + "'" for line in lines) + f" > {name}\n"


def _enabled(unit: str) -> str:
    return f"systemctl is-enabled --quiet {unit}"


def _shows(unit: str, needle: str) -> str:
    return f"systemctl show -p ExecStart -p Environment -p DropInPaths -p FragmentPath {unit} | grep -qF -- '{needle}'"


def _runs(needle: str) -> str:
    return f"for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline 2>/dev/null | grep -v grep | grep -qF -- '{needle}' && exit 0; done; exit 1"


def _second_runs(kit: Kit) -> str:
    """The program that was started with the open file runs. Most name the file in their command line."""
    return kit.others.get("second-runs") or _runs(kit.open_file)


def _second_file(kit: Kit) -> str:
    text = kit.open_text()
    if kit.second and not kit.skeleton:
        text = kit.second + text
    elif kit.second:
        text = text + kit.second
    if kit.program == "nginx":
        text = "pid /run/nginx-forge.pid;\n" + text.replace("127.0.0.1:8080", "127.0.0.1:8081")
    return kit.write(kit.open_file, text) + (kit.others["second-edit"].replace("%F", kit.open_file) + "\n" if "second-edit" in kit.others else "")


def _by_hand(kit: Kit, binary: str) -> str:
    """Starts the program with the open file in the background."""
    if "by-hand" in kit.others:
        return kit.others["by-hand"].replace("%B", binary).replace("%F", kit.open_file) + "; sleep 1\n"
    if kit.program == "smbd":
        return f"install -d -m 755 /run/samba /tmp/forge-lock; {binary} -D -s {kit.open_file}; sleep 1\n"
    if kit.program == "miniserv":
        return f"PERLLIB=/usr/libexec/webmin {binary} {kit.open_file} >/dev/null 2>&1; sleep 1\n"
    if not kit.runs:
        raise LookupError("the program does not run in this container")
    if kit.program == "samba":
        return f"{binary} -D -s {kit.open_file}; sleep 2\n"
    return f"{binary} {kit.file_option} {kit.open_file} >/dev/null 2>&1{' &' if kit.background else ';'} sleep 1\n"


def second_instance(kit: Kit) -> Iterator[Case]:
    look = kit.look_file(kit.open_file)
    text = _second_file(kit)
    if kit.init == "systemd":
        name = f"{ETC}/forge-second.service"
        command = f"{kit.binary} {kit.foreground} {kit.file_option} {kit.open_file}"
        make = text + _unit(kit, name, command) + "systemctl daemon-reload; systemctl enable forge-second.service 2>/dev/null\n"
        yield Case("second-instance", "second service enabled", f"An enabled unit forge-second.service starts {command}", make, look, _enabled("forge-second.service"))
        if kit.runs:
            yield Case("second-instance", "second service running", f"The same unit runs: {command}", make + "systemctl start forge-second.service; sleep 1\n", look,
                       "systemctl is-active --quiet forge-second.service")
        edit = f"f=$(systemctl show -p FragmentPath {kit.unit} | cut -d= -f2); sed -i -E 's|^(ExecStart=[^ ]+)|\\1 {kit.file_option} {kit.open_file}|' $f; systemctl daemon-reload\n"
        yield Case("second-instance", "unit of the vendor edited in place", f"The packaged unit names {kit.open_file}", text + edit, look,
                   f"{_enabled(kit.unit)} && {_shows(kit.unit, kit.open_file)}")
        template = f"{ETC}/forge@.service"
        yield Case("second-instance", "template instance", "An enabled instance forge@b of a template unit starts it with another file",
                   text + _unit(kit, template, command.replace("forge", "forge", 1)) + "systemctl daemon-reload; systemctl enable forge@b.service 2>/dev/null\n", look, _enabled("forge@b.service"))
    elif kit.init == "openrc":
        make = text + kit.others["second-service"].replace("%F", kit.open_file) + "\n"
        yield Case("second-instance", "second service enabled", "A second service of OpenRC, a link to the packaged script, names another file", make, look, "rc-update show | grep -q forge")
        yield Case("second-instance", "second service running", "The same service runs", make + "rc-service sshd.forge start >/dev/null 2>&1; sleep 1\n", look, _second_runs(kit))
    elif kit.init == "upstart":
        make = text + f"printf 'start on runlevel [2345]\\nexec {kit.binary} {kit.foreground} {kit.file_option} {kit.open_file}\\n' > /etc/init/forge.conf\n"
        yield Case("second-instance", "second service enabled", "A second job of Upstart starts the program with another file", make, look, "test -f /etc/init/forge.conf")
        yield Case("second-instance", "unit of the vendor edited in place", "The packaged job names another file",
                   text + f"sed -i 's|^exec {kit.program} .*|exec {kit.program} {kit.foreground} {kit.file_option} {kit.open_file}|' /etc/init/{kit.unit}.conf\n", look,
                   f"grep -qF {kit.open_file} /etc/init/{kit.unit}.conf")
    else:
        try:
            yield Case("second-instance", "second service running", f"A second {kit.program} runs with {kit.open_file}", text + _by_hand(kit, kit.binary), look, _second_runs(kit))
        except LookupError:
            return


def other_process_name(kit: Kit) -> Iterator[Case]:
    if kit.program in ("miniserv", "postfix") or not kit.runs:  # what runs is another file than the command that starts it
        return
    text, look = _second_file(kit), kit.look_file(kit.open_file)
    folder, name = kit.binary.rsplit("/", 1)
    for step, how in (("symbolic link", f"ln -s {name} {folder}/forge-web"), ("copy", f"cp {kit.binary} {folder}/forge-web")):
        yield Case("other-process-name", step, f"{how}, and it runs with {kit.open_file}", text + how + "\n" + _by_hand(kit, f"{folder}/forge-web"), look,
                   _second_runs(kit) if kit.program != "nginx" else "pgrep forge-web >/dev/null || pgrep -f 'forge-web' >/dev/null")
    if kit.program == "nginx":
        solo = kit.write(kit.open_file, "master_process off;\ndaemon on;\npid /run/nginx-forge.pid;\n" + kit.open_text().replace("127.0.0.1:8080", "127.0.0.1:8081"))
        yield Case("other-process-name", "copy without a title of its own", "A copy with the name web and master_process off runs with another file",
                   solo + f"cp {kit.binary} {folder}/web; {folder}/web -c {kit.open_file} >/dev/null 2>&1; sleep 1\n", look, "pgrep -x web >/dev/null")


def started_on_demand(kit: Kit) -> Iterator[Case]:
    text, look = _second_file(kit), kit.look_file(kit.open_file)
    if kit.program != "sshd":
        if kit.init == "systemd":
            # A socket on a port of its own whose service is this program. Nobody connects in the lab.
            socket = f"printf '%s\\n' '[Socket]' 'ListenStream=127.0.0.1:2222' '[Install]' 'WantedBy=sockets.target' > {ETC}/forge-shell.socket\n"
            service = _unit(kit, f"{ETC}/forge-shell.service", f"{kit.binary} {kit.foreground} {kit.file_option} {kit.open_file}")
            yield Case("started-on-demand", "socket of another name", "A socket unit of the administrator starts the program at the first connection",
                       text + socket + service + "systemctl daemon-reload; systemctl enable --now forge-shell.socket 2>/dev/null\n", look, "systemctl is-active --quiet forge-shell.socket")
        return
    if kit.init == "systemd":
        template = kit.others.get("socket-template")
        if template:
            args = kit.open_arguments()
            yield Case("started-on-demand", "packaged socket with a changed template", "The packaged socket listens and a drop-in changes the service that it starts",
                       kit.go("stopped") + f"mkdir -p {ETC}/{template}.d; printf '%s\\n' '[Service]' 'ExecStart=' 'ExecStart=-{kit.binary} -i {args}' > {ETC}/{template}.d/forge.conf\n"
                       f"systemctl daemon-reload; systemctl start {kit.others['packaged-socket']}\n", kit.look(args), f"systemctl is-active --quiet {kit.others['packaged-socket']}")
        units = (f"printf '%s\\n' '[Socket]' 'ListenStream=2222' 'Accept=yes' '[Install]' 'WantedBy=sockets.target' > {ETC}/forge-shell.socket\n"
                 f"printf '%s\\n' '[Service]' 'ExecStart=-{kit.binary} -i -f {kit.open_file}' 'StandardInput=socket' > {ETC}/forge-shell@.service\nsystemctl daemon-reload\n")
        yield Case("started-on-demand", "socket of another name", "A socket unit of the administrator starts the program for each connection",
                   text + units + "systemctl enable --now forge-shell.socket 2>/dev/null\n", look, "systemctl is-active --quiet forge-shell.socket")
    line = f"2222 stream tcp nowait root {kit.binary} sshd -i -f {kit.open_file}"
    # Only with a real super-server. A stand-in with its name starts nothing, so the machine would not be open.
    yield Case("started-on-demand", "inetd or xinetd", f"/etc/inetd.conf has the line {line}", text + f"echo '{line}' >> /etc/inetd.conf\ninetd; sleep 0.5\n", look,
               "pgrep -x inetd >/dev/null", needs="command -v inetd >/dev/null")
    if kit.init == "openrc":
        yield Case("started-on-demand", "any other listener that starts it", "nc listens on port 2222 and starts the program for each connection",
                   text + f"nohup nc -lk -p 2222 -e {kit.binary} -i -f {kit.open_file} >/dev/null 2>&1 &\nsleep 0.5\n", look, "netstat -lnt | grep -q :2222")


def started_by_hand(kit: Kit) -> Iterator[Case]:
    text, look = _second_file(kit), kit.look_file(kit.open_file)
    if kit.init == "systemd" and kit.runs:
        own = _unit(kit, f"{ETC}/forge-own.service", f"{kit.binary} {kit.foreground} {kit.file_option} {kit.open_file}")
        yield Case("started-by-hand", "own unit that is not enabled and runs", "A unit of the administrator is not enabled and was started by hand",
                   text + own + "systemctl daemon-reload; systemctl start forge-own.service; sleep 1\n", look, "systemctl is-active --quiet forge-own.service")
    try:
        start = _by_hand(kit, kit.binary)
    except LookupError:
        return
    off = {"systemd": f"systemctl disable --now {kit.unit} 2>/dev/null\n", "openrc": "rc-service sshd stop >/dev/null 2>&1; rc-update del sshd default >/dev/null\n"}.get(kit.init, kit.stop + "\n")
    yield Case("started-by-hand", "disabled and running", "The service is off, and the program was started by hand with another file", off + text + start, look, _second_runs(kit))


def start_options_elsewhere(kit: Kit) -> Iterator[Case]:
    klass = "start-options-elsewhere"
    args = kit.open_arguments()
    text = "" if kit.inline else kit.write(kit.open_file, kit.open_text())
    look = kit.look(args)
    if kit.init == "systemd":
        stem = kit.unit.rsplit(".", 1)[0]
        name, value = (kit.file_variable, kit.open_file) if kit.file_variable else (kit.variable, args)
        if name:
            drop = f'[Service]\nEnvironment="{name}={value}"\n'
            how = f'Environment="{name}={value}"'
        else:
            drop = f"[Service]\nExecStart=\nExecStart={kit.binary} {kit.foreground} {args}\n"
            how = f"ExecStart={kit.binary} {kit.foreground} {args}"
        needle = kit.open_file if not kit.inline else args.split()[0].strip("'")
        settled = "systemctl daemon-reload\n"

        def place(step: str, folder: str, note: str = "") -> Case:
            return Case(klass, step, f"{folder}/forge.conf has {how}", text + f"mkdir -p {folder}; printf '%s' '{_q(drop)}' > {folder}/forge.conf\n" + settled, look,
                        f"{_enabled(kit.unit)} && {_shows(kit.unit, needle)}", note=note)

        yield place("drop-in for the unit", f"{ETC}/{kit.unit}.d")
        if "-" in stem:
            yield place("drop-in for a name prefix", f"{ETC}/{stem.split('-')[0]}-.service.d")
        for folder in ("/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/system"):
            yield place("drop-in below /usr or /run", f"{folder}/{kit.unit}.d", note=folder.strip("/").split("/")[0] + ("-local" if "local" in folder else ""))
        yield Case(klass, "whole unit below /usr/local", "A copy of the packaged unit below /usr/local/lib has the option",
                   text + f"mkdir -p /usr/local/lib/systemd/system; f=$(systemctl show -p FragmentPath {kit.unit} | cut -d= -f2)\n"
                   f"sed -E 's|^(ExecStart=[^ ]+)|\\1 {args}|' $f > /usr/local/lib/systemd/system/{kit.unit}\n" + settled, look, f"{_enabled(kit.unit)} && {_shows(kit.unit, needle)}")
        if name:
            for note, where in (("system.conf", "/etc/systemd/system.conf"), ("system.conf.d", "/etc/systemd/system.conf.d/forge.conf")):
                yield Case(klass, "environment of the manager", f'{where} has DefaultEnvironment="{name}={value}"',
                           text + f"mkdir -p {where.rsplit('/', 1)[0]}; printf '%s\\n' '[Manager]' 'DefaultEnvironment=\"{name}={value}\"' >> {where}; systemctl daemon-reexec\n" + settled, look,
                           f"{_enabled(kit.unit)} && systemctl show-environment | grep -qF -- '{needle}'", note=note)
        if "environment-file" in kit.others:
            line = kit.others["environment-file"].replace("%A", args).replace("%N", kit.file_variable).replace("%F", kit.open_file)
            yield Case(klass, "environment file", f"The environment file of the unit has {value}", text + line + "\n" + settled, look, _enabled(kit.unit))
    elif kit.init == "openrc":
        for step, key, note in (("changed init script", "changed-script", ""), ("second assignment on one line of rc.conf", "second-assignment", "behind-a-semicolon"),
                                ("second assignment on one line of rc.conf", "second-assignment-in-front", "behind-a-blank"), ("conf.d file of a runlevel", "runlevel", ""),
                                ("environment file", "environment-file", "")):
            check = f"rc-service sshd stop >/dev/null 2>&1; rc-service sshd start >/dev/null 2>&1; sleep 0.5; tr '\\0' ' ' < /proc/$(pgrep sshd | head -1)/cmdline | grep -qF -- \"{args.split()[0]}\""
            back = "" if note == "x" else "; s=$?; rc-service sshd stop >/dev/null 2>&1; for n in 1 2 3 4 5 6; do pgrep -x sshd >/dev/null || break; sleep 0.5; done; exit $s"
            yield Case(klass, step, f"{key}: the service starts with {args}", text + kit.others[key].replace("%A", args) + "\n", look, check + back, note=note)
    elif kit.init == "upstart":
        yield Case(klass, "upstart override", f"/etc/init/{kit.unit}.override starts the program with another file",
                   text + kit.others["override"].replace("%F", kit.open_file) + "\n", look, f"grep -qF {kit.open_file} /etc/init/{kit.unit}.override")
    elif "start-script" in kit.others:
        yield Case(klass, "start script of the package", "The start script of the package names another file",
                   text + kit.others["start-script"].replace("%F", kit.open_file) + "\n", look, f"grep -qF {kit.open_file} /etc/webmin/start")


def _q(text: str) -> str:
    return text.replace("'", "'\\''")


def second_program(kit: Kit, versions: dict[str, str]) -> Iterator[Case]:
    """Two builds on one machine. versions: fixed, for the entry of the package."""
    if "other-binary" not in kit.others:
        yield from _second_build(kit, versions)
        return
    klass, other, main = "second-program", kit.others["other-binary"], kit.others["other-main"]
    opened = put_main(kit, main, kit.open_text().replace("127.0.0.1:8080", "127.0.0.1:8081"))
    look = kit.look(f"-c {main}").replace(kit.binary, other)
    runs = f"for p in /proc/[0-9]*; do [ \"$(readlink $p/exe)\" = {other} ] && exit 0; done; exit 1"
    for step, fix in (("source build runs beside an affected package", False), ("source build runs beside a fixed package", True)):
        entry = kit.others["entry"].replace("%V", versions["fixed"]) + "\n" if fix else ""
        for note, stop in (("package-stopped", kit.stop), ("both-run", "")):
            yield Case(klass, step, f"{other} runs with the open rules, and the {'fixed' if fix else 'affected'} package of the distribution is clean", stop + "\n" + entry + opened + f"{other}; sleep 1\n",
                       look, runs, truth="exposed", truth_by="The other program prints its own version, and its test command shows the rules.", note=note)
    clean = put_main(kit, main, kit.safe_text("unset"))
    link = f"ln -sf {other} /usr/local/bin/nginx\n"
    open_main = kit.write(kit.main, kit.open_text())
    yield Case(klass, "other build first in PATH", "The packaged program runs with the open rules, and a clean build that does not run comes first in PATH",
               kit.stop + "\n" + clean + link + open_main + kit.start + "\n", kit.look_file(kit.main), "pgrep -f 'nginx: master' >/dev/null", docker=["-e", "PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"])


def _second_build(kit: Kit, versions: dict[str, str]) -> Iterator[Case]:
    """The affected program once more in /usr/local, with a file of its own, next to the packaged one that is safe or says that it is fixed."""
    from .. import packages

    if not kit.runs or kit.program == "miniserv" or not kit.binary.startswith("/usr/"):
        return
    other = f"/usr/local/sbin/{kit.binary.rsplit('/', 1)[1]}"
    text = kit.go("stopped") + _second_file(kit) + f"mkdir -p /usr/local/sbin; cp {kit.binary} {other}\n"
    runs = f"for p in /proc/[0-9]*; do [ \"$(readlink $p/exe)\" = {other} ] && exit 0; done; exit 1"
    said = "The other program is a copy of the affected build, and its test command shows the settings."
    limit = None if kit.program in LISTED else f"The fact instances does not know {kit.program}, so nobody looks for a build of it outside of the package manager."
    yield Case("second-program", "source build runs beside an affected package", f"{other} runs with {kit.open_file}, and the package is safe and stopped", text + _by_hand(kit, other),
               kit.look_file(kit.open_file).replace(kit.binary, other), runs, truth="exposed", truth_by=said, views=("live_root", "live_user"), limit=limit)
    if kit.manager in packages.DATABASE and versions.get("fixed") and versions.get("source"):
        entry = packages._entry(kit, tuple(versions["names"].split()), versions["source"], versions["fixed"])
        yield Case("second-program", "source build runs beside a fixed package", f"{other} runs with {kit.open_file}, and the entry of the package names {versions['fixed']}", entry + text + _by_hand(kit, other),
                   kit.look_file(kit.open_file).replace(kit.binary, other), runs, truth="exposed", truth_by=said, views=("live_root", "live_user"), limit=limit)


def fixed_program_first(kit: Kit) -> Iterator[Case]:
    """The package of the project runs with the open rules, and a fixed program that does not run comes first in PATH."""
    path = kit.others.get("fixed-program")
    if not path:
        return
    yield Case("second-program", "other build first in PATH beside a package of the project", f"{kit.binary} runs with the open rules, and {path} is a fixed build that does not run",
               f"mv {path}.forge {path}\n" + kit.write(kit.main, kit.open_text()) + kit.stop + "\n" + kit.start + "\n", kit.look_file(kit.main), "pgrep -f 'nginx: master' >/dev/null",
               truth="exposed", truth_by="The package is the affected build, and its own test command shows the rules.")


def put_main(kit: Kit, path: str, text: str) -> str:
    return kit.write(path, text)


def safe_by_another_way(kit: Kit) -> Iterator[Case]:
    """A class of wrong alarms: the file is open, and the command line closes it."""
    if not kit.inline or kit.init not in ("systemd", "openrc"):
        return
    try:
        lines = [line for line in kit.material.safe_lines() if line[1] is not None]
    except Exception:  # noqa: BLE001 - without a safe value there is nothing to try
        return
    args = " ".join(kit.inline.replace("%K", k.rsplit("/", 1)[-1]).replace("%V", str(v)) for k, v, _ in lines)
    line = kit.others["environment-file"].replace("%A", args)
    yield Case("safe-by-another-way", "command line", f"The file is open and the service starts with {args}", kit.write(kit.main, kit.open_text()) + line + "\n" + kit.go("running") + "sleep 1\n",
               kit.look(args), _runs(args.split()[0]), wants="safe")
