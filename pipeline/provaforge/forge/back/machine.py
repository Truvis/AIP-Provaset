"""A machine as a facts document, written by code from a form, the rows and the words of states.yaml.

It shows what the rule and the expression do with a state. It does not show
that a collector really returns these facts: only the lab does (container.py).
A state that facts cannot hold raises NotPossible with the reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any

from ...feeds.debian import OLDER_NAME
from ...util import PipelineError
from ...versions import VersionError, below, compare
from .. import library
from ..upstream import of_source
from . import material
from .material import ECOSYSTEM, MaterialError, NoSafeValue, Settings

VIEWS = ("live_root", "live_user", "offline")
FAMILY = {"dpkg": "debian", "rpm": "rhel", "apk": "alpine"}
MANAGER = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}
MADE_AT = "2026-12-25T00:00:00Z"
KERNELS = ("linux", "kernel")

# State of the shape kernel-module to what the fact kmod says and what it means. None: only modprobe knows.
MODULE_STATES: dict[str, tuple[dict[str, bool], str]] = {
    "module-loaded": ({"loaded": True}, "open"),
    "module-there-and-not-blocked": ({}, "open"),
    "module-blocked-and-not-loaded": ({"blocked": True}, "safe"),
    "module-blocked-and-still-loaded": ({"blocked": True, "loaded": True}, "open"),
    "module-built-in-and-blocked": ({"blocked": True, "builtin": True}, "open"),
    "only-a-blacklist-line": ({"blacklisted": True}, "open"),
    "blocked-in-one-file-and-allowed-in-another": ({"blocked": True}, "safe"),
    "function-blocked-on-the-boot-line": ({}, "safe"),
    "module-not-there": ({"available": False}, "safe"),
    "kernel-directory-missing": ({}, "unknown"),
}


class NotPossible(PipelineError):
    """This state cannot be built this way."""


class CannotExist(NotPossible):
    """No machine can be in this state, whatever builds it: the form or the rows have no such thing."""


@dataclass(frozen=True)
class Base:
    """The release on which the states of a check are shown, with an affected and a fixed build of it."""

    distro: str
    release: str
    manager: str
    row: dict[str, Any]
    affected: str
    fixed: str
    invented: bool
    update: str = ""  # the vendor's update, where the check ends its rows later (fix-by-setting)

    @property
    def scheme(self) -> str:
        return ECOSYSTEM[self.manager]


def binaries(row: dict[str, Any]) -> list[str]:
    return list(row.get("binaries") or [row["package"]])


def source_of(row: dict[str, Any], package: str) -> str:
    return row["package"] if row["package_kind"] == "source" else row.get("source_package") or package


def own_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows that compare a build with the fix of its own release, without products and later ranges."""
    return [r for r in rows if r["ecosystem"] in MANAGER and r["status"] == "fixed" and r.get("release")
            and (r.get("introduced") is None or r["id"] == f"{r['distro']}-{r['release']}")]


def rows_of_form(form: dict[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows as the check needs them.

    Where the fix is a setting that the update leaves off, the vendor's fixed
    version is still open. The rows then end where the safe value is the
    default, or nowhere, so that the condition is read on updated machines too.
    """
    slots = slots_of(form)
    if form["shape"]["id"] == "fix-by-setting":
        end = slots.get("safe_from")
    elif slots.get("open_after_update"):  # the version alone decides, and the update of a distribution ends nothing
        end = slots["open_after_update"][-1]["before"]
    else:
        return rows
    out = []
    for row in rows:
        if row.get("introduced") and "-other-build" in row["id"]:
            continue  # a range for builds of other releases lies below the new end, where every build is affected
        if row["status"] == "fixed":
            epoch = row["fixed"].partition(":")[0] + ":" if ":" in row["fixed"] and ":" not in (end or "") else ""
            row = row | ({"fixed": epoch + end} if end else {"fixed": None, "status": "unfixed"})
        out.append(row)
    return out


def base_of_form(form: dict[str, Any], rows: list[dict[str, Any]], published: dict[tuple[str, str], list[str]] | None = None) -> Base:
    base = pick_base(rows, published)
    row = next(r for r in rows_of_form(form, rows) if r["id"] == base.row["id"])
    return replace(base, update=base.fixed, fixed=row["fixed"] or "", row=row)


def bases_of_form(form: dict[str, Any], rows: list[dict[str, Any]]) -> list[Base]:
    """One release for each package manager, because the form can compare versions for each of them."""
    out = []
    for ecosystem in ("deb", "apk", "rpm"):
        some = [r for r in rows if r["ecosystem"] == ecosystem]
        if own_rows(some):
            out.append(base_of_form(form, some))
    return out


def bases_of_makers(form: dict[str, Any], rows: list[dict[str, Any]]) -> list[Base]:
    """The package of the maker on one release, one base for each of its ranges. A distribution often has one old version only,
    and what holds without a setting depends on the version, so without these nobody would see that the condition asks for it."""
    named, out = {c["package"] for c in slots_of(form).get("carriers") or []}, []
    for ecosystem in ("deb", "rpm"):
        some = [r for r in rows if r["ecosystem"] == ecosystem and re.search(r"-vendor(-[0-9]+)?$", r["id"]) and r["package"] in named and r["introduced"] and r["fixed"]]
        mine = [r for r in some if (r["distro"], r["release"], r["package"]) == (some[0]["distro"], some[0]["release"], some[0]["package"])]
        out += [Base(r["distro"], r["release"], MANAGER[ecosystem], r, r["introduced"], r["fixed"], True) for r in mine]
    return out


def pick_base(rows: list[dict[str, Any]], published: dict[tuple[str, str], list[str]] | None = None) -> Base:
    """The first release with a fix. published: (distro, release) to the versions that were really there."""
    if not own_rows(rows):
        raise NotPossible("no row compares a package with a fixed version")
    # Debian and Ubuntu first: their packages and lists are open to everybody. And a release that has its support before one that has not.
    order = {"deb": 0, "apk": 1, "rpm": 2}
    row = min(own_rows(rows), key=lambda r: (order[r["ecosystem"]], (r.get("source") or {}).get("name") == OLDER_NAME))
    real = [v for v in (published or {}).get((row["distro"], row["release"]), []) if _less(row["ecosystem"], v, row["fixed"])]
    if real:
        from ...versions import highest

        affected, invented = highest(row["ecosystem"], real), False
    else:
        affected, invented = right_below(row["ecosystem"], row["fixed"]), True
    return Base(row["distro"], row["release"], MANAGER[row["ecosystem"]], row, affected, row["fixed"], invented)


def _less(scheme: str, a: str, b: str) -> bool:
    try:
        return compare(scheme, a, b) < 0
    except VersionError:
        return False


def right_below(scheme: str, fixed: str) -> str:
    """An affected build right below the fixed one, in the form that the builder uses.

    A tilde sorts right below too, but no rpm of a distribution looks like
    that, and the scanner reads from the form who built a package.
    """
    if scheme == "rpm" and "-" in fixed:
        parts = re.split(r"([0-9]+)", fixed)
        for i in range(len(parts) - 2, 0, -2):
            before = "".join(parts[:i])
            if int(parts[i]) > 0 and "-" in before and not re.search(r"[.]el$|[.]el[0-9]+_$", before):
                parts[i] = str(int(parts[i]) - 1)
                return "".join(parts)
    if scheme == "rpm":
        return below(scheme, fixed).replace("~0", "~0-1") if "-" not in fixed else below(scheme, fixed)
    return below(scheme, fixed)


def raise_epoch(version: str) -> str:
    epoch, colon, rest = version.partition(":")
    return f"{int(epoch) + 1}:{rest}" if colon else f"1:{version}"


# --- packages ----------------------------------------------------------------------


OWN_VENDOR = {"rpm": "Red Hat, Inc."}


def package(version: str, manager: str, source: str, *, vendor: str | None = None) -> dict[str, Any]:
    """One entry of the package database. An rpm names who built it, and only another builder is worth a word elsewhere."""
    out = {"version": version, "manager": manager, "arch": "amd64" if manager == "dpkg" else "x86_64", "source": source}
    vendor = OWN_VENDOR.get(manager) if vendor is None else vendor
    return out | {"vendor": vendor} if vendor else out


def kernel_package(row: dict[str, Any], version: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """A machine that runs a kernel of this row and version: (the package with the image, the fact "kernel")."""
    plain = version.split(":")[-1]
    if row["ecosystem"] == "rpm":
        name, release = f"{row['package']}-core", f"{plain}.x86_64"
    elif row["ecosystem"] == "apk":
        name, release = row["package"], f"{plain.replace('-r', '-')}-{row['package'].removeprefix('linux-')}"
    else:
        release = ".".join((plain.split("-")[0].split("~")[0].split(".") + ["0", "0"])[:2]) + ".0-1-amd64"
        name = f"linux-image-{release}"
    entry = package(version, MANAGER[row["ecosystem"]], row["package"])
    return {name: entry}, {"release": release, "package": name, "package_version": version, "newer_installed": False, "args": {}}


def carriers_of(base: Base, form: dict[str, Any] | None) -> list[str]:
    """The packages that the row names and the form knows as carriers. The first one gets the version."""
    names = binaries(base.row)
    wanted = [c["package"] for c in (form or {}).get("carriers") or [] if c["manager"] == base.manager]
    if base.row["package_kind"] == "source" and not base.row.get("binaries") and wanted:
        return of_source(wanted, base.row["package"])  # the row takes every package of the source, and only the form knows which one has the flaw
    return [n for n in names if n in wanted] or names


def packages(base: Base, rows: list[dict[str, Any]], form: dict[str, Any] | None, word: str) -> tuple[dict[str, Any], tuple[str, str]]:
    """The packages of a machine and its (distribution, release)."""
    os_ = (base.distro, base.release)
    names = carriers_of(base, form)
    source = source_of(base.row, names[0])
    held = package("12.4", "dpkg", "base-files") if base.manager == "dpkg" else package("1.0", base.manager, "filesystem")
    out = {"base-files" if base.manager == "dpkg" else "filesystem": held}

    def put(name: str, version: str) -> None:
        out[name] = package(version, base.manager, source if base.row["package_kind"] == "source" else name)

    if word == "affected":
        put(names[0], base.affected)
    elif word == "fixed":
        if not base.fixed:
            raise CannotExist("no version has the safe value as its default")
        put(names[0], base.fixed)
    elif word == "raised_epoch":
        if base.manager == "apk":
            raise CannotExist("a version of Alpine has no epoch")
        put(names[0], raise_epoch(base.affected))
        if base.manager == "rpm":  # who raises it is another builder. An rpm names him, and Red Hat's own name would stand for a later build
            out[names[0]]["vendor"] = "Somebody Else"
    elif word == "mixed":
        if len(names) < 2:
            raise CannotExist("the row names one package, so its parts cannot be at two versions")
        put(names[0], base.fixed)
        put(names[1], base.affected)
    elif word == "other_release":
        put(names[0], newer_release(base, rows)[1])
    elif word == "no_row":
        known = {r["release"] for r in rows if r.get("distro") == base.distro}
        os_ = (base.distro, next(r for r in ("7", "7.10", "3.3", "0.1") if r not in known))
        put(names[0], base.affected)
    elif word == "sibling_only":
        if base.row["package_kind"] != "source" or not base.row.get("binaries"):
            raise CannotExist("the row does not tell the packages of one source apart")
        out[f"{source}-doc"] = package(base.affected, base.manager, source)
    elif word not in ("removed", "no_package"):
        raise NotPossible(f"no packages are known for {word!r}")
    return out, os_


def newer_release(base: Base, rows: list[dict[str, Any]]) -> tuple[str, str]:
    """An affected build of another release of the same distribution that sorts above the fix of this one."""
    for row in own_rows(rows):
        if row["distro"] == base.distro and row["release"] != base.release and row["package"] == base.row["package"]:
            version = right_below(row["ecosystem"], row["fixed"])
            if _less(row["ecosystem"], base.fixed, version):
                return row["release"], version
    raise CannotExist("no other release has an affected build above this fix")


# --- instances ---------------------------------------------------------------------


def _entry(program: str, unit: str, settings: Settings | None, **change: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"start": "systemd", "name": f"{unit}.service", "enabled": True, "running": True, "exe": f"/usr/sbin/{program}",
                           "replaced": False, "args": [], "config": [f"/etc/{unit}.conf"], "listen": []}
    out |= change
    if settings is not None:
        out["settings"] = settings
    return out


def _unknown(entry: dict[str, Any], *paths: str, reason: str = "written by code for this state") -> dict[str, Any]:
    entry.setdefault("unknown", []).extend({"path": p, "reason": reason} for p in paths)
    for path in paths:
        entry.pop(path.split("#")[0], None)
    return entry


# --- the whole document ------------------------------------------------------------


@dataclass(frozen=True)
class Built:
    facts: dict[str, Any]
    means: str  # open, safe, unknown: what the form says about this machine when everything is known


class Maker:
    """Builds the machines of one form."""

    def __init__(self, form: dict[str, Any], slots: dict[str, Any], rows: list[dict[str, Any]], base: Base) -> None:
        self.form, self.slots, self.rows, self.base = form, slots, rows, base
        self.shape = form["shape"]["id"]
        self.material = material.of_form(self.shape, slots)

    # what the settings are

    def lines(self, word: str) -> tuple[Settings, str]:
        """The settings of the main instance for a word of states.yaml, and whether the reader is sure of them."""
        m = self.material
        if m is None:
            return {}, "sure"
        try:
            if word in ("vulnerable", "safe_then_vulnerable"):
                return m.settings(m.open_lines()), "sure"
            if word in ("safe", "vulnerable_then_safe"):
                return m.settings(m.safe_lines()), "sure"
            if word == "not_set":
                return m.settings(m.unset_lines()), "sure"
            if word == "empty":
                return m.settings([(k, "" if n == len(m.open_lines()) - 1 else v, None) for n, (k, v, _) in enumerate(m.open_lines())]), "sure"
            if word == "odd_spelling":
                return m.settings([(k, v.upper() if v and n == len(m.open_lines()) - 1 else v, a and [x.upper() for x in a])
                                   for n, (k, v, a) in enumerate(m.open_lines())]), "sure"
            if word == "refused":
                return m.settings(m.open_lines()), "refused"
        except MaterialError as exc:  # also when nobody named a safe value: such a machine can exist, and nobody can write it
            raise NotPossible(str(exc)) from None
        return {}, "sure"

    def special(self, state: str) -> Settings | None:
        """The settings of a state that a shape adds, where the words of states.yaml do not say enough."""
        m = self.material
        if m is None or state not in ("only-the-first-part", "only-the-second-part", "only-the-first", "only-the-second", "harmless-rule-of-the-same-kind",
                                      "both-in-blocks-that-never-meet", "parts-in-different-sections", "no-rule-of-this-kind",
                                      "other-role-with-vulnerable-settings", "harmless-rule-first"):
            return None
        try:
            lines = m.open_lines()
            if state.startswith("harmless"):
                return m.settings(m.harmless_lines() + (lines if state.endswith("first") else []))
            if state == "no-rule-of-this-kind":
                return m.settings([])
            if len(lines) < 2:
                raise CannotExist("the form has one part only")
            if state in ("both-in-blocks-that-never-meet", "parts-in-different-sections"):
                if not m.together:
                    raise CannotExist("the parts of this form may stand anywhere")
                return m.settings(lines, apart=True)
            closed = 0 if state in ("only-the-second-part", "only-the-second", "other-role-with-vulnerable-settings") else len(lines) - 1
            out = [line for n, line in enumerate(lines) if n != closed]
            for part in m.clauses[closed]:
                if "match" not in part and material.safe_value(part, m.words) is not None:
                    out.append((part["key"], material.safe_value(part, m.words), None))
            return m.settings(out)
        except MaterialError as exc:
            raise NotPossible(str(exc)) from None

    def build(self, make: dict[str, str], view: str, *, state: str = "", version: str | None = None, os_: tuple[str, str] | None = None,
              settings: Settings | None = None) -> Built:
        if self.base.row["package"] in KERNELS:
            return self._kernel(make, view, state, version, os_)
        settings = settings if settings is not None else self.special(state)
        if state == "setting-that-the-build-does-not-know":
            first = (self.slots.get("known_from") or [{"from": None}])[0]["from"]
            if first is None:
                raise CannotExist("the form does not say from which version on the program knows the setting")
            epoch = self.base.affected.partition(":")[0] + ":" if ":" in self.base.affected else ""
            version = version or below(self.base.scheme, epoch + first)
        if state == "updated-and-setting-missing":
            version = self.base.update
        pkgs, where = packages(self.base, self.rows, self.slots, "affected" if version else make.get("package", "affected"))
        if version:
            name = carriers_of(self.base, self.slots)[0]
            pkgs[name] = dict(pkgs.get(name) or package(version, self.base.manager, source_of(self.base.row, name)), version=version)
        distro, release = os_ or where
        facts: dict[str, Any] = {
            "target": {"id": "forge", "transport": "rootfs" if view == "offline" else "ssh", "collected_at": MADE_AT},
            "os": {"id": distro, "version_id": release, "family": FAMILY[self.base.manager]}, "pkg": pkgs, "unknown": [],
        }
        installed = next((pkgs[n]["version"] for n in carriers_of(self.base, self.slots) if n in pkgs), self.base.affected)
        self._products(facts, installed if make.get("package") not in ("removed", "sibling_only") else None)
        try:
            main, sure = (settings, "sure") if settings is not None else self.lines(make.get("setting", "vulnerable"))
        except NotPossible:
            if make.get("process") != "older_than_text":
                raise
            main, sure = self.lines("not_set")  # the text of today is a quiet one, and where nobody named a safe value that is no line at all
        if self.slots.get("program"):
            means = self._instances(facts, make | {"state": state}, view, main, sure, installed)
        elif self.slots.get("file"):
            means = self._file(facts, make, view, main, sure, installed)
        elif self.shape == "program-module":
            means = self._module(facts, make, view, state)
        elif self.shape == "kernel-setting":
            means = self._sysctl(facts, make, view)
        elif self.shape == "package-only":
            means = "open"
        else:
            raise NotPossible("this shape has no machine that code can write")
        if make.get("package") in ("sibling_only", "removed"):
            means = "safe"
        return Built(facts, means)

    def _products(self, facts: dict[str, Any], version: str | None) -> None:
        """What a scan says about the version of the program itself, where a row asks for it. An empty answer: it is not there."""
        for row in self.rows:
            if row["ecosystem"] == "product":
                upstream = re.match(r"[0-9.]*[0-9]", (version or "").split(":", 1)[-1])
                facts.setdefault("product", {}).update({row["package"]: {"version": upstream.group(0)}} if upstream else {})

    def _means(self, settings: Settings, version: str) -> str:
        return self.material.means(settings, version, self.base.scheme) if self.material else "open"

    def _instances(self, facts: dict[str, Any], make: dict[str, str], view: str, main: Settings, sure: str, version: str) -> str:
        program, keys = self.slots["program"], bool(self.material)
        state, where, file = make.get("instance", "enabled_and_running"), make.get("where", "main"), make.get("file", "readable")
        means = self._means(main, version)
        opened = self.lines("vulnerable")[0] if keys else {}
        if where in ("include", "drop_in", "environment", "command_line") and make.get("setting", "vulnerable") == "vulnerable":
            main = opened  # the reader follows these places, so the settings in effect are the open ones
        first = _entry(program, program, main if keys else None)
        if self.shape == "listening-service":
            port = self.slots.get("port") or {"proto": "tcp", "port": 1}
            address = "127.0.0.1" if make.get("setting") == "safe" else "0.0.0.0"
            first["listen"] = [{"proto": port["proto"], "address": address, "port": port["port"]}]
            means = "safe" if address != "0.0.0.0" else "open"
        entries = [first]
        if state == "enabled_and_stopped":
            first |= {"running": False, "listen": []}
        elif state == "disabled_and_stopped":
            first |= {"enabled": False, "running": False, "listen": []}
            means = "safe"
        elif state == "disabled_and_running":
            first["enabled"] = False
        elif state in ("second_is_vulnerable", "second_is_safe", "other_name", "on_demand"):
            closed = self._safe_or_nothing() if keys else {}  # asked only here: a form without a known safe value still has its other states
            outer, inner = (opened, closed) if state == "second_is_safe" else (closed, opened)
            if keys:
                first["settings"] = outer
            else:
                first |= {"enabled": False, "running": False, "listen": []}
            change = {"other_name": {"start": "process", "name": f"{program}-b", "enabled": False},
                      "on_demand": {"start": "socket", "name": "forge.socket", "running": False}}.get(state, {})
            second = _entry(program, f"{program}-b", inner if keys else None, **change)
            second["listen"] = [] if state == "on_demand" else [{"proto": "tcp", "address": "0.0.0.0", "port": 2222}]
            if self.shape == "listening-service" and state != "on_demand":
                second["listen"] = [{"proto": self.slots["port"]["proto"], "address": "0.0.0.0", "port": self.slots["port"]["port"]}]
            if state == "on_demand" and self.shape == "listening-service":
                second["running"] = False
            entries.append(second)
            means = "open"
        elif state == "none" or make.get("package") in ("removed", "sibling_only"):
            entries = []
            means = "safe"
        if make["state"] == "packaged-default":
            entries, means = [], "safe"
        if make["state"] == "parts-in-different-instances":
            lines = self.material.open_lines() if self.material else []
            if len(lines) < 2 or self.material is None or not keys:
                raise CannotExist("the form has one part only")
            half = [self.material.settings([line]) for line in (lines[0], lines[-1])]
            entries = [_entry(program, program, half[0]), _entry(program, f"{program}-b", half[1])]
            both = [self._means(h, version) for h in half]
            means = "open" if "open" in both else "unknown" if "unknown" in both else "safe"
        for entry in entries:
            if sure == "refused" or file in ("missing", "too_large") or (file == "closed" and view == "live_user") \
                    or make.get("process") == "older_than_text":
                if keys:
                    _unknown(entry, "settings")
                    means = "open" if make.get("process") == "older_than_text" or sure == "refused" else means
                elif file == "closed":
                    entry["enabled"] = False
                    _unknown(entry, "running")
            if make.get("process") == "older_than_program":
                entry["replaced"] = True
                means = "open"
                if view == "live_user":
                    _unknown(entry, "replaced")
            if view == "offline":
                _unknown(entry, "running", "replaced", "listen", reason="offline rootfs: no runtime state")
        facts["instances"] = {program: entries}
        if view == "offline":
            facts["unknown"].append({"path": f"instances.{program}.complete", "reason": "offline rootfs: which programs run is not known"})
        elif file == "closed" and view == "live_user" and not keys:
            facts["unknown"].append({"path": f"instances.{program}.complete", "reason": "the processes of others are hidden"})
        return means

    def _safe_or_nothing(self) -> Settings:
        """The settings of the other half of a machine, the one that does not open the flaw: shut by a value, or not set where nobody named such a value."""
        assert self.material is not None
        try:
            return self.material.settings(self.material.safe_lines())
        except NoSafeValue:
            return self.material.settings(self.material.unset_lines())
        except MaterialError as exc:
            raise NotPossible(str(exc)) from None

    def _file(self, facts: dict[str, Any], make: dict[str, str], view: str, main: Settings, sure: str, version: str) -> str:
        file, path = self.slots["file"], self.slots["file"]["paths"][0]
        means = self._means(main, version)
        state = make.get("instance", "enabled_and_running")
        closed = make.get("file") in ("missing", "too_large") or sure == "refused" or (make.get("file") == "closed" and view == "live_user") \
            or make.get("process") == "older_than_text" or make.get("where") == "command_line"
        for number, other in enumerate(file["paths"]):
            reason = "written by code for this state" if number == 0 else "the file does not exist"
            if (closed and number == 0) or number > 0:
                facts["unknown"].append({"path": f"{file['fact']}.{other}", "reason": reason})
        if closed:
            means = "open" if make.get("file") != "missing" else means
        elif state in ("second_is_vulnerable", "on_demand", "other_name"):
            facts[file["fact"]] = {path: self._as_fact(file["fact"], self._safe_or_nothing())}
            means = "open"
        else:
            facts[file["fact"]] = {path: self._as_fact(file["fact"], main)}
        units = self.slots.get("units") or []
        on = state not in ("disabled_and_stopped", "disabled_and_running", "none")
        if units:
            facts["unit"] = {u: {"enabled": on} | ({} if view == "offline" else {"active": state != "disabled_and_stopped"}) for u in units}
            if view == "offline":
                facts["unknown"] += [{"path": f"unit.{u}.active", "reason": "offline rootfs: no runtime state"} for u in units]
        if state in ("disabled_and_stopped", "none"):
            means = "safe"
        return means

    @staticmethod
    def _as_fact(fact: str, settings: Settings) -> dict[str, Any]:
        if fact != "kv":
            return settings
        return {key: places[-1]["value"].split() for key, places in settings.items() if places}

    def _module(self, facts: dict[str, Any], make: dict[str, str], view: str, state: str = "") -> str:
        host, setting, uses = self.slots["module_of"], make.get("setting", "vulnerable"), self.slots.get("used_with") or []
        if state == "module-loaded-and-not-used" and not uses:
            raise CannotExist("the documents name no line that brings the module into use")
        loaded = setting in ("vulnerable", "odd_spelling", "vulnerable_then_safe")
        modules = [self.slots["modules"][0]] if loaded else []
        if make.get("file") in ("missing", "too_large") or (make.get("file") == "closed" and view == "live_user") \
                or make.get("process") == "older_than_text":
            facts["unknown"].append({"path": f"{host}.modules", "reason": "written by code for this state"})
            return "open"
        facts[host] = {"version": "1.0", "modules": modules, "directives": {"loadmodule": []} if host == "httpd" else []}
        if uses:
            used = [material.of_rules(uses).open_part(uses[0])] if loaded and state != "module-loaded-and-not-used" else []
            facts[host]["directives"] |= {rule["key"]: [{"value": value or "", "args": args or [], "block": 1, "blocks": [1]} for key, value, args in used if key == rule["key"]] for rule in uses}
        if make.get("instance") in ("second_is_vulnerable", "on_demand", "other_name"):
            facts[host]["modules"] = []
            return "open"
        return "open" if loaded and state != "module-loaded-and-not-used" and make.get("instance") != "disabled_and_stopped" else "safe"

    def _kernel(self, make: dict[str, str], view: str, state: str, version: str | None, os_: tuple[str, str] | None) -> Built:
        """A machine whose flaw is in the kernel: one image package, the running release, and the module or setting."""
        if self.base.manager != "dpkg":
            raise NotPossible("only the kernel packages of Debian and Ubuntu are written by code")
        word = make.get("package", "affected")
        try:
            other = newer_release(self.base, self.rows)[1] if word == "other_release" else ""
        except NotPossible:
            other = ""
        if word == "other_release" and not other:
            raise CannotExist("no other release has an affected kernel above this fix")
        if word in ("mixed", "sibling_only", "removed", "no_package") and state != "module-not-there":
            raise NotPossible("this state of the packages is not written by code for a kernel")
        wait = state == "fixed-kernel-waits-for-restart" or word == "fixed" and make.get("process") == "older_than_program"
        installed = version or {"fixed": self.base.fixed, "raised_epoch": raise_epoch(self.base.affected), "other_release": other}.get(word, self.base.affected)
        runs = self.base.affected if wait else installed
        series = ".".join(runs.split(":")[-1].split("-")[0].split("~")[0].split(".")[:2])

        def image(number: int, build: str) -> dict[str, Any]:
            return {f"linux-image-{series}.0-{number}-amd64": package(build, "dpkg", self.base.row["package"])}

        pkgs = image(1, runs) | (image(2, self.base.fixed) if wait else {}) | {"base-files": package("12.4", "dpkg", "base-files")}
        distro, release = os_ or (self.base.distro, self.base.release)
        if word == "no_row":
            known = {r["release"] for r in self.rows if r.get("distro") == distro}
            release = next(r for r in ("7", "7.10", "0.1") if r not in known)
        facts: dict[str, Any] = {
            "target": {"id": "forge", "transport": "rootfs" if view == "offline" else "ssh", "collected_at": MADE_AT},
            "os": {"id": distro, "version_id": release, "family": "debian"}, "pkg": pkgs, "unknown": []}
        kernel: dict[str, Any] = {"release": f"{series}.0-1-amd64", "package": f"linux-image-{series}.0-1-amd64", "package_version": runs, "newer_installed": wait, "args": {}}
        if view == "offline":
            facts["unknown"].append({"path": "kernel", "reason": "offline rootfs: no kernel runs"})
        else:
            facts["kernel"] = kernel
        if self.shape == "kernel-setting":
            return Built(facts, self._sysctl(facts, make, view))
        if self.shape != "kernel-module":
            return Built(facts, "open")
        kmod = {"loaded": False, "builtin": False, "available": True, "blocked": False, "blacklisted": False}
        change, means = MODULE_STATES.get(state, ({"loaded": True}, "open"))
        if state == "function-blocked-on-the-boot-line":
            if not self.slots.get("boot_functions"):
                raise CannotExist("the form names no function of the kernel")
            kernel["args"] = {"initcall_blacklist": list(self.slots["boot_functions"])}
        kmod |= change
        path = f"kmod.{self.slots['modules'][0]}"
        if state == "kernel-directory-missing":
            for name in ("available", "builtin"):
                kmod.pop(name)
                facts["unknown"].append({"path": f"{path}.{name}", "reason": "written by code for this state"})
        if view == "offline":
            kmod.pop("loaded")
            facts["unknown"].append({"path": f"{path}.loaded", "reason": "offline rootfs: no kernel runs"})
        facts["kmod"] = {name: dict(kmod) for name in [*self.slots["modules"], *(self.slots.get("also_blocked") or [])]}
        return Built(facts, means)

    def _sysctl(self, facts: dict[str, Any], make: dict[str, str], view: str) -> str:
        key, setting = self.slots["key"], make.get("setting", "vulnerable")
        safe = "0" if "0" not in self.slots["open_values"] else "1"
        if view == "offline" or make.get("file") == "closed":
            facts["unknown"].append({"path": f"sysctl.{key}", "reason": "written by code for this state"})
        else:
            facts["sysctl"] = {key: safe if setting == "safe" else self.slots["open_values"][0]}
        elsewhere = make.get("where") == "second_file" or make.get("instance") == "second_is_vulnerable"
        return "open" if setting != "safe" or elsewhere else "safe"


def slots_of(form: dict[str, Any]) -> dict[str, Any]:
    return {entry["slot"]: entry["value"] for entry in form["slots"] if entry["value"] is not None}


def programs() -> dict[str, dict[str, Any]]:
    return library.programs()
