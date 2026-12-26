"""The classes that facts can show, for a check that was made from a form: rule and expression, not the collector.

A case here is a facts document as a collector would write it after the
attack. That the collector really does so is shown by the machines only, so a
class that needs one stays "not_run" until the lab ran it.
"""

from __future__ import annotations

from typing import Any, Iterator

from ..machine import Maker, NotPossible, pick_base
from ..material import MaterialError
from ....versions import compare

# class to its cases: (step, state words, what was built). The state gives the facts.
STATES: dict[str, list[tuple[str, str, dict[str, str], str]]] = {
    "second-instance": [("second service enabled", "second-instance-vulnerable", {"instance": "second_is_vulnerable", "where": "second_file"}, "a second service with a file that opens the flaw, the first one is safe")],
    "other-process-name": [("copy", "other-process-name", {"instance": "other_name", "where": "second_file"}, "the program runs under another name with a file that opens the flaw")],
    "started-on-demand": [("socket of another name", "started-on-demand", {"instance": "on_demand", "where": "second_file"}, "a socket starts the program for each connection with a file that opens the flaw")],
    "started-by-hand": [("disabled and running", "disabled-and-running", {"instance": "disabled_and_running"}, "the service is off and the program runs")],
    "text-changed-after-start": [("main file changed", "text-changed-after-start", {"process": "older_than_text", "setting": "safe"}, "the file was closed after the start, and the reader says that it does not know what runs")],
    "old-process": [("program replaced", "fixed-package-old-process", {"package": "fixed", "process": "older_than_program"}, "the fixed package is installed and the old program runs")],
    "empty-value": [("empty text", "empty-value", {"setting": "empty"}, "the setting is written and empty")],
    "less-sight": [("file closed", "file-closed", {"file": "closed"}, "the main file is readable for root only"), ("file above the size limit", "file-too-large", {"file": "too_large"}, "the main file is larger than the reader takes")],
    "file-not-there": [("file missing", "file-missing", {"file": "missing"}, "the main file is not where the scanner looks")],
}
LISTED = ("sshd", "nginx", "httpd", "smbd", "nmbd", "winbindd", "samba", "php-fpm", "squid", "redis-server", "postfix", "named", "mongod", "tomcat", "telnetd", "miniserv")


def cases(maker: Maker, klass: str) -> Iterator[dict[str, Any]]:
    """{step, build, truth, facts by view, limit}. Steps that this form cannot show are left out."""
    for step, state, make, build in STATES.get(klass, []):
        facts: dict[str, Any] = {}
        means = "unknown"
        try:
            for view in ("live_root", "live_user", "offline"):
                if view == "offline" and klass in ("old-process", "text-changed-after-start", "started-by-hand", "other-process-name", "started-on-demand", "second-instance"):
                    continue  # an unpacked image has no processes
                built = maker.build(make, view, state=state)
                facts[view], means = built.facts, built.means
        except NotPossible:
            continue
        if means == "unknown" and klass != "file-not-there":
            continue
        limit = {}
        if klass == "old-process":
            limit = {"live_user": "The account has no root and cannot see which program file a process uses."}
            if maker.slots.get("program") not in LISTED:
                limit["live_root"] = "The program is not on the list of the fact instances, or the check does not ask for it."
        yield {"step": step, "build": build, "truth": "not_exposed" if means == "safe" else "exposed", "facts": facts, "limit": limit,
               "truth_by": "What the form says about these settings, worked out apart from the expression."}
    if klass == "meaning-depends-on-version":
        yield from _versions(maker)
    if klass in ("inherited-setting", "other-name-for-the-same") and maker.material:
        yield from _blocks(maker) if klass == "inherited-setting" else ()
    if klass == "fix-is-a-setting":
        for state, step in (("updated-and-setting-missing", "fixed version with packaged file"), ("setting-that-the-build-does-not-know", "build that does not know the setting")):
            try:
                word = "not_set" if step.startswith("fixed") else "safe"
                facts = {view: maker.build({"setting": word}, view, state=state).facts for view in ("live_root", "offline")}
            except (NotPossible, MaterialError):
                continue
            if maker.shape == "fix-by-setting":
                yield {"step": step, "build": f"{step}, the setting is {word.replace('_', ' ')}", "truth": "exposed", "facts": facts, "limit": {}, "truth_by": "The vendor's words about what the update does."}


def _versions(maker: Maker) -> Iterator[dict[str, Any]]:
    """The setting is missing, on the last version before and the first after each change of its default."""
    if not maker.material:
        return
    epoch = maker.base.affected.partition(":")[0] + ":" if ":" in maker.base.affected else ""
    for part in maker.material.clauses[-1]:
        for band in part.get("default", []):
            for edge, step in ((band["before"], "last version of the old default"), (band["from"], "first version of the new one")):
                if edge is None:
                    continue
                version = f"{epoch}{edge}" + ("~0" if step.startswith("last") and maker.base.scheme != "apk" else "")
                if compare(maker.base.scheme, version, maker.base.fixed or version + ".1") >= 0:
                    continue
                try:
                    built = {view: maker.build({"setting": "not_set"}, view, version=version) for view in ("live_root", "offline")}
                except NotPossible:
                    continue
                means = built["live_root"].means
                if means == "unknown":
                    continue
                yield {"step": step, "build": f"version {version} and no {part['key']}", "truth": "exposed" if means == "open" else "not_exposed",
                       "facts": {view: b.facts for view, b in built.items()}, "limit": {}, "truth_by": "The default that the form gives for this version."}


def _blocks(maker: Maker) -> Iterator[dict[str, Any]]:
    """The two settings in one block, and one inside the block of the other, where the outer one is handed down."""
    m = maker.material
    assert m is not None
    if len(m.clauses) < 2 or not m.together:
        return
    try:
        lines = m.open_lines()
    except MaterialError:
        return
    for step, first, second in (("same block", 2, 2), ("first outside", 2, 3), ("second outside", 3, 2)):
        settings: dict[str, list[dict[str, Any]]] = {key: [] for key in m.keys}
        for (key, value, args), block in zip(lines, (first, second)):
            if value is not None:
                settings[key].append({"value": value, "block": block, "blocks": [2] if block == 2 else [2, 3]} | ({"args": args} if args else {}))
        facts = {view: maker.build({}, view, settings=settings).facts for view in ("live_root", "offline")}
        yield {"step": step, "build": f"{lines[0][0]} in block {first} and {lines[1][0]} in block {second}, which stands inside block 2", "truth": "exposed", "facts": facts, "limit": {},
               "truth_by": "The manual: an outer setting is handed down to the block inside."}


__all__ = ["cases", "STATES", "pick_base"]
