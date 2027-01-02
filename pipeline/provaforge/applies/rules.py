"""The rules for a file about what flaws take: the ones of the scanner (internal/applies), and what a reader has to keep."""

from __future__ import annotations

import datetime as dt
import itertools
import re
from collections.abc import Iterable
from typing import Any

from .. import schemas, versions

# The version of the file, and the one of a file that says more: which builds of a kernel were read, which versions code has carried
# an answer to or somebody has taken back, what a flaw takes in one version and not in another, and the settings of a server beside
# sshd (internal/applies/parse.go).
# An engine before 0.7.0 refuses the second one, so an index with it asks for that engine (signing.py).
FORMAT, BUILDS = "1.0", "1.1"
KINDS = ("condition", "flaws")
KERNEL = "linux"  # the package whose answers hold for one list of settings alone
# What a condition of each shape can ask. The same table is in internal/applies/parse.go, and a test holds them together.
SHAPES: dict[str, tuple[str, ...]] = {
    "kernel-setting": ("sysctl", "lsm", "file_mode", "rights"),
    "kernel-part": ("kernel_config", "kernel_part"),
    "kernel-module": ("kmod", "kernel_service", "kernel_part"),
    "package-part": ("pkg_any",),
    "build-part": ("build",),
    "service-used": ("applets", "kernel_service", "net_setup", "bpf_programs"),
    "server-setting": ("instances", "settings"),
    "library-used": ("library_users",),
    "mount": ("mounts", "disk_options", "settings"),
    "device": ("devices", "kmod", "kernel_part", "net_setup", "virt"),
    "accounts": ("accounts", "rights"),
    "boot": ("boot",),
    "person": (),
    "not-read-yet": (),
}
TAKES: dict[str, set[str]] = {
    **{f: set() for f in ("kernel_part", "build", "accounts", "virt", "bpf_programs")},
    **{f: {"name"} for f in ("kernel_config", "kmod", "kernel_service", "devices", "boot", "net_setup", "settings", "file_mode", "lsm", "library_users")},
    **{f: {"names"} for f in ("mounts", "pkg_any", "rights", "disk_options", "applets")},
    "sysctl": {"key"}, "instances": {"name", "key"},
}
WORDS: dict[str, tuple[str, ...]] = {
    "kernel_service": ("ksmbd", "nfsd", "target", "nvmet", "rds", "rtrs"),
    "devices": ("wifi", "bluetooth", "usb-gadget", "wpan", "sound", "gpio", "gpu", "cxl", "power-supply", "tpm", "thermal", "watchdog", "rdma", "nvme", "nvme-tcp",
                "persistent-memory", "kvm", "raid", "usb-host", "video"),
    "boot": ("network", "encrypted-disk", "password", "hfsplus", "secure-boot"),
    "net_setup": ("ipsec", "card-that-decrypts", "vrf", "load-balancer"),
    "settings": ("resolver-no-aaaa", "locale-yi", "pam-userdb", "pam-namespace", "pam-access", "krb5-name-rules", "openvt-key", "user-mounts-idmap", "user-binds", "vim-haredoc",
                 "guest-agent-adds-keys", "huge-pages", "foreign-architecture", "busybox-setuid", "cd-for-users"),
    "file_mode": ("tracing",), "lsm": ("selinux", "apparmor"), "instances": ("sshd", "avahi-daemon", "dnsmasq", "mariadbd", "rsyslogd"),
}
# What a condition can ask those servers beside sshd. internal/applies/servers.go has the same lists and says what each one means.
SERVERS: dict[str, tuple[str, ...]] = {
    "rsyslogd": (
        "module.imuxsock", "module.imklog", "module.imjournal", "module.imfile", "module.imtcp", "module.imptcp", "module.imudp", "module.imrelp", "module.imgssapi", "module.imdtls",
        "module.imhttp", "module.mmanon", "module.omdtls", "module.omhttp", "module.omelasticsearch", "module.omclickhouse", "module.ommongodb", "module.omamqp1",
        "listens", "listens.tcp", "listens.imptcp", "listens.imdtls",
        "log-socket", "log-socket.pid", "log-socket.annotate", "tls.gtls", "tls.name-check", "tls.expired-certificates", "file-names-from-messages", "messages-to-users",
        "template-escapes", "function.replace", "call", "weekday-names", "repeated-messages",
    ),
    "dnsmasq": ("dns", "dnssec", "log-queries", "dhcp4", "dhcp6", "dhcp-relay6", "leasequery", "tftp", "split-dns"),
    "avahi-daemon": ("answers", "ipv6", "wide-area", "dbus", "user-services"),
    "mariadbd": (
        "listens",
        "plugin.connect", "plugin.spider", "plugin.query-cache-info", "plugin.mysql-json", "plugin.server-audit", "plugin.caching-sha2", "galera", "performance-schema",
    ),
}


def server_values(server: str, key: str) -> tuple[str, ...]:
    """The values that a condition can list. "another server" can stand beside them in an answer, and no condition may list it."""
    if (server, key) == ("dnsmasq", "dns"):
        return ("network", "network, dropped", "this machine", "nowhere", "no server")
    if key == "answers" or key == "listens" or key.startswith("listens."):
        return ("network", "this machine", "nowhere", "no server")
    return ("used", "not used", "no server")


# Facts that are true for a moment only, or that somebody can change without rights. A proof has to say what happens then.
_BY_ACCOUNT = re.compile(r"\b(account|root|device)\b", re.IGNORECASE)


def form_of(lines: list[dict[str, Any]]) -> str:
    """The version that a file has to have by what it says."""
    body = lines[1 + lines[0]["conditions"] :]
    names = [(line["package"], cve) for line in body for cve in line["ids"]]
    servers = any(c.get("fact", {}).get("fact") == "instances" and c["fact"].get("name") in SERVERS for c in lines[1 : 1 + lines[0]["conditions"]])
    return BUILDS if servers or "builds" in lines[0] or any("carried" in line or "not" in line for line in body) or len(set(names)) < len(names) else FORMAT


def in_form(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The lines with the version that they have to have."""
    return [{**lines[0], "schema_version": form_of(lines)}, *lines[1:]]


def errors(lines: list[dict[str, Any]]) -> list[str]:
    """What makes the scanner refuse the file: a header, the conditions in the order of their ids, and the flaws."""
    out: list[str] = []
    if not lines:
        return ["the file is empty"]
    head, body = lines[0], lines[1:]
    out += [f"line 1: {e}" for e in schemas.schema_errors(schemas.BUNDLE_REF + "#/$defs/applies_header", head)]
    if out:
        return out
    n = head["conditions"]
    conditions: dict[str, dict[str, Any]] = {}
    last = ""
    for number, line in enumerate(body[:n], 2):
        found = schemas.schema_errors(schemas.BUNDLE_REF + "#/$defs/applies_condition", line)
        out += [f"line {number}: {line.get('condition', '?')}: {e}" for e in found]
        if found:
            continue
        name = line["condition"]
        if name <= last:
            out.append(f"line {number}: {name} does not stand in its order")
        last = name
        conditions[name] = line
        out += [f"line {number}: {name}: {e}" for e in _condition(line)]
    kind = versions.DEB if head["distro"] in ("debian", "ubuntu") else versions.RPM
    used: set[str] = set()
    seen: dict[tuple[str, str], list[str]] = {}
    for number, line in enumerate(body[n:], 2 + n):
        found = schemas.schema_errors(schemas.BUNDLE_REF + "#/$defs/applies_flaws", line)
        out += [f"line {number}: {e}" for e in found]
        if found:
            continue
        for names in line["all"]:
            many = [names] if isinstance(names, str) else names
            for name in many:
                used.add(name)
                if name not in conditions:
                    out.append(f"line {number}: there is no condition {name}")
                elif len(many) > 1 and "fact" not in conditions[name]:
                    out.append(f"line {number}: {name} has no fact and cannot be one of several")
        for cve in line["ids"]:
            # A flaw can take something else in a later version, and has a line for each then. The newest one stands last.
            before = seen.setdefault((line["package"], cve), [])
            if set(before) & set(line["versions"]) or line["ids"].count(cve) > 1:
                out.append(f"line {number}: {cve} stands twice for {line['package']}")
            elif before and versions.highest(kind, before) == versions.highest(kind, [*before, *line["versions"]]):
                out.append(f"line {number}: {cve} was read for a newer version of {line['package']} in an earlier line")
            before += line["versions"]
        out += [f"line {number}: {why}" for why in _versions(line, kind)]
    if len(body) <= n:
        out.append("the file names no flaw")
    if not out and head["schema_version"] != (form := form_of(lines)):
        out.append(f"line 1: the file calls itself {head['schema_version']}, and what it says is version {form}" + (": a build, a version that was carried or taken back, a second line for a flaw, or a setting of a server beside sshd" if form == BUILDS else ""))
    builds = [(b["package"], b["version"]) for b in head.get("builds", ())]
    out += [f"line 1: the build {version} of {package} stands twice" for package, version in sorted({b for b in builds if builds.count(b) > 1})]
    out += [f"no flaw takes the condition {name}" for name in sorted(set(conditions) - used)]
    return out


def _versions(line: dict[str, Any], kind: str) -> Iterable[str]:
    """carried are versions that no reader has looked at, and not those for which somebody has taken the line back."""
    versions_, carried, gone = set(line["versions"]), set(line.get("carried", ())), set(line.get("not", ()))
    if any(versions.compare(kind, a, b) >= 0 for a, b in itertools.pairwise(line["versions"])):
        yield "the versions do not stand in their order, and the last one has to be the newest"
    if carried - versions_:
        yield f"{', '.join(sorted(carried - versions_))} was carried, and is none of the versions"
    if carried == versions_:
        yield "every version was carried, and somebody has to have read one"
    if gone & versions_:
        yield f"{', '.join(sorted(gone & versions_))} is one of the versions, and the line says that it does not hold there"


def _condition(c: dict[str, Any]) -> Iterable[str]:
    facts = SHAPES[c["shape"]]
    if not facts:
        return
    if c["fact"]["fact"] not in facts:
        yield f"the shape {c['shape']} does not ask the fact {c['fact']['fact']}"
    yield from (f"the fact {c['fact']['fact']} {why}" for why in _fact(c["fact"]))
    lists = [c["open"], c.get("shut", []), c.get("loose", [])]
    if c["fact"]["fact"] == "instances" and c["fact"].get("key") in SERVERS.get(c["fact"].get("name", ""), ()):
        can = server_values(c["fact"]["name"], c["fact"]["key"])
        yield from (f"{c['fact']['key']} of {c['fact']['name']} never has the value {v!r}" for mine in lists for v in mine if v not in can)
    for i, mine in enumerate(lists):
        for other in lists[:i] + lists[i + 1 :]:
            yield from (f"the value {v!r} stands in two lists" for v in mine if _matches(other, v))
    if "not named" in c.get("shut", []) and not any("Kconfig" in s["url"] for s in c["sources"]):
        yield "'not named' can be a name with a mistake in it: a source has to be the Kconfig file where the setting stands"
    if c["proven"] and not c.get("shut"):
        yield "it is proven, and no value shuts it for good"


def _fact(fact: dict[str, Any]) -> Iterable[str]:
    """Which parameters a question takes, and that the word is one that the scanner knows (facts.go has the same lists)."""
    has = {k for k in ("name", "names", "key") if k in fact}
    want = TAKES[fact["fact"]]
    if has != want:
        yield f"takes {', '.join(sorted(want)) or 'nothing'} and has {', '.join(sorted(has)) or 'nothing'}"
    elif fact["fact"] in WORDS and fact["name"] not in WORDS[fact["fact"]]:
        yield f"does not know {fact['name']!r}"
    elif fact["fact"] == "instances" and fact["key"] not in SERVERS.get(fact["name"], (fact["key"],)):
        yield f"does not know {fact['key']!r} of {fact['name']}"


def _matches(values: list[str], value: str) -> bool:
    for want in values:
        if want == value:
            return True
        if want[:1] in "<>" and len(want) > 1 and re.fullmatch(r"-?[0-9]+", value):
            if int(value) > int(want[1:]) if want[0] == ">" else int(value) < int(want[1:]):
                return True
    return False


def warnings(lines: list[dict[str, Any]], today: dt.date | None = None) -> list[str]:
    """What a person should look at. A file with warnings can be released."""
    out = []
    # A flaw with one reader is never Protected or Not in use, whatever its conditions say. The scanner sees to it.
    head, body = lines[0], lines[1:]
    n = head["conditions"]
    conditions = {c["condition"]: c for c in body[:n]}
    counts: dict[str, int] = {}
    for line in body[n:]:
        for names in line["all"]:
            for name in [names] if isinstance(names, str) else names:
                counts[name] = counts.get(name, 0) + len(line["ids"])
    settings = {(b["package"], b["version"]) for b in head.get("builds", ()) if b.get("settings")}
    nobody = {(line["package"], version) for line in body[n:] if line["package"] == KERNEL for version in line["versions"]} - settings
    out += [f"nobody wrote down with which settings {version} of {package} was built, so every flaw is \"Not checked\" there: python -m provaforge.applies follow" for package, version in sorted(nobody)]
    for name, c in conditions.items():
        proven = c.get("proven")
        if proven and not c["checked_by"]:
            out.append(f"{name} is proven, and nobody but its reader has looked at it")
        if proven and c["fact"]["fact"] in ("kmod", "kernel_service") and not _BY_ACCOUNT.search(" ".join(proven["states"])):
            out.append(f"{name}: the proof does not say whether an account or a device can load the part")
        if c["shape"] not in ("person", "not-read-yet") and not proven and c.get("shut") and counts.get(name, 0) >= 10:
            out.append(f"{name} stands behind {counts[name]} flaws and is not proven: they stay \"Only if\"")
        if proven and today and (today - dt.date.fromisoformat(proven["on"])).days > 400:
            out.append(f"{name}: the proof is from {proven['on']}")
    return out
