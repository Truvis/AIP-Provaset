"""settings-windows and settings-linux: prepared policy checks, with the numbers of the STIG where a source names them.

A line says where a setting is, which value is wanted, how serious it is and
why. It is material for a person who writes a check and no check itself: the
values are advice of their publisher, and a customer may have good reasons for
another one.

Windows: the baselines that Microsoft ships with OSConfig (Server 2016 to 2025)
and the values that Microsoft's PowerSTIG took from the STIGs. Where both speak
about one setting they stand in one line, and "differs" says when they do not
ask for the same.
Linux: the rules of ComplianceAsCode that fill one of its templates.

Left out on purpose: everything about the CIS Benchmarks, which are not public:
they come after a form or a payment. Two columns, a kind of reference and some files name them. A
line that still has the word is dropped, and a test looks for it in the output.
"""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ElementTree
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from .. import config
from ..bundles.model import FeedError
from .model import Made, put, text
from .stream import tar_members

BASELINE, STIG, RULES = "osconfig-windows", "powerstig", "complianceascode"
ROLES = {"domain controller": "dc", "member server": "member", "workgroup member": "workgroup", "domain-controller": "dc", "domain-member": "member", "workgroup-member": "workgroup"}
SEVERITY = {"critical": "high", "important": "medium", "warning": "medium", "informational": "low", "high": "high", "medium": "medium", "low": "low"}
_FORBIDDEN = re.compile(r"(?<![A-Za-z])CIS(?![A-Za-z])|Center for Internet Security", re.IGNORECASE)
_Loader: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

_CSV = re.compile(r"security/(SecurityBaseline_WindowsServer_2025|Defender_Antivirus|LAPS|SecuredCore)-([0-9]{4})\.csv", re.ASCII)
_YAML = re.compile(r"manifests/azure-security-baseline-windows-server-(2016|2019|2022)-(domain-controller|domain-member|workgroup-member)\.yaml", re.ASCII)
_PROCESSED = re.compile(r"source/StigData/Processed/WindowsServer-(2016|2019|2022|2025)-(DC|MS)-([0-9]+)\.([0-9]+)\.xml", re.ASCII)
_KEY = re.compile(r"(?:HKLM|HKEY_LOCAL_MACHINE|HKCU|HKEY_CURRENT_USER|HKU|HKEY_USERS):?\\[^\x00-\x1f]{1,400}", re.IGNORECASE)
_STIG_ID = re.compile(r"WN[0-9]{2}-[A-Z]{2}-[0-9]{6}", re.ASCII)
_VULN_ID = re.compile(r"V-[0-9]{4,7}", re.ASCII)  # PowerSTIG adds ".a" when one rule sets two values
_NIST = re.compile(r"[A-Z]{2}-[0-9]{1,2}(?:\([0-9]{1,2}\))?", re.ASCII)


def forbidden(value: Any) -> bool:
    """True when a line names the CIS Benchmarks."""
    return bool(_FORBIDDEN.search(json.dumps(value, ensure_ascii=False)))


# --- the wanted value -------------------------------------------------------------------

_TOKEN = re.compile(r"\s*(?:([A-Za-z]+)\(|'((?:[^'\\]|\\.)*)'|(-?[0-9]+)|(null)|([),]))", re.ASCII)


def wanted(words: str) -> dict[str, Any]:
    """"OneOf(Equals(0), Equals(null))" as {"one_of": [0, null]}. Raises ValueError for anything that is not known.

    null stands for "not set". The grammar is the one of the column "Expected Value" of OSConfig.
    """
    position = 0

    def token() -> tuple[str, Any]:
        nonlocal position
        match = _TOKEN.match(words, position)
        if not match:
            raise ValueError(f"cannot read {words[position:position + 40]!r}")
        position = match.end()
        call, quoted, number, null, sign = match.groups()
        if call is not None:
            return "call", call
        if quoted is not None:
            return "value", quoted.replace("\\\\", "\\")
        if number is not None:
            return "value", int(number)
        return ("value", None) if null is not None else ("sign", sign)

    def arguments(depth: int) -> list[Any]:
        """The values between the brackets. "..." stands for a place that is empty, as in "Range(14, )"."""
        out: list[Any] = []
        while True:
            kind, value = token()
            if kind == "sign":
                if value == ")" and not out:
                    return out
                out.append(...)
                sign = value
            else:
                out.append(call(value, depth + 1) if kind == "call" else value)
                kind, sign = token()
                if kind != "sign":
                    _fail(words)
            if sign == ")":
                return out

    def call(name: str, depth: int) -> dict[str, Any]:
        if depth > 4:
            _fail(words)
        given = arguments(depth)
        plain = [a for a in given if not isinstance(a, dict) and a is not ...]
        if name == "Equals" and len(given) == 1 and len(plain) == 1:
            return {"one_of": plain}
        if name == "Range" and len(given) == 2 and plain and all(a is ... or isinstance(a, int) for a in given):
            return {key: a for key, a in zip(("from", "to"), given) if a is not ...}
        if name in ("ContainsExactly", "ContainsAtMost", "ContainsAtLeast") and len(plain) == len(given):
            return {{"ContainsExactly": "exactly", "ContainsAtMost": "at_most", "ContainsAtLeast": "at_least"}[name]: plain}
        if name == "OneOf" and given and all(isinstance(a, dict) and set(a) == {"one_of"} for a in given):
            return {"one_of": [v for a in given for v in a["one_of"]]}
        if name == "Not" and len(given) == 1 and isinstance(given[0], dict) and set(given[0]) == {"one_of"}:
            return {"none_of": given[0]["one_of"]}
        return _fail(words)

    kind, value = token()
    result = call(value, 0) if kind == "call" else _fail(words)
    if words[position:].strip():
        _fail(words)
    return result


def _fail(words: str) -> Any:
    raise ValueError(f"cannot read {words[:60]!r}")


def _registry(key: str, name: str) -> dict[str, str] | None:
    """{"key", "value"} with one spelling of the hive, or None."""
    key = key.strip().rstrip("\\")
    if not _KEY.fullmatch(key) or not name.strip():
        return None
    hive, _, path = key.partition("\\")
    hive = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU", "HKEY_USERS": "HKU"}.get(hive.rstrip(":").upper(), hive.rstrip(":").upper())
    return {"key": f"{hive}\\{path}", "value": name.strip()}


# --- Windows ----------------------------------------------------------------------------


class _Windows:
    """Collects what the sources say about one setting of one release."""

    def __init__(self, made: Made) -> None:
        self.made = made
        self.settings: dict[tuple[str, str, str], dict[str, Any]] = {}

    def at(self, release: str, kind: str, where: dict[str, str], title: str) -> dict[str, Any]:
        spelling = "\\".join(where.values())
        return self.settings.setdefault((release, kind, spelling.lower()), {"id": f"windows-server-{release}/{kind}/{spelling}", "system": f"windows-server-{release}", "kind": kind, "where": where, "title": title, "asks": []})

    def ask(self, setting: dict[str, Any], source: str, want: dict[str, Any], roles: list[str], **more: Any) -> None:
        """One source asks for one value. The same value for several roles becomes one entry."""
        for known in setting["asks"]:
            if known["source"] == source and known["want"] == want and {k: v for k, v in known.items() if k not in ("source", "want", "roles")} == more:
                known["roles"] = sorted(set(known["roles"]) | set(roles))
                return
        setting["asks"].append({"source": source, "want": want, "roles": sorted(set(roles)), **more})


def _baseline_csv(windows: _Windows, raw: bytes, topic: str) -> None:
    rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline="")))
    if not rows or not {"Name", "Control Name", "Registry Key", "Registry Value", "Severity", "Category"} <= set(rows[0]):
        raise FeedError("settings-windows: the table of OSConfig does not have the known columns")
    for row in rows:
        windows.made.entries += 1
        where = _registry(row["Registry Key"], row["Registry Value"])
        kind = "registry"
        if where is None:
            kind = {"Audit Policy": "audit-policy", "Security Policy": "security-policy"}.get(row["Category"], "")
            # The control of an audit policy has the name that the other sources use for it.
            named = row["Control Name"] if kind == "audit-policy" and row["Control Name"].startswith("Audit ") else ""
            where = {"policy": named or row.get("CSP Path", "").rpartition("/")[2] or row["Name"]}
        if not kind:
            windows.made.notes.add("OSConfig: a setting without a place in the registry or a policy", row["Name"])
            continue
        asks: dict[str, list[str]] = defaultdict(list)
        for column, value in row.items():
            if column and column.startswith("Expected Value") and value:
                role = ROLES.get(column.partition(": ")[2].lower())
                roles = [role] if role else [ROLES[r.strip().lower()] for r in row["Availability"].split(",") if r.strip().lower() in ROLES]
                asks[value.strip()].extend(roles)
        available = {ROLES[r.strip().lower()] for r in row["Availability"].split(",") if r.strip().lower() in ROLES}
        readable = []
        for value, roles in asks.items():
            kept = [r for r in roles if not available or r in available]
            if not kept or value.upper() in ("NA", "N/A"):
                continue
            try:
                readable.append((wanted(value), kept))
            except ValueError as exc:
                windows.made.notes.add("OSConfig: a wanted value with a pattern, left to a person", f"{row['Name']}: {exc}")
        if not readable:
            continue
        setting = windows.at("2025", kind, where, text(row["Control Name"], 200) or row["Name"])
        put(setting, type=row["Registry Value Type"] or None, severity=SEVERITY.get(row["Severity"].lower()), topic=topic if topic != "SecurityBaseline_WindowsServer_2025" else None,
            why=text(row.get("Security Impact"), 500), risk=text(row.get("Change Risk Level"), 300),
            nist=sorted(set(_NIST.findall(row.get("NIST SP 800-53 Rev 5", "")))), stig=sorted(set(_STIG_ID.findall(row.get("STIG ID", "")))))
        for want, roles in readable:
            windows.ask(setting, BASELINE, want, roles)


def _baseline_yaml(windows: _Windows, raw: bytes, release: str, role: str) -> None:
    try:
        document = yaml.load(raw, Loader=_Loader)  # a safe loader
        resources = document["resources"]
    except (yaml.YAMLError, KeyError, TypeError) as exc:
        raise FeedError(f"settings-windows: a manifest of OSConfig cannot be read: {type(exc).__name__}") from None
    for resource in resources:
        windows.made.entries += 1
        try:
            kind, properties, name = resource["type"].rpartition("/")[2], resource["properties"], text(resource["name"], 200)
            where: dict[str, str] | None
            if kind == "Registry":
                where, place = _registry(properties["keyPath"], properties["valueName"]), "registry"
            elif kind == "AuditPolicy":
                where, place = {"policy": name}, "audit-policy"
            elif kind in ("UserRightsAssignment", "AccountPolicy"):
                where, place = {"policy": properties["name"]}, "user-right" if kind == "UserRightsAssignment" else "account-policy"
            else:
                where, place = None, ""
            value = properties["value"]
        except (KeyError, TypeError, AttributeError):
            windows.made.unusable.add("OSConfig: a resource without the known form", str(resource)[:120])
            continue
        if where is None or not isinstance(value, (str, int, bool, list)):
            windows.made.notes.add("OSConfig: a resource of another kind", f"{kind} {name}")
            continue
        setting = windows.at(release, place, where, name)
        put(setting, type=properties.get("valueType"))
        windows.ask(setting, BASELINE, {"exactly": value} if isinstance(value, list) else {"one_of": [value]}, [role])


def _stig(windows: _Windows, raw: bytes, release: str, role: str) -> None:
    if re.search(rb"<!(DOCTYPE|ENTITY)", raw):
        raise FeedError("settings-windows: a file of PowerSTIG defines entities")
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise FeedError(f"settings-windows: a file of PowerSTIG is not XML: {exc}") from None
    edition = f"{root.get('stigid')} {root.get('fullversion')}"
    for rule in root.iter("Rule"):
        number = _VULN_ID.match(rule.get("id", ""))
        kind = rule.get("dscresource", "")
        if kind in ("None", ""):
            continue  # for a person to look at
        windows.made.entries += 1
        found = {child.tag: (child.text or "").strip() for child in rule}
        if not number:
            windows.made.unusable.add("PowerSTIG: a rule without a number", rule.get("id", "")[:40])
            continue
        if kind in ("Registry", "RegistryPolicyFile"):
            where, place = _registry(found.get("Key", ""), found.get("ValueName", "")), "registry"
            if where is None or found.get("OrganizationValueRequired") == "True" or not found.get("ValueData") and found.get("Ensure") != "Absent":
                windows.made.notes.add("PowerSTIG: a value that each organisation chooses", number.group(0))
                continue
            data: Any = found.get("ValueData", "")
            if found.get("Ensure") == "Absent":
                want: dict[str, Any] = {"one_of": [None]}
            elif found.get("ValueType", "").lower() == "multistring":
                want = {"exactly": [v for v in re.split(r"[;\n]", data) if v]}
            else:
                want = {"one_of": [int(data) if re.fullmatch(r"-?[0-9]{1,18}", data) and found.get("ValueType", "").lower() in ("dword", "qword") else data]}
        elif kind == "UserRightsAssignment" and found.get("Constant"):
            where, place = {"policy": found["Constant"]}, "user-right"
            people = [text(v, 120) for v in found.get("Identity", "").split(",") if v.strip() and v.strip().upper() != "NULL"]
            want = {"exactly" if found.get("Force") == "True" else "at_least": people}
        elif kind == "AuditPolicySubcategory" and found.get("Subcategory"):
            where, place = {"policy": f"Audit {found['Subcategory']}"}, "audit-policy"
            want = {"at_least" if found.get("Ensure") == "Present" else "none_of": [found.get("AuditFlag", "")]}
        else:
            windows.made.notes.add("PowerSTIG: a rule of another kind", f"{kind} {number.group(0)}")
            continue
        setting = windows.at(release, place, where, (where.get("value") or where.get("policy") or "")[:200])
        setting.setdefault("severity", SEVERITY.get(rule.get("severity", ""), "medium"))
        windows.ask(setting, STIG, want, [role], rule=number.group(0), edition=text(edition, 80))


def _comparable(want: dict[str, Any]) -> set[str] | None:
    """The values that fulfil a wish, as text, or None when they cannot be listed."""
    return {"" if v is None else str(int(v) if isinstance(v, bool) else v).lower() for v in want["one_of"]} if set(want) == {"one_of"} else None


def _differs(asks: list[dict[str, Any]]) -> bool:
    """True when the two sources ask for values of one setting and role that have nothing in common."""
    for first in asks:
        for second in asks:
            if first["source"] < second["source"] and set(first["roles"]) & set(second["roles"]):
                a, b = _comparable(first["want"]), _comparable(second["want"])
                if a is not None and b is not None and not a & b:
                    return True
    return False


def read_windows(baselines: Path, stigs: Path) -> Made:
    made = Made()
    windows = _Windows(made)
    tables: dict[str, tuple[str, bytes]] = {}
    manifests = 0
    for name, raw in tar_members(baselines, config.MAX_REPOSITORY_UNPACKED_BYTES, wanted=lambda n: bool(_CSV.fullmatch(n) or _YAML.fullmatch(n)), max_member=config.MAX_REPOSITORY_FILE_BYTES):
        if match := _CSV.fullmatch(name):
            topic, edition = match.groups()
            if edition > tables.get(topic, ("", b""))[0]:
                tables[topic] = (edition, raw)
        elif match := _YAML.fullmatch(name):
            manifests += 1
            _baseline_yaml(windows, raw, match.group(1), ROLES[match.group(2)])
    if "SecurityBaseline_WindowsServer_2025" not in tables or manifests < 9:
        raise FeedError(f"settings-windows: OSConfig has {len(tables)} tables and {manifests} manifests of the known names")
    for topic in sorted(tables, key=lambda t: (t != "SecurityBaseline_WindowsServer_2025", t)):
        _baseline_csv(windows, tables[topic][1], topic)
    editions: dict[tuple[str, str], tuple[tuple[int, int], bytes]] = {}
    for name, raw in tar_members(stigs, config.MAX_REPOSITORY_UNPACKED_BYTES, wanted=lambda n: bool(_PROCESSED.fullmatch(n)), max_member=config.MAX_REPOSITORY_FILE_BYTES):
        release, role, major, minor = _PROCESSED.fullmatch(name).groups()  # type: ignore[union-attr]
        if (int(major), int(minor)) > editions.get((release, role), ((-1, -1), b""))[0]:
            editions[(release, role)] = ((int(major), int(minor)), raw)
    if len(editions) < 8:
        raise FeedError(f"settings-windows: PowerSTIG has files for {len(editions)} of 8 systems")
    for (release, role), (_, raw) in sorted(editions.items()):
        _stig(windows, raw, release, {"DC": "dc", "MS": "member"}[role])
    for setting in windows.settings.values():
        setting["asks"].sort(key=lambda a: (a["source"], a["roles"], json.dumps(a["want"])))
        if _differs(setting["asks"]):
            setting["differs"] = True
        if forbidden(setting):
            made.notes.add("line that names the CIS Benchmarks", setting["id"][:120])
            continue
        made.add(setting)
    return made


# --- Linux ------------------------------------------------------------------------------

_RULE = re.compile(r"linux_os/(?:[^/]+/)*([a-z0-9_]{3,150})/rule\.yml", re.ASCII)
_HOLE = "\ue000"


def _plain(raw: str) -> str:
    """The rule without the parts that a program of the project fills in: whole lines go, a part of a line becomes a mark."""
    kept = [line for line in raw.splitlines() if not re.match(r"\s*(\{\{\{|\{\{%|\{\{#).*(\}\}\}|%\}\}|#\}\})\s*$", line)]
    return re.sub(r"\{\{\{.*?\}\}\}|\{\{%.*?%\}\}|\{\{#.*?#\}\}", _HOLE, "\n".join(kept), flags=re.DOTALL)


def _values(value: Any, depth: int = 0) -> bool:
    """True for the simple values a template may have, without a hole."""
    if isinstance(value, dict):
        return depth < 2 and all(isinstance(k, str) and _values(v, depth + 1) for k, v in value.items())
    if isinstance(value, list):
        return depth < 3 and len(value) <= 60 and all(_values(v, depth + 1) for v in value)
    return value is None or isinstance(value, (bool, int, float)) or isinstance(value, str) and len(value) <= 500 and _HOLE not in value


def read_linux(path: Path) -> Made:
    made = Made()
    for name, raw in tar_members(path, config.MAX_REPOSITORY_UNPACKED_BYTES, wanted=lambda n: bool(_RULE.fullmatch(n)), max_member=config.MAX_REPOSITORY_FILE_BYTES):
        made.entries += 1
        rule = _RULE.fullmatch(name).group(1)  # type: ignore[union-attr]
        words = raw.decode("utf-8", "replace")
        template = words.partition("\ntemplate:")[2]
        if not template:
            made.notes.add("rule with a check of its own and no template", rule)
            continue
        if "{{%" in template:
            made.notes.add("rule whose template depends on the product", rule)
            continue
        try:
            document = yaml.load(_plain(words), Loader=_Loader)  # a safe loader
            kind, given = document["template"]["name"], document["template"].get("vars") or {}
            title, severity, references = document["title"], document["severity"], document.get("references") or {}
        except (yaml.YAMLError, KeyError, TypeError, AttributeError):
            made.notes.add("rule that cannot be read without the programs of the project", rule)
            continue
        title = text(title, 200) if isinstance(title, str) else ""
        if not isinstance(kind, str) or not isinstance(given, dict) or not _values(given) or not title or _HOLE in title:
            made.notes.add("rule that cannot be read without the programs of the project", rule)
            continue
        why = text(document.get("rationale"), 500)
        stig = sorted({n.strip() for key, value in references.items() if key.startswith("stigid") and isinstance(value, str) for n in value.split(",") if re.fullmatch(r"[A-Z0-9]{2,10}(-[A-Z0-9]{1,8}){1,3}", n.strip())})
        line = put(
            {"id": f"linux/{rule}", "system": "linux", "kind": kind, "where": given, "title": title, "severity": SEVERITY.get(severity, "medium")},
            why=why if _HOLE not in why else None, stig=stig, nist=sorted(set(_NIST.findall(str(references.get("nist", ""))))),
            url=f"https://github.com/ComplianceAsCode/content/blob/master/{name}",
        )
        if forbidden(line):
            made.notes.add("line that names the CIS Benchmarks", rule)
            continue
        made.add(line)
    return made
