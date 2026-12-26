"""Rows files and the change report of a run, into a directory for work and never into the content.

The files have the form of SPEC section 7.1 with the additions of format 1.2
(docs/PLATFORMS.md section 2.4): "months" in the header of a file about
Windows, "scheme", "listed", "repaired", "unknown" and "else_unknown" for network
systems. A file about a system that also holds statements of its maker names each
of these sources under "more".
"""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any

from .. import register
from ..bundles import files
from ..bundles.model import FIXED, UNDETERMINED, FeedError
from ..util import PipelineError, write_json
from . import boxes, devices
from .schemes import compare

FORMAT = "1.3"
FEED = "cve-list"
URL = "https://www.cve.org/CVERecord?id={id}"
LICENCE = "CVE Program Terms of Use (cve.org/Legal/TermsOfUse)"
SUMMARY = "summary.json"

# The gate of docs/COVERAGE.md section 1, with one more limit.
MOVED = 0.10  # rows added, removed or changed
HIDDEN = 0.01  # changes after which a host is no longer told something


def check_directory(directory: Path) -> Path:
    """Refuse a place from which a scanner or a release could take the files unseen.

    They get into the content through "provaforge bundle --prepared" alone, with its change
    report, its gate and the approval of a person. So none may lie in content/ or beside an
    index, a test index included.
    """
    directory = Path(directory).resolve()
    if "content" in directory.parts:
        raise PipelineError(f"{directory} is a content directory: write the files somewhere else, provaforge bundle --prepared takes them from there")
    for parent in (directory, *directory.parents):
        if (parent / "index.json").exists() or (parent / "index.json.sig").exists():
            raise PipelineError(f"{parent} holds a content index: write the files somewhere else, provaforge bundle --prepared takes them from there")
    if directory.exists() and any(p.name.startswith("index.json") for p in directory.rglob("index.json*")):
        raise PipelineError(f"{directory} holds a content index")
    return directory


def write_windows(directory: Path, result: Any, feed_time: str) -> dict[str, Any]:
    """Write one rows file per release and return the summary that the gate compares."""
    directory = check_directory(directory)
    releases = {}
    for item in result.releases:
        release, rows = item.release, item.rows
        if not len(rows):
            continue
        header = {
            "kind": "rows", "schema_version": FORMAT, "distro": release.distro, "release": release.release,
            "ecosystem": "windows", "package_kind": "binary", "feed": FEED, "feed_time": feed_time, "url": URL, "licence": LICENCE,
            "line": release.line, "months": dict(sorted(item.months.items(), key=lambda kv: int(kv[0].rsplit(".", 1)[1]))),
        }  # fmt: skip
        lines = [files.dump(header)]
        lines += [files.dump(files.package_line(package, "", rows.packages[(package, "")])) for package, _ in sorted(rows.packages)]
        files.write(directory, rows.path, b"\n".join(lines) + b"\n", len(lines) - 1, header)
        releases[release.key] = {
            "rows": len(rows), "statements": item.bounds_read, "unreadable": item.unreadable, "doubts": dict(sorted(item.doubts.items())),
            "builds": len(item.months), "rare": dict(sorted(item.rare.items())), "out_of_order": dict(sorted(item.out_of_order.items())), "other_lines": dict(sorted(item.other_lines.items())),
            "months_out_of_order": item.disorder,
        }  # fmt: skip
    summary = {
        "feed": FEED, "feed_time": feed_time, "releases": releases,
        "names_not_known": result.names.as_list(), "architectures": result.platforms.as_list(), "written_by_others": result.others.as_list(),
    }  # fmt: skip
    write_json(directory / SUMMARY, summary)
    return summary


def write_devices(directory: Path, reader: devices.Reader, feed_time: str, summary: dict[str, Any], times: dict[str, str] | None = None) -> dict[str, Any]:
    """Write one file per system and add the numbers to the summary. times: when each further source was last asked. A source
    that was not, or never, has the day on which its pages were read for the typed lines."""
    directory = check_directory(directory)
    summary["systems"], typed = {}, boxes.typed_on(boxes.typed())
    for system in devices.SYSTEMS:
        line = reader.line(system)
        if len(line) == 1:
            continue
        said = reader.said[system.id].values()
        more = []
        for feed in sorted({feed for one in said for feed in one.by}):
            source = register.load().of_feed(feed)
            more.append({"feed": feed, "feed_time": (times or {}).get(feed) or typed.get(feed) or feed_time, "url": source.data["address"], "licence": source.licence, "attribution": source.attribution()})
        header = {
            "kind": "rows", "schema_version": FORMAT, "distro": system.id, "release": "all", "ecosystem": "device", "package_kind": "binary",
            "scheme": system.scheme, "feed": FEED, "feed_time": feed_time, "url": URL, "licence": LICENCE,
            **({"more": more} if more else {}),
        }  # fmt: skip
        files.write(directory, f"rows/{system.id}-all.jsonl.gz", files.dump(header) + b"\n" + files.dump(line) + b"\n", 1, header)
        summary["systems"][system.id] = {
            "cves": len(reader.said[system.id]), "statements": reader.versions[system.id], "unreadable": reader.unreadable[system.id],
            "undetermined": len(line.get("undetermined", [])), "else_unknown": len(line.get("else_unknown", [])), "doubts": reader.doubts(system),
            "repaired": len({cve for item in line.get("repaired", []) for cve in item["ids"]}), "from_the_maker": sum(1 for one in said if one.by),
        }  # fmt: skip
    summary["product_names_near"] = reader.near.as_list()
    summary["not_believed"] = reader.notes.as_list()
    write_json(directory / SUMMARY, summary)
    return summary


def read_rows(path: Path) -> tuple[dict[str, Any], dict[tuple[str, str], str]]:
    """(header, (line, CVE) -> statement) of a file of this module.

    For Windows the statement is the fixed build, "" for undetermined. For a system
    it is the text of everything that the line says about the CVE.
    """
    try:
        lines = gzip.decompress(path.read_bytes()).decode("utf-8").splitlines()
        header = json.loads(lines[0])
        out: dict[tuple[str, str], str] = {}
        for line in map(json.loads, lines[1:]):
            if header["ecosystem"] == "device":
                parts: dict[str, list[str]] = {}
                for item in line.get("ranges", []):
                    for cve in item["ids"]:
                        parts.setdefault(cve, []).append(f"{item['introduced']} to {item.get('fixed', 'open')}")
                for version, cves in line.get("listed", {}).items():
                    for cve in cves:
                        parts.setdefault(cve, []).append(version)
                out.update({(line["package"], cve): "; ".join(sorted(said)) for cve, said in parts.items()})
                out.update({(line["package"], cve): "" for cve in line.get(UNDETERMINED, [])})
                continue
            out.update({(line["package"], cve): build for build, cves in line.get(FIXED, {}).items() for cve in cves})
            out.update({(line["package"], cve): "" for cve in line.get(UNDETERMINED, [])})
        return header, out
    except (OSError, EOFError, ValueError, KeyError, IndexError) as exc:
        raise FeedError(f"{path.name}: {exc}") from exc


def gate(before: Path, after: Path) -> list[str]:
    """Reasons why the new files must not replace the old ones without a person. Empty when the gate is open."""
    reasons: list[str] = []
    old, new = ({**s["releases"], **{f"{k}-all": v for k, v in s.get("systems", {}).items()}} for s in (_summary(before), _summary(after)))
    for key, was in sorted(old.items()):
        if key not in new:
            reasons.append(f"{key}: there are no rows any more")
            continue
        share, shared = (x["unreadable"] / max(1, x["statements"]) for x in (was, new[key]))
        if shared > share + 1e-9:
            reasons.append(f"{key}: the share of versions that cannot be read rose from {share:.2%} to {shared:.2%}")
        name = f"rows/{key}.jsonl.gz"
        head, a = read_rows(Path(before) / name)
        headed, b = read_rows(Path(after) / name)
        moved = sum(1 for k in a.keys() | b.keys() if a.get(k) != b.get(k))
        hidden = [k for k in a if _hides(a[k], b.get(k), windows="months" in head)]
        if moved > MOVED * len(a):
            reasons.append(f"{key}: {moved} of {len(a)} rows moved, more than {MOVED:.0%}")
        if len(hidden) > HIDDEN * len(a):
            reasons.append(f"{key}: {len(hidden)} rows hide a finding that the old file gave, for example CVE-{hidden[0][1]} in {hidden[0][0]}")
        for build, month in sorted(head.get("months", {}).items()):
            if headed["months"].get(build) != month:
                reasons.append(f"{key}: the build {build} was from {month} and is now from {headed['months'].get(build, 'no month')}")
    return reasons


def _summary(directory: Path) -> dict[str, Any]:
    return json.loads((Path(directory) / SUMMARY).read_text(encoding="utf-8"))


def _hides(old: str, new: str | None, *, windows: bool) -> bool:
    """Whether a host that the old row called affected, or told that nobody knows, hears less from the new one."""
    if new is None:
        return True
    if not old or not new:
        return False  # "nobody knows" beside a build is a statement on both sides
    if windows:
        return compare("winbuild", new, old) == -1
    return not set(old.split("; ")) <= set(new.split("; "))


def read_reviewed(path: Path | None) -> dict[tuple[str, str], str]:
    """Bounds that a person has looked at: a JSON list of {"release", "bound", "answer", "by", "day", "why"}."""
    if path is None:
        return {}
    out = {}
    for entry in json.loads(Path(path).read_text(encoding="utf-8")):
        if set(entry) != {"release", "bound", "answer", "by", "day", "why"} or entry["answer"] not in ("ok", "wrong"):
            raise PipelineError(f"{path}: an entry needs release, bound, answer (ok or wrong), by, day and why, and nothing else")
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", entry["day"]) or not entry["by"].strip() or not entry["why"].strip():
            raise PipelineError(f"{path}: {entry['release']} {entry['bound']} does not say who looked at it, when and why the answer is right")
        out[(entry["release"], entry["bound"])] = entry["answer"]
    return out
