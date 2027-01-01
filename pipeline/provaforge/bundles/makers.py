"""Rows files of format 1.3 on their way into the content: Windows, systems, programs and libraries.

They are not made by "provaforge bundle". Three programs write them into a directory for
work: python -m provaforge.cvelist rows, python -m provaforge.microsoft rows and
provaforge lists rows. "provaforge bundle --prepared DIRECTORY" takes them from there,
checks each one the way the scanner does, and puts it beside the files of the feeds, under
the same change report, the same gate and the same approval.

Two directories can have a file about the same release of Windows: one from the CVE List
alone, and one from Microsoft's own list that the CVE List completes. The second one is
taken. Two others about one thing are a mistake.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import config, register, schemas
from ..cvelist import devices, vectors
from ..cvelist.schemes import parse
from ..microsoft import products
from ..util import parse_json
from . import files
from .model import FIXED, UNDETERMINED, FeedError

FORMAT = "1.3"
CVE_LIST, MICROSOFT = "cve-list", "msrc-cvrf"
WINDOWS = "windows"
_LISTS = ("ranges", "repaired", "unknown", "unless")
_MAX_PROBES = 400  # versions that are tried for one changed flaw

Said = dict[str, Any]  # what one line says about one flaw: the line with nothing else in it


@dataclass
class Statements:
    """A file of format 1.3. Its length is the number of flaws in lines, as for ReleaseRows."""

    path: str
    header: dict[str, Any]
    lines: list[dict[str, Any]] = field(default_factory=list)

    def __len__(self) -> int:
        return sum(len(_cves(line)) for line in self.lines)

    def cves(self) -> set[str]:
        return {cve for line in self.lines for cve in _cves(line)}

    def said(self) -> dict[tuple[str, str], Said]:
        """(line, CVE) -> what the line says about it alone."""
        out: dict[tuple[str, str], Said] = {}
        for line in self.lines:
            for key, value in line.items():
                if isinstance(value, dict):
                    pairs = [(cve, {text: 0}) for text, cves in value.items() for cve in cves]
                elif key in _LISTS:
                    pairs = [(cve, [{k: v for k, v in item.items() if k != "ids"}]) for item in value for cve in item["ids"]]
                elif isinstance(value, list) and key != "updates":
                    pairs = [(cve, True) for cve in value]
                else:
                    continue
                for cve, what in pairs:
                    one = out.setdefault((line["package"], cve), {})
                    if key not in one:
                        one[key] = what
                    elif isinstance(what, dict):
                        one[key].update(what)
                    elif isinstance(what, list):
                        one[key] += what
        return out


def _cves(line: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    for key, value in line.items():
        if isinstance(value, dict):
            found.update(cve for cves in value.values() for cve in cves)
        elif key in _LISTS:
            found.update(cve for item in value for cve in item["ids"])
        elif isinstance(value, list) and key != "updates":
            found.update(value)
    return found


def is_header(header: dict[str, Any]) -> bool:
    return header.get("kind") == "rows" and header.get("schema_version") == FORMAT


def header_of(directory: Path, entry: dict[str, Any]) -> dict[str, Any]:
    """The header alone, of a file that was checked before."""
    return parse_json(files.raw_of(directory, entry).partition(b"\n")[0])


def read(directory: Path, entry: dict[str, Any], *, exact: bool = False) -> Statements:
    """The file of an entry of an index. exact is for a file from another job: see files.read_rows."""
    raw = files.raw_of(directory, entry)
    out = check(entry["path"], raw)
    if len(out.lines) != entry["records"] or files.differs(out.header, entry):
        raise FeedError(f"{entry['path']}: the header or the number of lines is not the one of its entry")
    if exact:
        files.as_written(entry, raw, b"\n".join(map(files.dump, (out.header, *out.lines))) + b"\n")
    return out


def check(path: str, raw: bytes) -> Statements:
    """Read the text of a file and check what the scanner checks, so that no line is skipped there."""
    lines = raw.split(b"\n")
    if len(lines) < 3 or lines.pop() != b"":
        raise FeedError(f"{path}: no header and lines")
    try:
        documents = [parse_json(line) for line in lines]
    except ValueError as exc:
        raise FeedError(f"{path}: {exc}") from None
    head = documents[0]
    if not is_header(head):
        raise FeedError(f"{path}: no rows file of format {FORMAT}")
    kind = WINDOWS if head.get("ecosystem") == WINDOWS else "maker"
    branches = kind == "maker" and "name" in head
    last = ""
    for number, (document, text) in enumerate(zip(documents, lines), 1):
        ref = f"{schemas.BUNDLE_REF}#/$defs/{kind}_header" if number == 1 else f"{schemas.BUNDLE_REF}#/$defs/{'branch' if branches else kind}_line"
        errors = schemas.schema_errors(ref, document)
        if not errors and len(text) > config.MAX_BUNDLE_LINE_BYTES:
            errors = [f"{len(text)} bytes are over the cap of {config.MAX_BUNDLE_LINE_BYTES}"]
        if not errors and number > 1:
            errors = _wrong(head, document, branches)
            if document["package"] <= last and not branches:
                errors.append("the lines are not in order")
            last = document["package"]
        if errors:
            raise FeedError(f"{path}, line {number}: {errors[0]}")
    if head["ecosystem"] == "device" and (len(documents) != 2 or documents[1]["package"] != head["distro"]):
        raise FeedError(f"{path}: a file about a system has one line, and it names the system")
    out = Statements(path, head, documents[1:])
    if path != f"rows/{head['distro']}-{head['release']}.jsonl.gz":
        raise FeedError(f"{path} is not the name of a file about {head['distro']} {head['release']}")
    return out


def _wrong(head: dict[str, Any], line: dict[str, Any], branches: bool) -> list[str]:
    """What the JSON Schema cannot see: ids in order, and versions that the scheme can read."""
    out = []
    for key, value in line.items():
        groups = list(value.values()) if isinstance(value, dict) else [i["ids"] for i in value] if key in _LISTS else [value] if isinstance(value, list) and key != "updates" else []
        if any(a >= b for ids in groups for a, b in zip(ids, ids[1:])):
            out.append(f"{key}: ids that are not in order")
    if head["ecosystem"] == WINDOWS or head["scheme"] == "kb":
        return out
    scheme = line.get("scheme", head["scheme"])
    bad = [v for v in vectors.bounds(line) if parse(scheme, v) is None and not (branches and v == line.get("from"))]
    return out + [f"{v!r} is no version of the scheme {scheme}" for v in bad[:1]]


def known_head(head: dict[str, Any]) -> bool:
    """Whether the page and the licence in a header are those of the source that it names. A person opens the page to check a row."""
    from ..cvelist import write as cve_records

    def right(feed: str, url: str, licence: str) -> bool:
        if feed in (CVE_LIST, MICROSOFT):
            return url == cve_records.URL and licence in (cve_records.LICENCE, products.LICENCE)
        source = register.load().of_feed(feed)
        return url == source.data["address"] and licence == source.licence

    try:
        return right(head["feed"], head["url"], head["licence"]) and all(
            right(item["feed"], item["url"], item["licence"]) and item.get("attribution") == register.load().of_feed(item["feed"]).attribution() for item in head.get("more", [])
        )
    except (register.NotAllowed, KeyError, TypeError):
        return False


def collect(directories: list[Path]) -> tuple[list[tuple[Statements, bytes]], list[str]]:
    """(every file of the directories with its text, one line for each file that another one replaces)."""
    found: dict[str, tuple[Statements, bytes, Path]] = {}
    replaced = []
    for directory in directories:
        paths = sorted(Path(directory).glob("rows/*.jsonl.gz"))
        if not paths:
            raise FeedError(f"{directory} holds no rows file")
        for path in paths:
            raw = files.unpack_file(path)
            name = f"rows/{path.name}"
            one = check(name, raw)
            for feed in feeds_of(one.header):
                try:
                    source = register.load().of_feed(feed)
                except register.NotAllowed as exc:
                    raise FeedError(f"{name}: {exc}") from None
                if source.closed:
                    raise FeedError(f"{name}: {source.why_not()}")
            if name in found:
                other = found[name][0]
                more, less = ("completed_from" in x.header for x in (one, other))
                if one.header["ecosystem"] != WINDOWS or more == less:
                    raise FeedError(f"{name} is in {found[name][2]} and in {directory}. One of the two has to go")
                replaced.append(f"{name}: the file from {(one if more else other).header['feed']} is taken, the one from {(other if more else one).header['feed']} is not")
                if not more:
                    continue
            found[name] = (one, raw, Path(directory))
    return [(one, raw) for _, (one, raw, _) in sorted(found.items())], replaced


def feeds_of(header: dict[str, Any]) -> list[str]:
    """Every source whose data is in a file, by the words of its header."""
    return [header["feed"], *header.get("completed_from", []), *(item["feed"] for item in header.get("more", []))]


# --- changes ------------------------------------------------------------------------------


def says(said: Said) -> str:
    """Everything that a line says about a flaw, in words."""
    words = []
    for key, value in said.items():
        if key == "ranges":
            words += [f"affected from {i['introduced']}" + (f", fixed in {i['fixed']}" if "fixed" in i else ", no fix") for i in value]
        elif key in ("repaired", "unknown"):
            words += [f"{'repaired' if key == 'repaired' else 'unknown'} from {i['from']}" + (f" to before {i['below']}" if "below" in i else "") for i in value]
        elif key == "unless":
            words += [f"unless {i['patch']}" for i in value]
        elif key == "listed":
            words.append("affected: " + ", ".join(list(value)[:5]) + (f" and {len(value) - 5} more" if len(value) > 5 else ""))
        elif isinstance(value, dict):
            names = {FIXED: "fixed in", "since": "undetermined before", "hotpatch": "hotpatch", "hotpatch_kb": "a hotpatch of its own, KB", "package_kb": "a package of its own, KB", "day": "repaired on the day", "only": "only on"}
            words.append(f"{names.get(key, key)} " + ", ".join(value))
        else:
            words.append({"unfixed": "no fix", UNDETERMINED: "undetermined", "else_unknown": "any other branch unknown", "step": "a further step is needed"}[key])
    return "; ".join(words)


def _line(package: str, cve: str, said: Said, like: dict[str, Any]) -> dict[str, Any]:
    """The line back from what it says about one flaw."""
    out: dict[str, Any] = {k: v for k, v in like.items() if k in ("package", "name", "scheme", "line", "from", "updates")} or {"package": package}
    for key, value in said.items():
        if isinstance(value, dict):
            out[key] = {text: [cve] for text in value}
        else:
            out[key] = [{**item, "ids": [cve]} for item in value] if isinstance(value, list) else [cve]
    return out


def _number(build: str) -> list[int]:
    return [int(part) for part in build.split(".")]


def weaker(old: Statements, new: Statements, package: str, cve: str, was: Said, now: Said) -> str:
    """A version whose machine had a finding by the old file and does not by the new one, "" when there is none.

    A finding that ends because a repair came out is no such change: the old file named none.
    """
    if old.header["ecosystem"] == WINDOWS:
        for key in (FIXED, "hotpatch"):
            before, after = was.get(key), now.get(key)
            if before and (after or key == FIXED):
                a, b = next(iter(before)), next(iter(after)) if after else ""
                if not b or _number(b) < _number(a):
                    return a
        return ""
    lines = {}
    for name, file, said in (("old", old, was), ("new", new, now)):
        like = next((x for x in file.lines if x["package"] == package), {})
        lines[name] = _line(package, cve, said, like)
    bounds = sorted({*vectors.bounds(lines["old"]), *vectors.bounds(lines["new"])})
    probes = dict.fromkeys(v for bound in bounds for v in (bound, *vectors.beside(bound)))
    for version in list(probes)[:_MAX_PROBES]:
        a, b = (_answer(file.header, lines[name], version, cve) for name, file in (("old", old), ("new", new)))
        if a == devices.AFFECTED and b != devices.AFFECTED and not _got_a_fix(was, now):
            return version
    return ""


def _got_a_fix(was: Said, now: Said) -> bool:
    """The old line had no repair at all, and the new one names one."""
    open_ = any("fixed" not in item for item in was.get("ranges", [])) or "unfixed" in was
    return open_ and (any("fixed" in item for item in now.get("ranges", [])) or FIXED in now or "repaired" in now)


def _answer(head: dict[str, Any], line: dict[str, Any], version: str, cve: str) -> str:
    if "name" not in head:
        return devices.judge(line, line.get("scheme", head["scheme"]), version).get(cve, devices.UNKNOWN)
    if head["scheme"] == "kb":
        said = products.judge(head, [line], branch=line["package"], kbs=[version])
    else:
        said = products.judge(head, [line], version)
    return (said or {}).get(cve, devices.UNKNOWN)
