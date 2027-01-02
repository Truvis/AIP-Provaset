"""What the lists are used for today: facts about one flaw, the order of work, and a second look at the table of platforms."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any, Iterable

from .. import platforms
from ..bundles import files, makers
from ..bundles.build import load_previous
from ..bundles.build import MANIFEST as BUNDLE_MANIFEST
from ..bundles.model import short_id
from ..util import PipelineError, read_json, require_cve_id
from . import build, industrial, keys

# The os-release ID of a distribution -> the product in the list end-of-support.
PRODUCTS = {
    "almalinux": "almalinux", "alpine": "alpine-linux", "amzn": "amazon-linux", "debian": "debian", "fedora": "fedora", "ol": "oracle-linux",
    "opensuse-leap": "opensuse", "rhel": "rhel", "rocky": "rocky-linux", "sles": "sles", "sl-micro": "suse-linux-micro", "ubuntu": "ubuntu",
}

# Lists with one line per flaw, and those whose lines are programs or libraries with their flawed versions.
ONE_FLAW = ("attacked", "attacked-eu", "decisions", "microsoft-flaws", "exploit-db", "exploit-repositories", "exploit-forecast", "oracle-patches")
VERSIONS = ("server-software", "libraries", "industrial", *(name for name in build.LISTS if name.startswith("maker-")))


class Lists:
    """The lists of one directory. A file is read when it is asked for the first time."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self._entries = build.load_manifest(self.directory)
        if not self._entries:
            raise PipelineError(f"{self.directory} holds no lists. Run provaforge lists build first")
        self._read: dict[str, tuple[dict[str, Any], dict[str, dict[str, Any]]]] = {}
        self._flaws: dict[str, dict[str, list[dict[str, Any]]]] = {}

    def has(self, name: str) -> bool:
        return name in self._entries

    def lines(self, name: str) -> dict[str, dict[str, Any]]:
        if name not in self._entries:
            raise PipelineError(f"{self.directory} has no list {name}")
        if name not in self._read:
            self._read[name] = build.read(self.directory, self._entries[name])
        return self._read[name][1]

    def head(self, name: str) -> dict[str, Any]:
        """The first line of a list."""
        self.lines(name)
        return self._read[name][0]

    def sources(self, name: str) -> list[dict[str, Any]]:
        return self._entries[name]["sources"]

    def _by_cve(self, name: str) -> dict[str, list[dict[str, Any]]]:
        """CVE without "CVE-" -> [{"package", flaw}] of a list of flawed versions."""
        if name not in self._flaws:
            found: dict[str, list[dict[str, Any]]] = {}
            for package, line in self.lines(name).items():
                for flaw in line["flaws"]:
                    for cve in flaw.get("cve", []):
                        found.setdefault(cve, []).append({"package": package, **flaw})
            self._flaws[name] = found
        return self._flaws[name]

    def about(self, cve_id: str) -> dict[str, Any]:
        """Everything the lists say about one CVE, each part with its source and licence."""
        short = require_cve_id(cve_id).removeprefix("CVE-")
        out: dict[str, Any] = {"id": f"CVE-{short}"}
        for name in (*ONE_FLAW, *VERSIONS):
            if not self.has(name):
                continue
            said: Any = self._by_cve(name).get(short) if name in VERSIONS else self.lines(name).get(short)
            if said:
                out[name] = {"says": said, "sources": [{k: s[k] for k in ("id", "time", "url", "licence", "attribution")} for s in self.sources(name)]}
        return out

    def key(self, raw: bytes) -> dict[str, Any]:
        """What the list known-keys says about the public key in a certificate or in a host key. No entry says nothing about the key."""
        identifier = keys.key_id(keys.number_in(raw))
        return {"id": identifier, "known": self.lines("known-keys").get(identifier), "sources": [{k: s[k] for k in ("id", "time", "url", "licence", "attribution")} for s in self.sources("known-keys")]}


def device(lists: Lists, words: str, version: str) -> dict[str, Any]:
    """What is known about a controller, a building or a medical device in a version that an operator names. Nothing is asked of the machine."""
    found = industrial.about(lists.lines("industrial"), words, version)
    return {"version": version, "products": found, "sources": [{k: s[k] for k in ("id", "time", "url", "licence")} for s in lists.sources("industrial")]}


def covered(content: Path, bundles: Path | None = None) -> set[str]:
    """The CVE ids without "CVE-" for which a detection or a row exists.

    bundles is an output directory of "provaforge bundle". Without it the
    bundles of the index in content count.
    """
    out: set[str] = set()
    for path in sorted((Path(content) / "detections").rglob("*.json")):
        document = read_json(path)
        out.update(short for name in (document.get("id"), *(document.get("aliases") or [])) if (short := short_id(name)))
    if bundles is not None:
        if not (Path(bundles) / BUNDLE_MANIFEST).is_file():
            raise PipelineError(f"{bundles} holds no {BUNDLE_MANIFEST}. Name an output directory of provaforge bundle")
        entries = read_json(Path(bundles) / BUNDLE_MANIFEST)["bundles"]
        directory = Path(bundles)
    else:
        previous = load_previous(Path(content))
        entries, directory = (previous.bundles, Path(content)) if previous else ([], Path(content))
    for entry in entries:
        if entry["kind"] == "rows" and files.format_of(directory, entry) == makers.FORMAT:
            out |= makers.read(directory, entry).cves()
        elif entry["kind"] == "rows":
            for cves in files.read_rows(directory, entry).packages.values():
                out.update(cves)
    return out


def next_work(lists: Lists, known: Iterable[str], limit: int | None = None) -> list[dict[str, Any]]:
    """The attacked flaws that nothing covers yet, the most urgent first.

    Attacked means that the list of CISA or that of the EU names it. First come
    those that ransomware uses, then those that an attack can use without a
    person, then those that give full control, then the newest. "versions"
    names the lists that have flawed versions already.
    """
    done = set(known)
    decisions = lists.lines("decisions") if lists.has("decisions") else {}
    with_versions = {name: lists._by_cve(name) for name in VERSIONS if lists.has(name)}
    listed = {name: lists.lines(name) for name in ("attacked", "attacked-eu") if name == "attacked" or lists.has(name)}
    work = []
    for cve in sorted({cve for lines in listed.values() for cve in lines} - done):
        said = decisions.get(cve, {})
        lines = [lines[cve] for lines in listed.values() if cve in lines]
        work.append({
            "id": f"CVE-{cve}", "vendor": lines[0]["vendor"], "product": lines[0]["product"], "added": min(line["added"] for line in lines),
            "ransomware": any(line.get("ransomware") or "ransomware" in line.get("use", []) for line in lines), "said_by": [name for name, by in listed.items() if cve in by],
            "automatable": said.get("automatable"), "impact": said.get("impact"), "versions": [name for name, found in with_versions.items() if cve in found],
        })
    work.sort(key=lambda w: w["added"], reverse=True)
    work.sort(key=lambda w: (not w["ransomware"], w["automatable"] is not True, w["impact"] != "total"))
    return work[:limit]


def compare_platforms(lists: Lists, content: Path, today: date) -> list[dict[str, str]]:
    """Where content/platforms.json and the list end-of-support name another last day, or only one of them knows a release.

    Nothing is changed. A person looks at the page of the distribution, which
    is the source that counts, and corrects the table when it is wrong.
    """
    products = lists.lines("end-of-support")
    out = []
    table = platforms.load(content)
    for entry in table:
        product = products.get(PRODUCTS.get(entry["distro"], ""))
        if product is None:
            continue
        release = next((r for r in product["releases"] if r["name"] == entry["release"]), None)
        where = {"distro": entry["distro"], "release": entry["release"], "table": entry["end_of_support"], "page": entry["url"]}
        if release is None:
            out.append({**where, "list": "", "what": "the list does not know this release"})
        elif "end" in release and release["end"] != entry["end_of_support"]:
            before = date.fromisoformat(release["end"]) < today
            told = date.fromisoformat(entry["end_of_support"]) < today
            out.append({**where, "list": release["end"], "what": "another day" + (", and today one of them says that support has ended" if before != told else "")})
    listed = {(e["distro"], e["release"]) for e in table}
    for distro in sorted({e["distro"] for e in table} & PRODUCTS.keys()):
        for release in products.get(PRODUCTS[distro], {}).get("releases", []):
            if (distro, release["name"]) not in listed:
                out.append({"distro": distro, "release": release["name"], "table": "", "page": products[PRODUCTS[distro]].get("policy", ""), "list": release.get("end", ""), "what": "the table does not know this release"})
    return out
