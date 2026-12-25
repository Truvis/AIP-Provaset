"""The scope file: which packages and products the pipeline looks for.

A YAML document, for example:

    packages:
      - name: openssh            # source package name in distribution feeds
        match: [openssh]         # names a CVE record or KEV entry may use
        binaries: [openssh-server]
    products:
      - name: nginx              # a product the scanner has a version command for
        match: [nginx]
    alpine_releases: ["3.20", "3.21", "3.22"]
    ubuntu_releases: ["22.04", "24.04"]   # releases that should have a row
    advisory_hosts: []           # extra hosts advisory pages may be fetched from
    extra_advisories:            # vendor bulletins that no structured record links to
      CVE-2024-47176:
        - https://access.redhat.com/security/vulnerabilities/RHSB-2024-002

The file only narrows discovery and adds hints. It cannot widen what the
scanner collects and it cannot lift the clean-room host exclusions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .config import DEFAULT_ALPINE_RELEASES, DEFAULT_UBUNTU_RELEASES, host_is_denied
from .util import PipelineError, is_cve_id, split_url

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_RELEASE_RE = re.compile(r"^[0-9]+\.[0-9]+$")
_TOP_KEYS = {"packages", "products", "alpine_releases", "ubuntu_releases", "advisory_hosts", "extra_advisories"}
_ENTRY_KEYS = {"name", "match", "binaries"}


@dataclass(frozen=True)
class ScopeEntry:
    name: str
    match: tuple[str, ...]
    binaries: tuple[str, ...] = ()

    def matches(self, terms: list[str]) -> bool:
        """True when a term contains one of the match words as a whole word."""
        for word in self.match:
            pattern = re.compile(r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])")
            if any(pattern.search(term.lower()) for term in terms):
                return True
        return False


@dataclass(frozen=True)
class Scope:
    packages: tuple[ScopeEntry, ...] = ()
    products: tuple[ScopeEntry, ...] = ()
    alpine_releases: tuple[str, ...] = DEFAULT_ALPINE_RELEASES
    ubuntu_releases: tuple[str, ...] = DEFAULT_UBUNTU_RELEASES
    advisory_hosts: tuple[str, ...] = ()
    extra_advisories: dict[str, tuple[str, ...]] = field(default_factory=dict)
    path: str = ""

    def matched(self, terms: list[str]) -> list[str]:
        """Names of the scope entries that match any of the terms, packages first."""
        names = [e.name for e in self.packages if e.matches(terms)]
        names += [f"product:{e.name}" for e in self.products if e.matches(terms)]
        return names

    def binaries_for(self, package: str) -> tuple[str, ...]:
        for entry in self.packages:
            if entry.name == package:
                return entry.binaries
        return ()

    def has_package(self, package: str) -> bool:
        """True when the scope names this source package."""
        return any(entry.name == package for entry in self.packages)

    def product_matches(self) -> dict[str, list[str]]:
        return {entry.name: list(entry.match) for entry in self.products}


def _entries(raw: Any, section: str, source: str) -> tuple[ScopeEntry, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PipelineError(f"{source}: {section} must be a list")
    out = []
    for index, item in enumerate(raw):
        where = f"{source}: {section}[{index}]"
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise PipelineError(f"{where} needs a name")
        unknown = set(item) - _ENTRY_KEYS
        if unknown:
            raise PipelineError(f"{where} has unknown keys {sorted(unknown)}")
        name = item["name"]
        if not _NAME_RE.match(name):
            raise PipelineError(f"{where}: name {name!r} is not a package or product name")
        match = item.get("match") or [name]
        binaries = item.get("binaries") or []
        for label, values in (("match", match), ("binaries", binaries)):
            if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
                raise PipelineError(f"{where}: {label} must be a list of words")
        for binary in binaries:
            if not _NAME_RE.match(binary):
                raise PipelineError(f"{where}: binary {binary!r} is not a package name")
        out.append(
            ScopeEntry(name=name, match=tuple(v.strip().lower() for v in match), binaries=tuple(binaries))
        )
    return tuple(out)


def parse_scope(document: Any, source: str = "scope") -> Scope:
    if document is None:
        return Scope(path=source)
    if not isinstance(document, dict):
        raise PipelineError(f"{source}: the scope file must be a mapping")
    unknown = set(document) - _TOP_KEYS
    if unknown:
        raise PipelineError(f"{source}: unknown keys {sorted(unknown)}")

    def release_list(key: str, default: tuple[str, ...], example: str) -> tuple[str, ...]:
        releases = document.get(key)
        if releases is None:
            return default
        if not isinstance(releases, list) or not all(isinstance(r, str) and _RELEASE_RE.match(r) for r in releases):
            raise PipelineError(f'{source}: {key} must be a list of strings such as "{example}"')
        return tuple(releases)

    hosts = document.get("advisory_hosts") or []
    if not isinstance(hosts, list):
        raise PipelineError(f"{source}: advisory_hosts must be a list")
    for host in hosts:
        if not isinstance(host, str) or not _HOST_RE.match(host):
            raise PipelineError(f"{source}: advisory host {host!r} is not a lower-case host name")
        if host_is_denied(host):
            raise PipelineError(f"{source}: advisory host {host!r} is excluded by the clean-room rule")

    extra_raw = document.get("extra_advisories") or {}
    if not isinstance(extra_raw, dict):
        raise PipelineError(f"{source}: extra_advisories must map a CVE id to a list of URLs")
    extra: dict[str, tuple[str, ...]] = {}
    for cve_id, urls in extra_raw.items():
        if not isinstance(cve_id, str) or not is_cve_id(cve_id):
            raise PipelineError(f"{source}: extra_advisories key {cve_id!r} is not a CVE id")
        if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
            raise PipelineError(f"{source}: extra_advisories[{cve_id}] must be a list of URLs")
        for url in urls:
            parts = split_url(url)
            if parts is None or parts.scheme != "https" or not parts.hostname:
                raise PipelineError(f"{source}: extra advisory {url!r} is not an https URL")
            if host_is_denied(parts.hostname):
                raise PipelineError(f"{source}: extra advisory {url!r} is excluded by the clean-room rule")
        extra[cve_id] = tuple(urls)

    return Scope(
        packages=_entries(document.get("packages"), "packages", source),
        products=_entries(document.get("products"), "products", source),
        alpine_releases=release_list("alpine_releases", DEFAULT_ALPINE_RELEASES, "3.20"),
        ubuntu_releases=release_list("ubuntu_releases", DEFAULT_UBUNTU_RELEASES, "24.04"),
        advisory_hosts=tuple(hosts),
        extra_advisories=extra,
        path=source,
    )


DEFAULT_SCOPE_FILE = Path(__file__).resolve().parent / "data" / "default_scope.yaml"


def load_scope(path: Path | None) -> Scope:
    """Read a scope file. No path gives the built-in default scope."""
    if path is None:
        path = DEFAULT_SCOPE_FILE
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PipelineError(f"cannot read the scope file {path}: {exc}") from exc
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PipelineError(f"{path}: not valid YAML: {exc}") from exc
    return parse_scope(document, str(path))
