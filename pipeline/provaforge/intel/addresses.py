"""Which addresses may be stored, and which may be shown as a link.

A report comes from a site that quotes the addresses of attackers, so an address is
taken only when all of it has the expected form. Nothing is repaired: an address that
is almost right is left out.
"""

from __future__ import annotations

import re

from ..config import TTI_HOST, host_is_denied
from ..util import split_url

MAX_ADDRESS = 2000

REPORT_ID = r"TT-[0-9]{8}-[0-9]{1,6}"
REPORT_ID_RE = re.compile(REPORT_ID, re.ASCII)
_REPORT_PATH_RE = re.compile(rf"/reports/({REPORT_ID})(?:-[a-z0-9]+(?:-[a-z0-9]+)*)?\.(html|md)", re.ASCII)
# Names that lead nowhere on the public internet, or to the site of a gang.
_NO_PUBLIC_HOST = frozenset(("alt", "arpa", "example", "home", "internal", "invalid", "lan", "local", "localhost", "onion", "test"))
_HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]", re.ASCII)
# Printable ASCII without what ends an address in HTML, Markdown or a shell.
_CHARACTERS_RE = re.compile(r"[!#$%&'()*+,./0-9:;=?@A-Z_a-z~\[\]-]+", re.ASCII)


def report_of(address: str, kind: str) -> str | None:
    """The report id in the address of a report page ("html") or of its source ("md"), else None.

    Only https, only this one host in its plain spelling, no port, no user name,
    no question mark, no fragment and no percent sign.
    """
    prefix = f"https://{TTI_HOST}"
    if len(address) > MAX_ADDRESS or not address.startswith(prefix + "/"):
        return None
    match = _REPORT_PATH_RE.fullmatch(address[len(prefix) :])
    return match.group(1) if match and match.group(2) == kind else None


def page_of(source: str) -> str:
    """The address of the page that belongs to the source of a report."""
    return source.removesuffix(".md") + ".html"


def is_proof(address: str) -> bool:
    """True for an address that can stand as proof: http or https, a public host name, no user name.

    A page of the site that publishes the reports proves nothing: it would be its own
    witness. The report decides whether a source is read over http. Provaset never opens the
    address by itself, so http is no reason to throw the proof away.
    """
    if len(address) > MAX_ADDRESS or not _CHARACTERS_RE.fullmatch(address):
        return False
    parts = split_url(address)
    if parts is None or parts.scheme not in ("http", "https") or not address.startswith(parts.scheme + "://"):
        return False
    host = parts.hostname or ""
    if host == TTI_HOST or host.rpartition(".")[2] in _NO_PUBLIC_HOST:
        return False
    return not (parts.username or parts.password or "@" in parts.netloc) and bool(_HOST_RE.fullmatch(host)) and parts.port in (None, 80, 443)


def is_cited(address: str) -> bool:
    """False for the vendors whose content Provaset never stores or names (SPEC section 1, clean room)."""
    parts = split_url(address)
    return parts is not None and not host_is_denied(parts.hostname or "")
