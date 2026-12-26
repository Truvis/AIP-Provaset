"""An internet of the test: addresses with bodies, and readers that say what the test wants."""

from __future__ import annotations

import hashlib
from typing import Any

from provaforge.fetch import FetchError, FetchResult
from provaforge.forge import packets
from provaforge.forge.front.compare import Got
from provaforge.forge.packets import Answer
from provaforge.forge.public import take

CVE = "CVE-2099-0001"
NOW = "2026-12-26T00:00:00Z"
VENDOR = "https://www.openssh.org/txt/release-99"
REPAIR = "https://raw.githubusercontent.com/openssh/openssh-portable/V_99/kex.c"
RESEARCH = "https://terrapin-attack.com/"
UNKNOWN = "https://raw.githubusercontent.com/somebody/checker/HEAD/README.md"

TEXTS = {
    VENDOR: "Release 99 of the project.\n\nServers that do not offer example-strict@project.example are vulnerable to CVE-2099-0001.\n\n"
            "A server that offers example-strict@project.example is not vulnerable. Versions 4.0 before 4.92 are affected.",
    REPAIR: "/* the change */\nif (!offers(\"example-strict@project.example\"))\n\tfatal(\"strict\");\n",
    RESEARCH: "The finders write about CVE-2099-0001.\n\nA server with old-cipher in its list and without example-strict@project.example can be attacked.\n\n"
              "Turning off the setting UseOld is not enough, because old-cipher stays in the list.",
    UNKNOWN: "# checker\n\nIt asks whether old-cipher is offered. All servers with UseOld off are safe and not affected by CVE-2099-0001.",
}


class Web:
    """Answers like the fetcher of the pipeline, from memory. asked keeps every address."""

    def __init__(self, pages: dict[str, Any]) -> None:
        self.pages, self.asked = pages, []

    def get(self, url: str, *, max_bytes: int, purpose: str) -> FetchResult:
        self.asked.append(url)
        if url not in self.pages:
            raise FetchError("http_status", f"{url}: HTTP 404", status=404)
        page = self.pages[url]
        body, kind, final = page if isinstance(page, tuple) else (page, "text/plain; charset=utf-8", url)
        body = body.encode() if isinstance(body, str) else body
        if len(body) > max_bytes:
            raise FetchError("too_large", f"{url}: too large")
        return FetchResult(url, final, 200, kind, body, NOW, hashlib.sha256(body).hexdigest())


def sources(*urls: str) -> list[take.Source]:
    web = Web(TEXTS)
    return [take.take(url, "advisory", web) for url in urls or TEXTS]


def claim(kind: str, document: int, quote: str, about: str | None = None, **more: Any) -> dict[str, Any]:
    return {"kind": kind, "statement": f"It says {kind}.", "document": document, "quote": quote, "basis": "quoted", "about": about} | more


def sign(document: int, quote: str, field: str | None = "kex", test: str | None = "has_not", values: tuple[str, ...] = ("example-strict@project.example",), **more: Any) -> dict[str, Any]:
    return {"statement": "A client can see it.", "document": document, "quote": quote, "basis": "quoted", "question": "ssh-offer", "field": field, "test": test, "values": list(values),
            "from_version": None, "before_version": None, "method": None, "path": None, "version_from": None, "version_after": None, "tls_version": None, "tls_ciphers": None,
            "shows": "flawed", "together": "a", "weight": "decides", "crosses": "no"} | more


def reading(claims: list[dict[str, Any]] = (), signs: list[dict[str, Any]] = ()) -> dict[str, Any]:  # type: ignore[assignment]
    return {"claims": list(claims), "signs": list(signs), "instructions_found": [], "missing": ""}


def got(given: list[take.Source], label: str, output: dict[str, Any]) -> Got:
    return Got(packets.public(CVE, [s.document() for s in given], label), Answer("ok", output, "test"), "replay")


STRICT_VENDOR = "Servers that do not offer example-strict@project.example are vulnerable to CVE-2099-0001."
REPAIRED_VENDOR = "A server that offers example-strict@project.example is not vulnerable."
OLD_RESEARCH = "A server with old-cipher in its list and without example-strict@project.example can be attacked."
