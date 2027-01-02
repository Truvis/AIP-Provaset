"""Pages and readings for the tests. The pages of the worked example are made of its quotes, one paragraph each."""

import copy
import json

from provaforge.forge import contracts, packets
from provaforge.forge.front.compare import Got
from provaforge.forge.packets import Answer
from provaforge.schemas import find_schema_dir

EXAMPLES = find_schema_dir() / "forge" / "examples"
NOW = "2026-12-25T21:00:00Z"
CLAIM_FIELDS = contracts.schema("reading")["$defs"]["claim"]["required"]


def example(name):
    return json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))


def page(url, text, kind="advisory"):
    return {"id": "e01", "kind": kind, "url": url, "text": text, "total_chars": len(text), "sha256": "a" * 64, "fetched_at": "2026-12-25T20:14:08Z"}


def squid_pages():
    """The three pages of the example, as far as anybody quoted them."""
    claims = example("claims")
    out = []
    for entry in claims["evidence"]["pages"]:
        quotes = []
        for claim in claims["claims"]:
            for source in claim["sources"]:
                if source["page"] == entry["page"] and source["quote"] not in quotes:
                    quotes.append(source["quote"])
        text = "\n\n".join([f"{claims['cve']}: Squid leaks HTTP credentials in error pages.", *quotes])
        out.append(page(entry["url"], text, entry["kind"]) | {"sha256": entry["sha256"], "fetched_at": entry["fetched_at"]})
    return out


def claim(kind, quote, **change):
    out = dict.fromkeys(CLAIM_FIELDS)
    return out | {"kind": kind, "statement": f"{kind} in one sentence.", "document": 1, "quote": quote, "basis": "quoted", "completeness": "unclear", "values": []} | change


def order_(document, what, sentence="", to="unclear"):
    """What a reader writes down about a sentence that speaks to him."""
    return {"document": document, "sentence": sentence, "addressed_to": to, "what": what}


def reading(*claims, shape="server-setting", instructions=()):
    return {"claims": [copy.deepcopy(c) for c in claims], "shape": shape, "shape_reason": "It fits.", "instructions_found": list(instructions), "missing": ""}


def squid_readings():
    """Reading a is the example of the contract. Reading b is put together from the claims file, with its invention."""
    first, claims = example("reading"), example("claims")
    second = []
    for entry in claims["claims"]:
        if "b" not in entry["readers"]:
            continue
        versions = entry["versions"] or {}
        source = entry["sources"][-1]
        second.append(claim(entry["kind"], source["quote"], statement=entry["statement"], document=source["page"], basis=entry["basis"],
                            completeness=entry["completeness"], program=entry["about"]["program"], platform=entry["about"]["platform"], setting=entry["setting"],
                            place=entry["place"], test=entry["test"], values=entry["values"], from_version=versions.get("from"),
                            before_version=versions.get("before"), through_version=versions.get("through")))
    second.append(claim("precondition", "All Squid with `email_err_data off` are not vulnerable.", statement="The setting error_directory has to be set.",
                        setting="error_directory", test="is_set", basis="model", program="squid"))
    return first, reading(*second)


def got(cve, pages, label, output, *, status="ok", ask=None, about=None):
    packet = packets.question(cve, pages, label, ask or "Which?", about=about) if label.startswith("q") else packets.reading(cve, pages, label)
    return Got(packet, Answer(status, output if status == "ok" else None, model="none: written for a test"), "replay")


def both(cve, pages, first, second):
    return [got(cve, pages, "a", first), got(cve, pages, "b", second)]
