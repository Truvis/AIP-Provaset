"""Two more flaws from their captured pages to a check: a file of a program without instances, and a default that only the manual states.

The readings were written by hand from the pages. They show that the way holds,
and nothing about how well a reader finds these sentences.
"""

import copy
import os

import pytest

from provaforge.fetch import FetchResult
from provaforge.forge import contracts
from provaforge.forge.front import build, chain
from provaforge.forge.packets import Answer
from provaforge.util import read_json, sha256_hex

from .captured import find, stages
from .material import NOW, claim, reading

BINARY = os.environ.get("PROVASET_BIN", "").strip()


class Pair:
    """Both readers give the same claims in another order, as far as the pages they got have the quotes."""

    way = "replay"

    def __init__(self, shape, *claims):
        self.shape, self.claims, self.asked = shape, claims, 0

    def ask(self, asked):
        self.asked += 1
        out = []
        for packet in asked:
            known = [copy.deepcopy(c) for c in self.claims if " ".join(c["quote"].split()) in " ".join(packet.evidence.split())]
            out.append(Answer("ok", reading(*(known if packet.label == "a" else reversed(known)), shape=self.shape), "none: written by hand"))
        return out


def with_scanner(work, cve):
    from provaforge.forge.back.scanner import Scanner

    if not BINARY:
        return None
    scanner = Scanner(BINARY)
    scanner.build_evaluator()
    path = build.build(work, cve, scanner)
    assert scanner.lint(path) == [] and scanner.test(path)[0]
    return read_json(path)


def test_cups_browsed_with_one_setting_in_a_file(tmp_path):
    cve, who = "CVE-2024-47176", {"program": "cups-browsed"}
    work = stages(tmp_path / "work", cve)
    page, value = find(work, r"search for the \W?BrowseRemoteProtocols\W? directive\. If this directive has the value \W?cups\W? in the configuration file, the system is vulnerable\.", cve)
    second, unset = find(work, r"Search for the BrowseRemoteProtocols configuration option Set the option to none \(the default value is \W?dnssd cups\W?\)", cve)
    third, service = find(work, r"If systemctl indicates that the service is \W?running\W? or \W?enabled\W?", cve)
    way = Pair("file-setting", claim("precondition", value, document=page, setting="BrowseRemoteProtocols", test="contains", values=["cups"], completeness="complete", **who),
               claim("default", unset, document=second, setting="BrowseRemoteProtocols", values=["dnssd cups"], **who),
               claim("precondition", service, document=third, service="cups-browsed", **who))
    form = read_json(chain.run(work, cve, way))
    slots = contracts.slot_values(form)
    assert form["shape"]["id"] == "file-setting" and slots["file"] == {"fact": "kv", "format": "space", "paths": ["/etc/cups/cups-browsed.conf"]}
    assert slots["check"]["key"] == "browseremoteprotocols" and slots["check"]["default"] == [{"from": None, "before": None, "value": "dnssd cups"}]
    assert slots["units"] == ["cups-browsed.service"]
    detection = with_scanner(work, cve)
    if detection:
        # One file speaks for one instance, so this check never says "not exposed".
        assert "affected_not_exposed" not in {t["expect"]["verdict"] for t in detection["tests"]} and "not_met" not in detection["exposure"]


MANUAL = """LoginGraceTime
The server disconnects after this time if the user has not successfully logged in. If the value is 0, there is no time limit.
The default is 120 seconds.

LogLevel
Gives the verbosity level that is used when logging messages from sshd(8)."""


class Manual:
    def __init__(self):
        self.asked = []

    def get(self, url, *, max_bytes, purpose):
        self.asked.append(url)
        return FetchResult(url=url, final_url=url, status=200, content_type="text/plain", body=MANUAL.encode(), fetched_at=NOW, sha256=sha256_hex(MANUAL.encode()))


def test_openssh_with_a_default_that_only_the_manual_states(tmp_path):
    cve, who = "CVE-2024-6387", {"program": "sshd", "setting": "LoginGraceTime"}
    work = stages(tmp_path / "work", cve)
    page, only = find(work, r"As the problematic code is only reached when the LoginGraceTime signal-based timer fires, this vulnerability can be eliminated by setting this configuration option to 0 \(indefinite\)\.", cve)
    count = len(chain.pages.load(work, cve)[1])
    needed = claim("precondition", only, document=page, test="not_equals", values=["0"], completeness="complete", **who)
    unset = claim("default", "If the value is 0, there is no time limit. The default is 120 seconds.", document=count + 1, values=["120"], basis="model", **who)
    without = read_json(chain.run(work, cve, Pair("server-setting", needed, unset)))
    check = contracts.slot_values(without)["check"]
    assert check["default"] == [{"from": None, "before": None, "value": None}] and any("not set" in line for line in without["needs_person"])

    way, manual = Pair("server-setting", needed, unset), Manual()
    form = read_json(chain.run(work, cve, way, manual=manual))
    assert list(dict.fromkeys(manual.asked)) == ["https://manpages.debian.org/bookworm/openssh-server/sshd_config.5.en.html"] and way.asked == 2
    check = contracts.slot_values(form)["check"]
    assert (check["key"], check["op"], check["values"], check["default"][0]["value"]) == ("logingracetime", "not_equals", ["0"], "120")
    assert form["origin"] == "model" and form["complete_statement"]["value"]
    pages = read_json(chain.forge_dir(work, cve).claims)["evidence"]["pages"]
    assert pages[-1]["kind"] == "manual" and len(pages) == count + 1
    detection = with_scanner(work, cve)
    if detection:
        verdicts = {t["name"]: t["expect"]["verdict"] for t in detection["tests"]}
        assert verdicts["not-set"] == "exposed" and verdicts["set-to-safe"] == "affected_not_exposed"
        assert pages[-1]["url"] in {s["url"] for s in detection["provenance"]["sources"]}
