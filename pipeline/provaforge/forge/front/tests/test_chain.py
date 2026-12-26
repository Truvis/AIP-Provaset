"""The whole way from the evidence of the captured feeds and pages to form, page, queue and reopening. No network, no model."""

import copy
import json
import re

import pytest

from provaforge import research as research_stage
from provaforge import rows as rows_stage
from provaforge.config import HostPolicy
from provaforge.forge import contracts, front, packets
from provaforge.forge.front import chain, cli, compare, manuals, orders, queue, readers, reopen, review
from provaforge.forge.front.published import Files
from provaforge.scope import load_scope
from provaforge.util import read_json, sha256_hex, write_json, write_text

from .material import NOW, claim, reading

REPO = contracts.find_schema_dir().parent
FIXTURES = REPO / "pipeline" / "tests" / "fixtures"
CVE = "CVE-2021-23017"

NGINX = {"program": "nginx"}
ONLY = "The issue only affects nginx if the \"resolver\" directive is used in the configuration file."


@pytest.fixture
def work(tmp_path, monkeypatch):
    """What "provaforge research" and "provaforge rows" leave behind, from the fixtures of the pipeline."""
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location("pipeline_conftest", REPO / "pipeline" / "tests" / "conftest.py")
    captured = importlib.util.module_from_spec(spec)
    sys.modules["pipeline_conftest"] = captured
    spec.loader.exec_module(captured)
    scope = load_scope(FIXTURES / "scope.yaml")
    out = tmp_path / "work"
    fetcher = captured.FixtureFetcher(HostPolicy(extra_advisory_hosts=scope.advisory_hosts))
    research_stage.research(out, CVE, fetcher=fetcher, scope=scope, now=captured.NOW)
    rows_stage.rows(out, CVE, scope=scope)
    return out


def given(work):
    return chain.pages.load(work, CVE)[1]


def find(work, sentence):
    """(page, the words as the page has them) of a sentence, found by its first words."""
    for number, document in enumerate(given(work), start=1):
        at = re.search(sentence, " ".join(document["text"].split()))
        if at:
            return number, at.group(0)
    raise AssertionError(f"no page says {sentence!r}")


def both_readings(work):
    page, needed = find(work, r"[^.]*only affects nginx if the \W?resolver\W? directive is used[^.]*\.")
    main = claim("precondition", needed, document=page, setting="resolver", test="is_set", completeness="complete", **NGINX)
    page, words = find(work, r"[^.]*1-byte memory overwrite[^.]*\.")
    reach = claim("reach", words, document=page, **NGINX)
    return reading(main, reach), reading(copy.deepcopy(main))


def answer(folder, output):
    (folder / "answer.json").write_text(json.dumps(output), encoding="utf-8")
    (folder / "model.txt").write_text("written by hand for a test\n", encoding="utf-8")


def handed(work):
    """Runs with files until the form is there."""
    folder = chain.forge_dir(work, CVE)
    way = readers.Handoff(folder.packets)
    with pytest.raises(chain.Waiting, match="waiting for a .* b "):
        chain.run(work, CVE, way)
    for label, output in zip("ab", both_readings(work)):
        answer(folder.packets / f"reading-{label}", output)
    return way


def test_from_the_pages_to_the_form(work):
    way = handed(work)
    path = front.run(work, CVE, way)
    folder = chain.forge_dir(work, CVE)
    form, claims, inputs = read_json(path), read_json(folder.claims), read_json(folder.inputs)
    assert form["shape"]["id"] == "server-setting" and form["complete_statement"]["value"]
    assert contracts.slot_values(form)["check"] == {"key": "resolver", "op": "is_set", "values": [], "safe_values": [], "default": []}
    assert contracts.form_problems(form, claims) == [] and contracts.chain_problems({"claims": claims, "form": form}) == []
    assert [e["claims"] for e in inputs["pages"] if e["claims"]] and inputs["form_sha256"] == contracts.digest(form)
    # Nothing is asked and nothing is written a second time.
    before = {p.name: p.read_bytes() for p in folder.root.glob("*.json")}
    assert front.run(work, CVE, way) == path and {p.name: p.read_bytes() for p in folder.root.glob("*.json")} == before


def test_recorded_answers_give_the_same_form_without_anybody(work, tmp_path):
    store = tmp_path / "store"
    way = handed(work)
    form = read_json(chain.run(work, CVE, way, record=store))
    folder = chain.forge_dir(work, CVE)
    for path in folder.root.glob("*.json"):
        path.unlink()
    again = read_json(chain.run(work, CVE, readers.Replay(store)))
    assert again["slots"] == form["slots"] and len(list(store.glob("*.json"))) == 2


def test_a_question_stops_the_run_and_a_person_can_end_it(work):
    folder, way = chain.forge_dir(work, CVE), handed(work)
    first, second = both_readings(work)
    second["claims"][0] |= {"test": "equals", "values": ["on"]}
    answer(folder.packets / "reading-b", second)
    with pytest.raises(chain.Waiting, match="q01"):
        chain.run(work, CVE, way)
    assert queue.entry(work, CVE)["state"] == "waits_for_answer"
    nothing = {"found": "documents_disagree", "claims": [], "reason": "They do.", "instructions_found": []}
    answer(folder.packets / "question-q01", nothing)
    form = read_json(chain.run(work, CVE, way))
    assert form["shape"]["id"] == "package-only" and queue.entry(work, CVE)["state"] == "waits_for_person"
    text = folder.page.read_text(encoding="utf-8")
    assert "decide --id CVE-2021-23017 --difference d01" in text
    chain.decide(work, CVE, "d01", "c01")
    form = read_json(chain.run(work, CVE, way))
    assert form["shape"]["id"] == "server-setting" and form["slots"][0]["by"] in ("person", "agreed")
    with pytest.raises(chain.PipelineError, match="no difference 'd09'"):
        chain.decide(work, CVE, "d09", None)
    with pytest.raises(chain.PipelineError, match="not one of the claims"):
        chain.decide(work, CVE, "d01", "c77")


# --- a default that no page states


class OnePage:
    def __init__(self, text, status=200):
        self.text, self.asked = text, []

    def get(self, url, *, max_bytes, purpose):
        from provaforge.fetch import FetchResult

        self.asked.append(url)
        body = self.text.encode()
        return FetchResult(url=url, final_url=url, status=200, content_type="text/plain", body=body, fetched_at=NOW, sha256=sha256_hex(body))


def test_the_manual_is_read_as_one_more_page_and_only_once(work):
    folder = chain.forge_dir(work, CVE)
    page, needed = find(work, r"[^.]*only affects nginx if the \W?resolver\W? directive is used[^.]*\.")
    said = claim("precondition", needed, document=page, setting="resolver", test="equals", values=["on"], completeness="complete", **NGINX)

    class Both:
        way = "replay"

        def __init__(self):
            self.counts = []

        def ask(self, asked):
            count = asked[0].evidence.count(" BEGIN ")
            self.counts.append(count)
            more = [claim("default", "The default of resolver is off.", document=len(asked[0].order), setting="resolver", values=["off"], **NGINX)] if "The default of resolver is off." in asked[0].evidence else []
            return [packets.Answer("ok", reading(said, *more), "m") for _ in asked]

    way, manual = Both(), OnePage("resolver\n\nThe default of resolver is off.\n")
    form = read_json(chain.run(work, CVE, way, manual=manual))
    assert len(manual.asked) == 1 and way.counts[1] == way.counts[0] + 1
    assert contracts.slot_values(form)["check"]["default"][0]["value"] is None or contracts.slot_values(form)["check"]["default"][0]["value"] == "off"
    chain.run(work, CVE, way, manual=manual)
    assert len(manual.asked) == 1, "a manual is fetched once"
    assert [d["kind"] for d in manuals.load(folder.root / "manuals")] == ["manual"]


def test_every_manual_stands_on_a_host_that_may_be_asked():
    from provaforge.fetch import check_url

    policy = HostPolicy(advisory_rules=(), extra_advisory_hosts=manuals.hosts(), feed_hosts=())
    for urls in manuals.table().values():
        for url in urls:
            check_url(url.replace("{setting}", "x"), policy, "advisory")


# --- second ranges


def test_rows_with_ranges_and_where_they_came_from(work, tmp_path):
    lists = tmp_path / "lists"
    write_json(lists / "snapshot-nginx.json", {"result": [{"version": v} for v in ("1.18.0-6", "1.18.0-6.1", "1.14.2-2+deb10u3", "1.22.1-9")]})
    form = read_json(chain.run(work, CVE, handed(work), published=Files(lists)))
    folder = chain.forge_dir(work, CVE)
    rows = read_json(folder.rows)
    assert rows["second_ranges"]["made"] and any("No scanner was asked" in n for n in rows["second_ranges"]["notes"])
    assert read_json(folder.inputs)["published"][0]["url"] == "https://snapshot.debian.org/mr/package/nginx/"
    assert form["shape"]["id"] == "server-setting" and "No list of published versions for nginx in ubuntu." in rows["second_ranges"]["notes"]


# --- the page for a person


def test_the_page_says_what_is_missing(work):
    chain.run(work, CVE, handed(work))
    text = chain.forge_dir(work, CVE).page.read_text(encoding="utf-8")
    for needed in ("No person has reviewed it", "**Nothing yet.** No machine was built", "The gate has not run", "resolver", "The check never says:", "**not looked at**", "| debian-"):
        assert needed in text, needed
    assert len(text.splitlines()) < 200 and "\u2014" not in text


def test_text_from_outside_does_nothing_in_the_page(work):
    way = handed(work)
    folder = chain.forge_dir(work, CVE)
    first, second = both_readings(work)
    evil = "a `b` | <img src=x> [link](http://x) ![p](y)\n# Heading @somebody"
    for output in (first, second):
        output["claims"][0]["statement"] = evil
        output["instructions_found"] = [{"document": 1, "what": evil}]
    answer(folder.packets / "reading-a", first)
    answer(folder.packets / "reading-b", second)
    chain.run(work, CVE, way)
    text = folder.page.read_text(encoding="utf-8")
    outside = re.sub(r"(?s)^(`{3,})text\n.*?^\1$", "", text, flags=re.MULTILINE)
    outside = re.sub(r"`[^`\n]*`", "", outside)
    for bad in ("<img", "[link]", "![p]", "@somebody", "\n# Heading"):
        assert bad not in outside, bad


def test_a_page_needs_claims_and_a_form():
    with pytest.raises(contracts.ContractError):
        review.page({"claims": None})


# --- queue and reopening


def test_every_flaw_has_a_state_and_a_reason(work, tmp_path):
    (work / "CVE-2099-0002").mkdir()
    write_json(work / "candidates.json", {"candidates": [{"id": "CVE-2099-0003"}]})
    document = queue.build(work, exploited={"CVE-2099-0003"}, made_at=NOW)
    assert [f["cve"] for f in document["flaws"]] == ["CVE-2099-0003", CVE, "CVE-2099-0002"]
    assert all(f["reason"] for f in document["flaws"]) and document["flaws"][1]["state"] == "waits_for_reader"
    way = handed(work)
    chain.run(work, CVE, way)
    entry = queue.entry(work, CVE, weights={"nginx": 7})
    assert (entry["state"], entry["waits_for"], entry["shape"], entry["recipe"], entry["how_common"]) == ("waits_for_proof", "lab", "server-setting", True, 7)
    assert CVE in queue.text(queue.build(work, made_at=NOW))
    detections = REPO / "content" / "detections"
    states = {f["cve"]: f["state"] for f in queue.build(tmp_path / "empty", ["CVE-2024-6387", "CVE-2021-3156"], detections=detections, made_at=NOW)["flaws"]}
    assert states == {"CVE-2024-6387": "check", "CVE-2021-3156": "version_only"}


def test_a_broken_file_costs_one_flaw_and_not_the_queue(work):
    chain.run(work, CVE, handed(work))
    chain.forge_dir(work, CVE).form.write_text("{", encoding="utf-8")
    entry = queue.entry(work, CVE)
    assert entry["state"] == "failed" and "cannot be read" in entry["reason"]


def change_page(work, change):
    """The page that the condition quotes, fetched again with another text."""
    layout = chain.WorkDir(work).cve(CVE)
    bundle = read_json(layout.bundle)
    inputs = read_json(chain.forge_dir(work, CVE).inputs)
    url = next(p["url"] for p in inputs["pages"] if p["claims"])
    item = next(i for i in bundle["items"] if i["url"] == url and i.get("text_file"))
    path = layout.evidence / item["text_file"]
    write_text(path, change(path.read_text(encoding="utf-8")))
    return url


def test_a_page_that_changes_opens_the_flaw_again(work):
    chain.run(work, CVE, handed(work))
    assert reopen.look(work, CVE) == []
    change_page(work, lambda text: text.replace("\n", "\n  "))
    assert reopen.look(work, CVE) == [], "blanks are no change"
    url = change_page(work, lambda text: text + "\nUpdated today.")
    assert [(r["weight"], url in r["why"]) for r in reopen.look(work, CVE)] == [("look", True)]
    change_page(work, lambda text: text.replace("resolver", "resolvers"))
    (first, *_) = reopen.look(work, CVE)
    assert first["weight"] == "must" and "no longer says" in first["why"]
    entry = queue.entry(work, CVE)
    assert entry["opened_again"] and entry["opened_again"][0]["weight"] == "must"
    # The next run asks again, because the packets are others.
    with pytest.raises(chain.Waiting):
        chain.run(work, CVE, readers.Handoff(chain.forge_dir(work, CVE).packets))


def test_a_feed_that_changes_opens_the_flaw_again(work):
    chain.run(work, CVE, handed(work))
    path = chain.WorkDir(work).cve(CVE).rows
    rows = read_json(path)
    row = next(r for r in rows["rows"] if r["id"].startswith("debian-"))
    row["fixed"] = "9.9.9-1"
    write_json(path, rows)
    (reason,) = reopen.look(work, CVE)
    assert reason["weight"] == "must" and "fixed in 9.9.9-1" in reason["why"]


def test_rules_and_shapes_that_change(work, monkeypatch):
    chain.run(work, CVE, handed(work))
    book = packets.rules("reader")
    monkeypatch.setattr(packets, "rules", lambda kind: packets.Rules(kind, "99", book.text))
    monkeypatch.setattr(reopen.library, "shape_sha256", lambda name: "0" * 64)
    assert [r["weight"] for r in reopen.look(work, CVE)] == ["must", "look", "look"]


def test_a_form_that_was_changed_by_hand(work):
    chain.run(work, CVE, handed(work))
    path = chain.forge_dir(work, CVE).form
    form = read_json(path)
    form["complete_statement"]["value"] = False
    write_json(path, form)
    assert "changed after they were made" in reopen.look(work, CVE)[0]["why"]


# --- orders


def test_orders_are_counted_over_all_forms():
    def form(cve, order, slot="program"):
        return {"cve": cve, "shape": {"id": "package-only"}, "slots": [], "open": [{"slot": slot, "why": "x", "work_order": order}]}

    forms = [form("CVE-2099-0001", "wo-sudoers"), form("CVE-2099-0002", "wo-sudoers"), form("CVE-2099-0003", "wo-config-of-vsftpd"),
             form("CVE-2099-0004", "wo-shape-role-print-server", "role"), form("CVE-2099-0005", None),
             {"cve": "CVE-2099-0006", "shape": {"id": "file-setting"}, "open": [], "slots": [{"slot": "file", "value": {"fact": "jsonconf", "format": "docker", "paths": []}}]}]
    document = orders.orders(forms, made_at=NOW, exploited={"CVE-2099-0003"})
    assert [(o["id"], o["opens"]["checks"], o["opens"]["not_exposed"]) for o in document["orders"]] == [
        ("wo-sudoers", 2, 0), ("wo-config-of-vsftpd", 1, 0), ("wo-shape-role-print-server", 1, 0), ("wo-dockerd-instances", 0, 1)]
    assert document["orders"][1]["opens"]["known_exploited"] == 1 and all(o["unknown_when"] for o in document["orders"])


# --- commands


def test_the_commands(work, capsys, monkeypatch):
    from provaforge.forge.__main__ import main

    monkeypatch.delenv("PROVASET_BIN", raising=False)
    at = ["--work", str(work)]
    assert main(["read", *at, "--id", CVE]) == cli.WAITING
    folder = chain.forge_dir(work, CVE)
    for label, output in zip("ab", both_readings(work)):
        answer(folder.packets / f"reading-{label}", output)
    assert main(["read", *at, "--id", CVE, "--record", str(work / "store")]) == 0
    assert main(["read", *at, "--id", CVE, "--way", "replay", "--dir", str(work / "store")]) == 0
    assert main(["queue", *at]) == 0 and main(["orders", *at]) == 0 and main(["review", *at, "--id", CVE]) == 0
    assert main(["reopen", *at]) == 0
    assert main(["check", *(str(p) for p in (folder.claims, folder.form, folder.inputs, work / "queue.json"))]) == 0
    assert main(["decide", *at, "--id", CVE, "--difference", "d01", "--result", "none"]) == 2
    out = capsys.readouterr().out
    assert "shape: server-setting" in out and "waits_for_proof" in out
