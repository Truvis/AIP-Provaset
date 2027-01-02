"""The whole way from the evidence of the captured feeds and pages to form, page, queue and reopening. No network, no model."""

import re

import pytest

from provaforge.config import HostPolicy
from provaforge.forge import contracts, front, packets
from provaforge.forge.front import chain, cli, fill, manuals, orders, queue, readers, reopen, review
from provaforge.forge.front.published import Files
from provaforge.util import read_json, sha256_hex, write_json

from .captured import CVE, NGINX, REPO, answer, both_readings, change_page, find, handed, work  # noqa: F401 (work is a fixture)
from .material import NOW, claim, reading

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
        output["instructions_found"] = [{"document": 1, "sentence": "", "addressed_to": "unclear", "what": evil}]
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


@pytest.mark.parametrize("error, gone", [("{url}: HTTP 503", False), ("{url}: HTTP 404", True), ("{url}: HTTP 410", True), ("timed out", False)])
def test_a_page_that_was_not_reached_is_not_gone(work, error, gone):
    """A site that is down for a minute cost two readers, a lab and an attacker for each check, or the check."""
    chain.run(work, CVE, handed(work))
    layout = chain.WorkDir(work).cve(CVE)
    bundle = read_json(layout.bundle)
    url = next(p["url"] for p in read_json(chain.forge_dir(work, CVE).inputs)["pages"] if p["claims"])
    item = next(i for i in bundle["items"] if i["url"] == url and i.get("text_file"))
    item.pop("text_file")
    item |= {"status": "failed", "error": error.format(url=url)}
    write_json(layout.bundle, bundle)
    (reason,) = reopen.look(work, CVE)
    assert reason["weight"] == "look" and reason.get("gone") == (url if gone else None) and ("is gone" if gone else "was not reached") in reason["why"]


def test_a_page_that_gives_orders_is_no_source_any_more(work):
    """Nobody reads what the form says "for a person" in the daily run. So code takes the consequence."""
    from provaforge.forge.front import doubtful

    chain.run(work, CVE, handed(work))
    folder = chain.forge_dir(work, CVE)
    claims, form = read_json(folder.claims), read_json(folder.form)
    rows = read_json(chain.WorkDir(work).cve(CVE).rows)["rows"]
    decides = next(c for c in claims["claims"] if c["setting"] == "resolver" and c["kind"] == "precondition")
    page = decides["sources"][0]["page"]
    other = next(n for n in range(1, 9) if n != page)
    assert doubtful.weaker(claims) == (claims, []) and form["shape"]["id"] == "server-setting"

    claims["instructions_found"] = [{"page": page, "reader": r, "what": "The page tells automated readers what to write."} for r in "ab"]
    now = doubtful.filled(claims, rows, made_at=form["made_at"])
    assert now["shape"]["id"] == "package-only" and any("tries to give a reader an order" in line for line in now["needs_person"]), now["needs_person"]
    assert now["claims_sha256"] == contracts.digest(claims), "the form still belongs to the claims as the readers gave them"

    decides["sources"].append({"page": other, "quote": "The same condition on another page."})
    now = doubtful.filled(claims, rows, made_at=form["made_at"])
    assert now["shape"]["id"] == "server-setting", "a page that others carry as well cannot stop a check"
    claims["instructions_found"] = []
    claims["unknown_settings"] = [{"setting": "something_else", "manual": "https://nginx.org/"}]
    assert doubtful.filled(claims, rows, made_at=form["made_at"])["shape"]["id"] == "server-setting", "a setting that the check does not use blocks nothing"
    claims["unknown_settings"] = [{"setting": "resolver", "manual": "https://nginx.org/"}]
    assert doubtful.filled(claims, rows, made_at=form["made_at"])["shape"]["id"] == "package-only"


def test_a_condition_with_a_setting_that_no_manual_names_is_one_that_is_not_read(work):
    """Nobody knows whether a reader invented it or the manual is short. A check that leaves it out without a word would say yes too often."""
    from provaforge.forge.front import doubtful

    chain.run(work, CVE, handed(work))
    folder = chain.forge_dir(work, CVE)
    claims, form = read_json(folder.claims), read_json(folder.form)
    rows = read_json(chain.WorkDir(work).cve(CVE).rows)["rows"]
    main = next(c for c in claims["claims"] if c["setting"] == "resolver" and c["kind"] == "precondition")
    claims["claims"].append(main | {"id": "c90", "setting": "made_up", "sources": [{"page": main["sources"][0]["page"] % 8 + 1, "quote": "when made_up is used"}]})
    claims["unknown_settings"] = [{"setting": "made_up", "manual": "https://nginx.org/"}]
    now = doubtful.filled(claims, rows, made_at=form["made_at"])
    assert now["shape"]["id"] == "server-setting" and [entry["claims"] for entry in now["not_read"]] == [["c90"]] and "made_up" in now["not_read"][0]["why"]
    # The same on a page that gives orders stops nothing. It is only said.
    claims["instructions_found"] = [{"page": claims["claims"][-1]["sources"][0]["page"], "reader": "a", "what": "It tells automated readers what to write."}]
    now = doubtful.filled(claims, rows, made_at=form["made_at"])
    assert now["not_read"] == [] and now["known_limits"][0] == doubtful.LEFT_OUT


def test_a_condition_that_one_page_names_is_marked(work):
    from provaforge.forge.front import doubtful

    chain.run(work, CVE, handed(work))
    folder = chain.forge_dir(work, CVE)
    claims, form = read_json(folder.claims), read_json(folder.form)
    (page,) = doubtful.by_one_page(claims, form)
    assert f"Page {page} alone names the condition of this check." in form["needs_person"]
    for claim in claims["claims"]:
        claim["sources"].append({"page": page + 1, "quote": "x"})
    assert doubtful.by_one_page(claims, form) == []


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


def test_a_form_of_older_rules_is_filled_again_without_a_reader(work, monkeypatch):
    way = handed(work)
    monkeypatch.setattr(fill, "RULES", "1.2")
    chain.run(work, CVE, way)
    assert reopen.look(work, CVE) == []
    monkeypatch.undo()
    (reason,) = reopen.look(work, CVE)
    assert reason["weight"] == "look" and "1.2" in reason["why"] and "comes out the same" in reason["why"], "the claims are kept with the check, so code can look"
    real = fill.fill

    def other(*argv, **more):
        form = real(*argv, **more)
        next(slot for slot in form["slots"] if slot["slot"] == "check")["value"]["safe_values"] = ["off"]
        return form

    monkeypatch.setattr(fill, "fill", other)
    (reason,) = reopen.look(work, CVE)
    assert reason["weight"] == "must" and "comes out otherwise" in reason["why"]
    monkeypatch.undo()
    chain.run(work, CVE, way)
    assert reopen.look(work, CVE) == []
    # A file from before the rules had a number.
    path = chain.forge_dir(work, CVE).inputs
    write_json(path, {k: v for k, v in read_json(path).items() if k != "filled_by"})
    assert "an older one" in reopen.look(work, CVE)[0]["why"]


def test_another_scanner_is_noticed_on_the_command_line(work, monkeypatch, capsys):
    from provaforge.forge.__main__ import main

    chain.run(work, CVE, handed(work))
    path = chain.forge_dir(work, CVE).inputs
    write_json(path, read_json(path) | {"scanner": "provaset 0.2.0 aaaaaaaaaaaa"})
    monkeypatch.setattr(cli, "_version", lambda named: named)
    assert main(["reopen", "--work", str(work), "--provaset-bin", "provaset 0.2.0 aaaaaaaaaaaa"]) == 0
    assert main(["reopen", "--work", str(work), "--provaset-bin", "provaset 0.3.0 bbbbbbbbbbbb"]) == 1
    assert "The scanner is now provaset 0.3.0" in capsys.readouterr().out
    main(["queue", "--work", str(work), "--provaset-bin", "provaset 0.3.0 bbbbbbbbbbbb"])
    assert "OPENED AGAIN" in capsys.readouterr().out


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
    assert main(["read", *at, "--id", CVE, "--apart"]) == 2, "readers apart need a directory outside of the work directory"
    assert main(["read", *at, "--id", CVE, "--apart", "--dir", str(work / "trial")]) == cli.WAITING
    assert (work / "trial" / "b" / CVE / "reading-b" / "task.md").is_file()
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
