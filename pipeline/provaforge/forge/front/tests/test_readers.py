"""The four ways to a model. The API and the batch run through the real SDK over an in-memory transport: nothing is sent."""

import json

import pytest

from provaforge.forge import packets
from provaforge.forge.front import readers
from provaforge.forge.packets import Answer

from .material import example, page, squid_pages

anthropic = pytest.importorskip("anthropic")
httpx2 = pytest.importorskip("httpx2")

CVE = "CVE-2025-62168"


@pytest.fixture
def packet():
    return packets.reading(CVE, squid_pages(), "a")


def message(stop="end_turn", text=None, model="claude-opus-5-6", **more):
    content = [] if text is None else [{"type": "text", "text": text}]
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": model, "content": content, "stop_reason": stop, "stop_sequence": None,
            "usage": {"input_tokens": 9, "output_tokens": 5}, **more}


def events(document):
    """The same message as the server sends it in pieces."""
    start = document | {"content": [], "stop_reason": None}
    out = [("message_start", {"type": "message_start", "message": start})]
    for index, block in enumerate(document["content"]):
        out += [("content_block_start", {"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}}),
                ("content_block_delta", {"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": block["text"]}}),
                ("content_block_stop", {"type": "content_block_stop", "index": index})]
    delta = {"stop_reason": document["stop_reason"], "stop_sequence": None}
    if "stop_details" in document:
        delta["stop_details"] = document["stop_details"]
    out += [("message_delta", {"type": "message_delta", "delta": delta, "usage": {"output_tokens": 5}}), ("message_stop", {"type": "message_stop"})]
    return "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in out)


class Server:
    def __init__(self, *answers):
        self.answers, self.requests = list(answers), []
        self.client = anthropic.Anthropic(api_key="placeholder", max_retries=0, http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(self)))

    def __call__(self, request):
        self.requests.append(request)
        answer = self.answers.pop(0)
        return answer(request) if callable(answer) else answer


def streamed(document):
    return httpx2.Response(200, text=events(document), headers={"content-type": "text/event-stream"})


def test_the_api_streams_the_request_that_the_packet_describes(packet):
    server = Server(streamed(message(text=json.dumps(example("reading")))))
    (answer,) = readers.Api(server.client).ask([packet])
    assert answer.status == "ok" and answer.output == example("reading") and answer.model == "claude-opus-5-6" and answer.usage["output_tokens"] == 5
    body = json.loads(server.requests[0].content)
    assert body.pop("stream") is True and body.pop("fallbacks") == "default"
    assert body == json.loads(json.dumps(packet.params())) and "tools" not in body
    assert server.requests[0].headers["anthropic-beta"] == "server-side-fallback-2026-07-01"


@pytest.mark.parametrize(("stop", "status", "requests"), [
    ("refusal", "refused", 1), ("max_tokens", "cut_off", 1), ("schema_enforcement_failed", "schema_failed", 2),
])
def test_what_is_not_an_answer_is_never_read(packet, stop, status, requests):
    text = json.dumps(example("reading"))
    server = Server(*[streamed(message(stop, text)) for _ in range(requests)])
    (answer,) = readers.Api(server.client, refusal_fallback=False).ask([packet])
    assert answer.status == status and answer.output is None and len(server.requests) == requests


def test_an_answer_that_does_not_fit_its_schema(packet):
    server = Server(streamed(message(text=json.dumps({"claims": "none"}))))
    (answer,) = readers.Api(server.client).ask([packet])
    assert answer.status == "schema_failed" and answer.output is None and "'shape' is a required property" in answer.detail


# --- batch


def batch(status):
    counts = dict.fromkeys(("processing", "succeeded", "errored", "canceled", "expired"), 0)
    return httpx2.Response(200, json={"id": "msgbatch_1", "type": "message_batch", "processing_status": status, "request_counts": counts, "created_at": "2026-12-26T00:00:00Z",
                                      "expires_at": "2026-12-27T00:00:00Z", "ended_at": None, "archived_at": None, "cancel_initiated_at": None,
                                      "results_url": "https://api.anthropic.com/v1/messages/batches/msgbatch_1/results" if status == "ended" else None})


def results(*pairs):
    lines = "".join(json.dumps({"custom_id": name, "result": result}) + "\n" for name, result in pairs)
    return httpx2.Response(200, text=lines, headers={"content-type": "application/x-jsonl"})


def test_a_batch_is_sent_once_and_read_later(packet, tmp_path):
    other = packets.reading(CVE, squid_pages(), "b")
    done = {"type": "succeeded", "message": message(text=json.dumps(example("reading")))}
    expired = {"type": "expired"}
    server = Server(batch("in_progress"), batch("in_progress"), batch("ended"), batch("ended"), results((other.custom_id(), expired), (packet.custom_id(), done)), batch("in_progress"))
    assert [a.status for a in readers.Batch(tmp_path, server.client).ask([packet, other])] == ["waiting", "waiting"]
    sent = json.loads(server.requests[0].content)["requests"]
    assert [r["custom_id"] for r in sent] == [packet.custom_id(), other.custom_id()] and all(len(r["custom_id"]) <= 64 for r in sent)
    assert "fallbacks" not in sent[0]["params"] and sent[0]["params"]["system"][-1]["cache_control"] == {"type": "ephemeral", "ttl": "1h"}
    # A second start sends nothing again.
    assert [a.status for a in readers.Batch(tmp_path, server.client).ask([packet, other])] == ["waiting", "waiting"]
    server.answers.insert(0, batch("in_progress"))
    assert [a.status for a in readers.Batch(tmp_path, server.client).ask([packet, other])] == ["waiting", "waiting"]


def test_results_are_found_by_name_and_an_expired_one_is_sent_again_once(packet, tmp_path):
    other = packets.reading(CVE, squid_pages(), "b")
    done = {"type": "succeeded", "message": message(text=json.dumps(example("reading")))}
    server = Server(batch("in_progress"), batch("ended"), batch("ended"), results((other.custom_id(), {"type": "expired"}), (packet.custom_id(), done)), batch("in_progress"),
                    batch("ended"), batch("ended"), results((other.custom_id(), {"type": "expired"})))
    readers.Batch(tmp_path, server.client).ask([packet, other])
    first, second = readers.Batch(tmp_path, server.client).ask([packet, other])
    assert first.status == "ok" and first.output == example("reading") and second.status == "waiting"
    first, second = readers.Batch(tmp_path, server.client).ask([packet, other])
    assert first.status == "ok" and second.status == "error" and "expired" in second.detail and server.answers == []


def test_a_refusal_in_a_batch_is_asked_again_alone(packet, tmp_path):
    refused = {"type": "succeeded", "message": message("refusal", stop_details={"type": "refusal", "category": "cyber", "explanation": "x"})}
    server = Server(batch("in_progress"), batch("ended"), batch("ended"), results((packet.custom_id(), refused)))

    class Alone:
        def ask(self, asked):
            return [Answer("ok", example("reading"), "claude-opus-4-8")]

    readers.Batch(tmp_path, server.client, alone=Alone).ask([packet])
    (answer,) = readers.Batch(tmp_path, server.client, alone=Alone).ask([packet])
    assert answer.status == "ok" and answer.model == "claude-opus-4-8"
    # The answer is kept, so nothing is asked a third time.
    assert readers.Batch(tmp_path, server.client).ask([packet])[0].model == "claude-opus-4-8"


# --- hand-off by files


def answer_in(folder, output, model="a person with a pen"):
    (folder / "answer.json").write_text(json.dumps(output), encoding="utf-8")
    (folder / "model.txt").write_text(model + "\n", encoding="utf-8")


def test_a_folder_holds_the_question_and_nothing_else(packet, tmp_path):
    way = readers.Handoff(tmp_path)
    assert way.ask([packet])[0].status == "waiting"
    folder = tmp_path / "reading-a"
    assert sorted(p.name for p in folder.iterdir()) == ["README.md", "documents.md", "packet.json", "rules.md", "schema.json", "task.md"]
    everything = "".join(p.read_text(encoding="utf-8") for p in folder.iterdir())
    assert str(tmp_path) not in everything and "known_flaws" not in everything and "/home/" not in everything
    answer_in(folder, example("reading"))
    (answer,) = way.ask([packet])
    assert answer.status == "ok" and answer.model == "a person with a pen" and answer.output == example("reading")


@pytest.mark.parametrize("damage", [lambda o: o.pop("shape"), lambda o: o["claims"][0].update(kind="guess"), lambda o: o.update(extra=1)])
def test_a_wrong_answer_is_named_and_stays_where_it_is(packet, tmp_path, damage):
    way, output = readers.Handoff(tmp_path), example("reading")
    way.ask([packet])
    damage(output)
    answer_in(tmp_path / "reading-a", output)
    (answer,) = way.ask([packet])
    assert answer.status == "waiting" and answer.output is None and (tmp_path / "reading-a" / "answer.json").is_file()
    assert str(tmp_path / "reading-a") in answer.detail and "start a fresh reader" in answer.detail, "the run stops and names it. It went on with one reader before"


def test_nobody_answers_a_question_that_has_changed(packet, tmp_path):
    way = readers.Handoff(tmp_path)
    way.ask([packet])
    answer_in(tmp_path / "reading-a", example("reading"))
    changed = packets.reading(CVE, [*squid_pages(), page("https://example.org/new", "A new page.")], "a")
    assert way.ask([changed])[0].status == "waiting"
    assert (tmp_path / "reading-a-earlier" / "answer.json").is_file() and not [p for p in (tmp_path / "reading-a").iterdir() if "answer" in p.name]
    assert "A new page." in (tmp_path / "reading-a" / "documents.md").read_text(encoding="utf-8")


def test_an_answer_cut_short_is_waited_for(packet, tmp_path):
    way = readers.Handoff(tmp_path)
    way.ask([packet])
    (tmp_path / "reading-a" / "answer.json").write_text(json.dumps(example("reading"))[:200], encoding="utf-8")
    assert way.ask([packet])[0].status == "waiting"


def test_nobody_has_to_name_a_model(packet, tmp_path):
    """The contract of the repository forbids the name of a model in a file, and a reader who followed it was no reader."""
    way = readers.Handoff(tmp_path)
    way.ask([packet])
    assert "model" not in (tmp_path / "reading-a" / "README.md").read_text(encoding="utf-8")
    for name in ("", None):
        answer_in(tmp_path / "reading-a", example("reading"), model=name or "")
        if name is None:
            (tmp_path / "reading-a" / "model.txt").unlink()
        answer = way.ask([packet])[0]
        assert (answer.status, answer.model) == ("ok", "unnamed")
    # The same when an answer to older rules is taken.
    where = tmp_path / "reading-a" / "packet.json"
    where.write_text(json.dumps(json.loads(where.read_text()) | {"key": "0" * 64, "rules_version": "0.9"}))
    answer = readers.Handoff(tmp_path, older=True).ask([packet])[0]
    assert (answer.status, answer.model) == ("ok", "unnamed") and answer.older["rules_version"] == "0.9"


def test_readers_apart_find_nothing_of_each_other(tmp_path):
    way = readers.Handoff(tmp_path, apart=True)
    asked = [packets.reading(CVE, squid_pages(), label) for label in ("a", "b")] + [packets.question(CVE, squid_pages(), "q01", "What holds without the line?")]
    assert [a.status for a in way.ask(asked)] == ["waiting"] * 3
    homes = [tmp_path / "a" / CVE / "reading-a", tmp_path / "b" / CVE / "reading-b", tmp_path / "third" / CVE / "question-q01"]
    assert [way.folder(p) for p in asked] == homes and all((home / "documents.md").is_file() for home in homes)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a", "b", "third"] and [p.name for p in (tmp_path / "a" / CVE).iterdir()] == ["reading-a"]
    # Nothing in a folder says where the others are.
    for home in homes:
        assert not any(str(tmp_path) in file.read_text(encoding="utf-8") for file in home.iterdir())
    answer_in(homes[0], example("reading"))
    assert [a.status for a in way.ask(asked)] == ["ok", "waiting", "waiting"]


def test_one_answer_for_both_readers_is_one_reading(tmp_path):
    """Somebody gives the answer of the first reader to the second folder as well. Everything that both have to say was then said once."""
    way = readers.Handoff(tmp_path, apart=True)
    asked = [packets.reading(CVE, squid_pages(), label) for label in ("a", "b")]
    way.ask(asked)
    output = example("reading")
    for packet, answer in zip(asked, (output, output | {"claims": output["claims"][::-1]})):
        answer_in(way.folder(packet), answer)
    first, second = way.ask(asked)
    assert first.status == "ok" and second.status == "waiting" and "is that of the other reader, word by word" in second.detail and str(way.folder(asked[1])) in second.detail
    own = json.loads(json.dumps(output))
    own["claims"][0]["statement"] += " In other words."
    answer_in(way.folder(asked[1]), own)
    assert [a.status for a in way.ask(asked)] == ["ok", "ok"]
    assert not packets.one_reading({"claims": []}, {"claims": []}), "two readers who find nothing agree"


# --- replay


def test_what_was_recorded_is_replayed_and_a_change_is_noticed(packet, tmp_path):
    readers.record(tmp_path, packet, Answer("ok", example("reading"), "m", usage={"input_tokens": 3}, seconds=1.5), "handoff")
    (answer,) = readers.Replay(tmp_path).ask([packet])
    assert answer.output == example("reading") and answer.usage == {"input_tokens": 3}
    readers.record(tmp_path, packets.reading(CVE, squid_pages(), "b"), Answer("waiting"), "batch")
    with pytest.raises(readers.ReaderError, match="changed since"):
        readers.Replay(tmp_path).ask([packets.reading(CVE, squid_pages(), "b")])


def test_ways_by_name(tmp_path):
    assert [readers.make(way, tmp_path).way for way in ("handoff", "replay")] == ["handoff", "replay"]
    for way, directory in (("telepathy", tmp_path), ("handoff", None)):
        with pytest.raises(readers.ReaderError):
            readers.make(way, directory)
