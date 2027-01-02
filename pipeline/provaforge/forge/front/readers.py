"""The ways to a model behind one interface (F11): API, batch, hand-off by files, replay.

    api       the Messages API of the provider, one streamed request after the other
    batch     the same requests as one message batch, at half the price and within a day
    handoff   a folder for each question with rules, text, task and form. Whoever works in a
              session writes answer.json there
    replay    answers that were stored before, found by the hash of the packet

All four get packets and give one Answer for each, in the same order. An answer
that nobody could give yet is "waiting" and no error, so a run stops there and
goes on when it is started again. record() stores what any of them gave, so
that replay finds it.

A model gets the packet and nothing else: no tool, no network, no path of ours.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from ...util import PipelineError, read_json, write_json
from .. import contracts, packets
from ..packets import Answer, Packet
from . import compare

WAYS = ("api", "batch", "handoff", "replay")
MAX_SENT = 2  # an answer that expired or never fitted the schema is asked for once more, then recorded

# How the results of the present backend are called here.
_STATUS = {"ok": "ok", "refusal": "refused", "max_tokens": "cut_off", "schema_enforcement_failed": "schema_failed", "invalid_output": "schema_failed", "error": "error"}


class ReaderError(PipelineError):
    """A way to a model cannot be used as it is set up."""


def checked(packet: Packet, answer: Answer) -> Answer:
    """An answer with status ok has to fit its schema, whoever gave it."""
    if answer.status != "ok":
        return answer
    problems = contracts.errors(packet.schema_name, answer.output)
    if not problems:
        return answer
    return Answer("schema_failed", None, answer.model, "; ".join(problems[:3])[:500], answer.usage, answer.seconds)


# --- api --------------------------------------------------------------------------


def _streaming_backend(client: Any, refusal_fallback: bool) -> Any:
    """The present backend with its handling of errors and stop reasons, but streamed: a reading may take more tokens than fit into one plain request."""
    from ...config import REFUSAL_FALLBACK_BETA
    from ...model.anthropic_backend import AnthropicBackend

    class Streaming(AnthropicBackend):
        packet: Packet

        def _send(self, request: Any) -> Any:
            params = self.packet.params()
            if self._refusal_fallback:
                opened = self._client.beta.messages.stream(betas=[REFUSAL_FALLBACK_BETA], fallbacks="default", **params)
            else:
                opened = self._client.messages.stream(**params)
            with opened as stream:
                return stream.get_final_message()

    return Streaming(client, refusal_fallback=refusal_fallback)


class Api:
    """One request after the other. The answers are there at once, at the full price."""

    way = "api"

    def __init__(self, client: Any = None, *, refusal_fallback: bool = True) -> None:
        self._backend = _streaming_backend(client, refusal_fallback)

    def ask(self, asked: list[Packet]) -> list[Answer]:
        out = []
        for packet in asked:
            self._backend.packet = packet
            begin = time.monotonic()
            result = self._backend.complete(packet.model_request())
            answer = Answer(_STATUS.get(result.status, "error"), result.output, result.model or packet.model, result.detail, result.usage, round(time.monotonic() - begin, 1))
            out.append(checked(packet, answer))
        return out


# --- batch ------------------------------------------------------------------------


class Batch:
    """All packets as one message batch. The first run sends it, a later one fetches the results.

    The id of the batch and the packets in it stand in batches.json of the
    directory. Results come in any order and are found by custom_id. A batch
    knows no fallback model, so a packet that was refused is asked again alone
    when alone is given.
    """

    way = "batch"

    def __init__(self, directory: Path, client: Any = None, *, alone: Callable[[], Any] | None = None) -> None:
        if client is None:
            import anthropic

            try:
                client = anthropic.Anthropic()
            except anthropic.CredentialsError as exc:
                raise ReaderError(f"the stored credentials could not be loaded: {exc}") from exc
        self._client, self._alone = client, alone
        self._file = Path(directory) / "batches.json"
        self._known: dict[str, Any] = read_json(self._file) if self._file.is_file() else {"batches": [], "answers": {}, "sent": {}}

    def _save(self) -> None:
        write_json(self._file, self._known)

    def ask(self, asked: list[Packet]) -> list[Answer]:
        self._fetch()
        sent = {name for batch in self._known["batches"] if not batch["ended"] for name in batch["requests"]}
        new = [p for p in asked if p.custom_id() not in sent and p.custom_id() not in self._known["answers"]]
        if new:
            self._send(new)
        return [self._answer(packet) for packet in asked]

    def _send(self, new: list[Packet]) -> None:
        made = self._call(lambda: self._client.messages.batches.create(requests=[{"custom_id": p.custom_id(), "params": p.params(batch=True)} for p in new]))
        self._known["batches"].append({"id": made.id, "ended": False, "requests": [p.custom_id() for p in new]})
        for packet in new:
            self._known["sent"][packet.custom_id()] = self._known["sent"].get(packet.custom_id(), 0) + 1
        self._save()

    def _call(self, request: Callable[[], Any]) -> Any:
        import anthropic

        try:
            return request()
        except (anthropic.APIError, anthropic.CredentialsError, TypeError) as exc:
            raise ReaderError(f"the batch could not be sent or read: {type(exc).__name__}: {str(exc)[:300]}") from exc

    def _fetch(self) -> None:
        for batch in self._known["batches"]:
            if batch["ended"]:
                continue
            if self._call(lambda: self._client.messages.batches.retrieve(batch["id"])).processing_status != "ended":
                continue
            for entry in self._call(lambda: list(self._client.messages.batches.results(batch["id"]))):
                self._known["answers"][entry.custom_id] = self._result(entry.result)
            for name in batch["requests"]:
                self._known["answers"].setdefault(name, {"status": "error", "detail": "the batch ended without a result for it"})
            batch["ended"] = True
            self._save()

    @staticmethod
    def _result(result: Any) -> dict[str, Any]:
        if result.type != "succeeded":
            # Expired or failed on the server: the next run may send it again. A request that was wrong would be wrong again.
            kind = getattr(getattr(getattr(result, "error", None), "error", None), "type", "") if result.type == "errored" else ""
            return {"status": "error", "detail": f"{result.type} {kind}".strip(), "again": kind != "invalid_request_error" and result.type != "canceled"}
        from ...model import ModelRequest
        from ...model.anthropic_backend import AnthropicBackend

        message = result.message
        reader = AnthropicBackend.__new__(AnthropicBackend)
        read = reader._read(message, ModelRequest(model=str(message.model), system=(), user="", schema={}, effort="", max_tokens=0, prompt_version=""))
        status = _STATUS.get(read.status, "error")
        return {"status": status, "output": read.output, "model": read.model, "detail": read.detail, "usage": read.usage, "again": status == "schema_failed"}

    def _answer(self, packet: Packet) -> Answer:
        found = self._known["answers"].get(packet.custom_id())
        if found is None:
            return Answer("waiting", detail="the batch has not ended")
        if found.get("again") and self._known["sent"].get(packet.custom_id(), 1) < MAX_SENT:
            del self._known["answers"][packet.custom_id()]
            self._send([packet])
            return Answer("waiting", detail=f"sent again after: {found['detail']}")
        if found["status"] == "refused" and self._alone is not None:
            answer = self._alone().ask([packet])[0]
            self._known["answers"][packet.custom_id()] = {"status": answer.status, "output": answer.output, "model": answer.model, "detail": answer.detail, "usage": answer.usage}
            self._save()
            return answer
        return checked(packet, Answer(found["status"], found.get("output"), found.get("model") or packet.model, found.get("detail") or "", found.get("usage") or {}))


# --- hand-off by files -------------------------------------------------------------


class Handoff:
    """A folder for each packet. Somebody else reads it and writes answer.json.

    The answer is checked by schema when it is fetched. One that cannot be used is no
    answer: the run waits for it like for one that is missing, and names the folder
    and the fault. It never goes on with one reading where two are needed.

    With apart each reader gets a directory of its own with one folder for each
    flaw, and the questions of a third reading get another one:

        a/<CVE>/reading-a    b/<CVE>/reading-b    third/<CVE>/question-q01

    Whoever may open one of them does not find the answer of the other reader
    next to it. The work directory of the flaw is in none of them.

    With older an answer counts that was given to the same documents and the
    same task under other rules. That is for judging the engine with readings
    that exist (bench of docs/research): it says nothing about the new rules,
    and claims.json names the rules that the reader had.
    """

    way = "handoff"

    def __init__(self, directory: Path, *, apart: bool = False, older: bool = False) -> None:
        self.directory, self.apart, self.older = Path(directory), apart, older

    def ask(self, asked: list[Packet]) -> list[Answer]:
        out = [self._one(packet) for packet in asked]
        given = [number for number, packet in enumerate(asked) if packet.kind == "reading" and out[number].status == "ok"]
        if len(given) == 2 and packets.one_reading(*(out[number].output for number in given)):
            folder = self.folder(asked[given[1]])
            out[given[1]] = Answer("waiting", detail=f"the answer in {folder} is that of the other reader, word by word. Take answer.json away and start a fresh reader for this folder")
        return out

    def home(self, packet: Packet) -> Path:
        """The directory in which the folder of a packet stands."""
        if not self.apart:
            return self.directory
        return self.directory / (packet.label if packet.kind == "reading" else "third") / packet.cve

    def folder(self, packet: Packet) -> Path:
        return self.home(packet) / f"{packet.kind}-{packet.label}"

    def _given_before(self, packet: Packet) -> Answer | None:
        """An answer to the same documents and task under older rules, also when the question had another number then."""
        for folder in sorted(self.home(packet).glob(f"{packet.kind}-*")):
            if packet.kind == "reading" and folder != self.folder(packet) or not (folder / "answer.json").is_file():
                continue
            asked = read_json(folder / "packet.json")
            if asked["key"] == packet.key() or (folder / "documents.md").read_text(encoding="utf-8") != packet.evidence or (folder / "task.md").read_text(encoding="utf-8").strip() != packet.task.strip():
                continue
            return checked(packet, Answer("ok", packets.brought_up(read_json(folder / "answer.json")), packets.model_of(folder), older={"key": asked["key"], "rules_version": asked["rules_version"]}))
        return None

    def _one(self, packet: Packet) -> Answer:
        if self.older and (given := self._given_before(packet)):
            return given
        folder = self.folder(packet)
        known = folder / "packet.json"
        if known.is_file() and read_json(known).get("key") != packet.key():
            # The pages or the rules have changed since. An answer to the old question answers nothing. It goes out of
            # the folder, because the next reader reads what is in there and must not see it.
            earlier = folder.parent / f"{folder.name}-earlier"
            for name in ("answer.json", "model.txt"):
                if (folder / name).is_file():
                    earlier.mkdir(exist_ok=True)
                    (folder / name).replace(earlier / name)
        packets.write_handoff(packet, self.home(packet))
        if not (folder / "answer.json").is_file():
            return Answer("waiting", detail=f"no answer in {folder}")
        try:
            output, model = packets.read_handoff(packet, self.home(packet))
            if packet.kind == "reading" and (why := compare.too_many(output)):
                raise PipelineError(f"{why}. The reader has to cut it: the same thing once with one quote, and no version of a system that is not scanned")
        except (PipelineError, ValueError, OSError) as exc:
            return Answer("waiting", detail=f"the answer in {folder} cannot be used: {str(exc)[:300]}. Take answer.json away and start a fresh reader for this folder")
        return checked(packet, Answer("ok", output, model))


# --- replay -----------------------------------------------------------------------


class Replay:
    """Stored answers. A packet whose text, rules, schema or model changed finds none."""

    way = "replay"

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    def ask(self, asked: list[Packet]) -> list[Answer]:
        out = []
        for packet in asked:
            path = stored(self.directory, packet)
            if not path.is_file():
                raise ReaderError(f"no stored answer for {packet.cve} {packet.kind} {packet.label} ({packet.key()[:16]}) in {self.directory}. "
                                  "The pages, the rules, the schema or the model changed since it was stored.")
            answer = read_json(path)["answer"]
            out.append(checked(packet, Answer(**{k: v for k, v in answer.items() if k in Answer.__dataclass_fields__})))
        return out


def stored(directory: Path, packet: Packet) -> Path:
    return Path(directory) / f"{packet.key()}.json"


def record(directory: Path, packet: Packet, answer: Answer, way: str) -> None:
    """Keeps an answer for replay. One that is still waiting is no answer."""
    if answer.status == "waiting":
        return
    write_json(stored(directory, packet), {
        "key": packet.key(), "cve": packet.cve, "kind": packet.kind, "label": packet.label, "rules_version": packet.rules_version, "way": way,
        "answer": {"status": answer.status, "output": answer.output, "model": answer.model, "detail": answer.detail, "usage": answer.usage, "seconds": answer.seconds},
    })


def make(way: str, directory: Path | None, *, refusal_fallback: bool = True, apart: bool = False, older: bool = False) -> Any:
    """A reader by its name. handoff and replay need a directory, batch one for the ids of its batches. apart is for handoff."""
    if way == "api":
        return Api(refusal_fallback=refusal_fallback)
    if way not in WAYS:
        raise ReaderError(f"unknown way {way!r}, use one of {', '.join(WAYS)}")
    if directory is None:
        raise ReaderError(f"the way {way} needs a directory")
    if way == "batch":
        return Batch(directory, alone=lambda: Api(refusal_fallback=refusal_fallback))
    return Handoff(directory, apart=apart, older=older) if way == "handoff" else Replay(directory)
