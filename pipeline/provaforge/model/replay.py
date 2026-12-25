"""Replay and record backends.

A recorded response is one JSON file named <request key>.json. The key is a
hash of the whole request (model, prompts, evidence, output schema, effort,
sample number), so a response is only replayed for the exact request it
answers. Change the prompt or the evidence and the key changes with it.
"""

from __future__ import annotations

from pathlib import Path

from ..util import read_json, write_json
from . import ModelBackend, ModelFatalError, ModelRequest, ModelResult


def record_path(directory: Path, key: str) -> Path:
    return Path(directory) / f"{key}.json"


class ReplayMissError(ModelFatalError):
    """No recorded response exists for a request."""


class ReplayBackend:
    name = "replay"

    def __init__(self, directory: Path) -> None:
        self._directory = Path(directory)

    def complete(self, request: ModelRequest) -> ModelResult:
        key = request.key()
        path = record_path(self._directory, key)
        if not path.is_file():
            raise ReplayMissError(
                f"no recorded response for request {key[:16]} ({request.label or 'unlabelled'}, sample {request.sample}) "
                f"in {self._directory}. The prompt, the evidence or the output schema changed since it was recorded."
            )
        stored = read_json(path)
        result = ModelResult.from_dict(stored["result"])
        result.backend = self.name
        return result


class RecordBackend:
    """Calls the inner backend and stores each result under its request key."""

    name = "record"

    def __init__(self, inner: ModelBackend, directory: Path) -> None:
        self._inner = inner
        self._directory = Path(directory)

    def complete(self, request: ModelRequest) -> ModelResult:
        result = self._inner.complete(request)
        write_json(
            record_path(self._directory, request.key()),
            {
                "key": request.key(),
                "label": request.label,
                "sample": request.sample,
                "model": request.model,
                "prompt_version": request.prompt_version,
                "recorded_from": self._inner.name,
                "result": result.to_dict(),
            },
        )
        return result
