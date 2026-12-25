"""One interface for model calls, three backends.

    anthropic   the official Anthropic Python SDK
    replay      recorded responses, looked up by a hash of the request
    record      calls another backend and stores what it returned for replay

A stage builds a ModelRequest and calls backend.complete(request). The result
is always a ModelResult: a refusal, a cut-off answer or a failed schema match
is a result with a status, not an exception, so the stage can record it. Only
conditions that make every further call pointless (no credentials, an unknown
model, a request the API rejects) raise ModelFatalError.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ..util import PipelineError, canonical_json, sha256_hex

STATUS_OK = "ok"
STATUS_REFUSAL = "refusal"
STATUS_MAX_TOKENS = "max_tokens"
STATUS_SCHEMA_FAILED = "schema_enforcement_failed"
STATUS_INVALID_OUTPUT = "invalid_output"
STATUS_ERROR = "error"


class ModelFatalError(PipelineError):
    """The backend cannot serve any request as configured."""


@dataclass(frozen=True)
class ModelRequest:
    """Everything that defines one model call.

    system holds the stable blocks: the task prompt and the fact catalogue.
    The last block gets a prompt-cache breakpoint. user holds the evidence,
    which changes with every CVE and therefore comes last. It gets the second
    breakpoint for the second sample of the same request. schema is the JSON
    Schema of the wanted output. sample tells two independent runs of the
    same request apart; it is not sent to the API.
    """

    model: str
    system: tuple[str, ...]
    user: str
    schema: dict[str, Any]
    effort: str
    max_tokens: int
    prompt_version: str
    sample: int = 0
    label: str = ""

    def key(self) -> str:
        """Hash of the request. Replay looks recorded responses up by this value."""
        material = {
            "model": self.model,
            "system": list(self.system),
            "user": self.user,
            "schema": self.schema,
            "effort": self.effort,
            "max_tokens": self.max_tokens,
            "prompt_version": self.prompt_version,
            "sample": self.sample,
        }
        return sha256_hex(canonical_json(material))


@dataclass
class ModelResult:
    status: str
    output: dict[str, Any] | None = None
    model: str = ""
    backend: str = ""
    stop_reason: str = ""
    detail: str = ""
    attempts: int = 1
    fallback_used: bool = False
    request_id: str = ""
    usage: dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK and self.output is not None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ModelResult":
        known = {name for name in cls.__dataclass_fields__}
        return cls(**{key: value for key, value in data.items() if key in known})


class ModelBackend(Protocol):
    name: str

    def complete(self, request: ModelRequest) -> ModelResult: ...


def make_backend(
    name: str,
    *,
    replay_dir: Path | None = None,
    refusal_fallback: bool = True,
) -> ModelBackend:
    """Build a backend by name. replay and record need a directory."""
    if name == "anthropic":
        from .anthropic_backend import AnthropicBackend

        return AnthropicBackend(refusal_fallback=refusal_fallback)
    if name in ("replay", "record"):
        if replay_dir is None:
            raise ModelFatalError(f"the {name} backend needs --replay-dir or PROVAFORGE_REPLAY_DIR")
        from .replay import RecordBackend, ReplayBackend

        if name == "replay":
            return ReplayBackend(replay_dir)
        from .anthropic_backend import AnthropicBackend

        return RecordBackend(AnthropicBackend(refusal_fallback=refusal_fallback), replay_dir)
    raise ModelFatalError(f"unknown model backend {name!r}; use anthropic, replay or record")
