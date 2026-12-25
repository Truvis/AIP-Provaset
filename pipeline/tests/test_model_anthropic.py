"""The anthropic backend against a fake SDK client: request shape, stop reasons and typed errors."""

from __future__ import annotations

import json
from types import SimpleNamespace

import anthropic
import httpx2
import pytest

from provaforge.catalogue import load_catalogue
from provaforge.config import Settings
from provaforge.model import (
    STATUS_ERROR,
    STATUS_INVALID_OUTPUT,
    STATUS_MAX_TOKENS,
    STATUS_OK,
    STATUS_REFUSAL,
    STATUS_SCHEMA_FAILED,
    ModelFatalError,
    make_backend,
)
from provaforge.model.anthropic_backend import AnthropicBackend
from provaforge.prompt import CATALOGUE_PROMPT, SYSTEM_TASK, build_request

OUTPUT = {"requires": [], "exposure": None, "mitigations": [], "scenarios": [], "notes": ""}
DOCS = [{"id": "e01", "kind": "cve_record", "url": "https://cveawg.mitre.org/api/cve/CVE-2099-0001", "text": "Description: a flaw."}]


def message(stop_reason="end_turn", text=None, content=None, model="claude-opus-5-6", iterations=None, stop_details=None):
    if content is None:
        content = [
            SimpleNamespace(type="thinking", thinking=""),
            SimpleNamespace(type="text", text=json.dumps(OUTPUT) if text is None else text),
        ]
    usage = SimpleNamespace(
        input_tokens=1200, output_tokens=300, cache_creation_input_tokens=0, cache_read_input_tokens=2000,
        iterations=iterations,
    )
    return SimpleNamespace(
        stop_reason=stop_reason, content=content, model=model, usage=usage, stop_details=stop_details,
        _request_id="req_test",
    )


class FakeMessages:
    def __init__(self, script, calls, surface):
        self._script, self._calls, self._surface = script, calls, surface

    def create(self, **kwargs):
        self._calls.append((self._surface, kwargs))
        step = self._script.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step


class FakeClient:
    """Stands in for anthropic.Anthropic(). Records every call and plays back a script of responses."""

    def __init__(self, *script):
        self.calls = []
        script = list(script)
        self.messages = FakeMessages(script, self.calls, "messages")
        self.beta = SimpleNamespace(messages=FakeMessages(script, self.calls, "beta.messages"))


def request(**overrides):
    params = dict(model="claude-opus-5-6", effort="medium", max_tokens=16000)
    params.update(overrides)
    return build_request("CVE-2099-0001", DOCS, load_catalogue(), **params)


def api_error(cls, status):
    response = httpx2.Response(status, request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages"))
    return cls("boom", response=response, body={"type": "error", "error": {"type": "x_error", "message": "boom"}})


# --- request shape ---------------------------------------------------------------


def test_request_shape_with_refusal_fallback():
    client = FakeClient(message())
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_OK and result.output == OUTPUT
    surface, kwargs = client.calls[0]
    assert surface == "beta.messages"
    assert kwargs["betas"] == ["server-side-fallback-2026-07-01"] and kwargs["fallbacks"] == "default"
    assert kwargs["model"] == "claude-opus-5-6"
    assert kwargs["max_tokens"] == 16000
    assert kwargs["thinking"] == {"type": "adaptive"}
    assert kwargs["output_config"]["effort"] == "medium"
    fmt = kwargs["output_config"]["format"]
    assert fmt["type"] == "json_schema" and fmt["schema"]["type"] == "object"
    assert set(fmt["schema"]["required"]) == {"requires", "exposure", "mitigations", "scenarios", "notes"}
    # Parameters this model rejects, and features the call must not use.
    for forbidden in ("temperature", "top_p", "top_k", "tools", "tool_choice", "output_format", "stream"):
        assert forbidden not in kwargs
    assert "budget_tokens" not in json.dumps(kwargs["thinking"])


def test_stable_prefix_is_cached_and_evidence_comes_last():
    client = FakeClient(message())
    AnthropicBackend(client).complete(request())
    _, kwargs = client.calls[0]
    system = kwargs["system"]
    assert [block["text"] for block in system] == [SYSTEM_TASK, CATALOGUE_PROMPT]
    assert "cache_control" not in system[0]
    assert system[1]["cache_control"] == {"type": "ephemeral"}
    # The evidence has the second breakpoint: run b sends the same bytes again.
    assert kwargs["messages"] == [{"role": "user", "content": [
        {"type": "text", "text": request().user, "cache_control": {"type": "ephemeral"}}]}]
    assert "Description: a flaw." in kwargs["messages"][0]["content"][0]["text"]
    assert "CVE-2099-0001" not in system[0]["text"] + system[1]["text"]
    assert kwargs["messages"][-1]["role"] == "user"  # no assistant prefill


def test_fallback_can_be_switched_off(monkeypatch):
    client = FakeClient(message())
    AnthropicBackend(client, refusal_fallback=False).complete(request())
    surface, kwargs = client.calls[0]
    assert surface == "messages" and "fallbacks" not in kwargs and "betas" not in kwargs

    monkeypatch.setenv("PROVAFORGE_REFUSAL_FALLBACK", "0")
    assert Settings.from_env().refusal_fallback is False
    monkeypatch.setenv("PROVAFORGE_REFUSAL_FALLBACK", "off")
    assert Settings.from_env().refusal_fallback is False
    monkeypatch.delenv("PROVAFORGE_REFUSAL_FALLBACK")
    assert Settings.from_env().refusal_fallback is True


def test_model_and_effort_come_from_the_environment(monkeypatch):
    assert Settings.from_env().model == "claude-opus-5-6" and Settings.from_env().effort == "medium"
    monkeypatch.setenv("PROVAFORGE_MODEL", "claude-opus-5-5")
    monkeypatch.setenv("PROVAFORGE_EFFORT", "high")
    monkeypatch.setenv("PROVAFORGE_MAX_TOKENS", "20000")
    settings = Settings.from_env()
    assert (settings.model, settings.effort, settings.max_tokens) == ("claude-opus-5-5", "high", 20000)
    client = FakeClient(message(model="claude-opus-5-5"))
    AnthropicBackend(client).complete(request(model=settings.model, effort=settings.effort, max_tokens=settings.max_tokens))
    _, kwargs = client.calls[0]
    assert kwargs["model"] == "claude-opus-5-5" and kwargs["output_config"]["effort"] == "high"
    monkeypatch.setenv("PROVAFORGE_EFFORT", "extreme")
    with pytest.raises(ValueError):
        Settings.from_env()
    monkeypatch.setenv("PROVAFORGE_EFFORT", "low")
    monkeypatch.setenv("PROVAFORGE_MAX_TOKENS", "500000")
    with pytest.raises(ValueError):
        Settings.from_env()


def test_default_client_is_the_zero_argument_sdk_client(monkeypatch):
    made = []

    class Recorder:
        def __init__(self, *args, **kwargs):
            made.append((args, kwargs))

    monkeypatch.setattr(anthropic, "Anthropic", Recorder)
    backend = make_backend("anthropic")
    assert isinstance(backend, AnthropicBackend) and made == [((), {})]


# --- stop reasons -----------------------------------------------------------------


def test_result_carries_model_usage_and_request_id():
    client = FakeClient(message())
    result = AnthropicBackend(client).complete(request())
    assert result.model == "claude-opus-5-6" and result.request_id == "req_test" and result.attempts == 1
    assert result.usage == {
        "input_tokens": 1200, "output_tokens": 300, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 2000,
    }
    assert result.fallback_used is False


def test_refusal_is_recorded_and_content_is_not_read():
    class Untouchable:
        def __iter__(self):
            raise AssertionError("content was read after a refusal")

        def __reversed__(self):
            raise AssertionError("content was read after a refusal")

    client = FakeClient(message(stop_reason="refusal", content=Untouchable(), stop_details=SimpleNamespace(category="cyber")))
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_REFUSAL and result.output is None and not result.ok
    assert "cyber" in result.detail
    assert len(client.calls) == 1  # a refusal is not retried by the pipeline


def test_refusal_without_details():
    client = FakeClient(message(stop_reason="refusal", content=[], stop_details=None))
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_REFUSAL and "not given" in result.detail


def test_fallback_model_that_served_the_answer_is_recorded():
    client = FakeClient(message(model="claude-opus-5-5", iterations=[SimpleNamespace(type="message"), SimpleNamespace(type="fallback_message")]))
    result = AnthropicBackend(client).complete(request())
    assert result.ok and result.fallback_used is True and result.model == "claude-opus-5-5"


def test_max_tokens_is_a_recorded_failure():
    client = FakeClient(message(stop_reason="max_tokens", text='{"requires": ['))
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_MAX_TOKENS and result.output is None
    assert "PROVAFORGE_MAX_TOKENS" in result.detail and len(client.calls) == 1


def test_schema_failure_is_discarded_and_retried_once_then_succeeds():
    client = FakeClient(message(stop_reason="schema_enforcement_failed", text='{"requires": [{"fact": '), message())
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_OK and result.output == OUTPUT and result.attempts == 2
    assert len(client.calls) == 2
    assert client.calls[0][1] == client.calls[1][1]  # the same request, sent again


def test_schema_failure_twice_is_recorded_and_not_retried_again():
    client = FakeClient(
        message(stop_reason="schema_enforcement_failed", content=[]),
        message(stop_reason="schema_enforcement_failed", content=[]),
        message(),
    )
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_SCHEMA_FAILED and result.output is None and result.attempts == 2
    assert "two attempts" in result.detail and len(client.calls) == 2


@pytest.mark.parametrize("stop_reason", ["tool_use", "pause_turn", "model_context_window_exceeded", ""])
def test_other_stop_reasons_are_failures(stop_reason):
    client = FakeClient(message(stop_reason=stop_reason))
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_ERROR and result.output is None


@pytest.mark.parametrize(
    "content, fragment",
    [
        ([], "no text block"),
        ([SimpleNamespace(type="thinking", thinking="")], "no text block"),
        ([SimpleNamespace(type="text", text="not json")], "not JSON"),
        ([SimpleNamespace(type="text", text="[1, 2]")], "not an object"),
    ],
)
def test_unusable_text_is_invalid_output(content, fragment):
    client = FakeClient(message(content=content))
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_INVALID_OUTPUT and fragment in result.detail


def test_the_last_text_block_is_the_answer():
    content = [
        SimpleNamespace(type="text", text="ignore me"),
        SimpleNamespace(type="fallback"),
        SimpleNamespace(type="text", text=json.dumps(OUTPUT)),
    ]
    result = AnthropicBackend(FakeClient(message(content=content))).complete(request())
    assert result.ok


# --- typed errors -------------------------------------------------------------------


@pytest.mark.parametrize(
    "error, fragment",
    [
        (api_error(anthropic.BadRequestError, 400), "30-day data retention"),
        (api_error(anthropic.AuthenticationError, 401), "ant auth login"),
        (api_error(anthropic.PermissionDeniedError, 403), "403"),
        (api_error(anthropic.NotFoundError, 404), "claude-opus-5-6"),
        (TypeError("Could not resolve authentication method"), "ant auth login"),
    ],
)
def test_errors_that_stop_the_batch(error, fragment):
    client = FakeClient(error)
    with pytest.raises(ModelFatalError, match=fragment):
        AnthropicBackend(client).complete(request())
    assert len(client.calls) == 1


@pytest.mark.parametrize(
    "error, fragment",
    [
        (api_error(anthropic.RateLimitError, 429), "rate limited"),
        (api_error(anthropic.InternalServerError, 500), "server error (500"),
        (api_error(anthropic.APIStatusError, 529), "server error (529"),
        (api_error(anthropic.APIStatusError, 413), "API error (413"),
        (anthropic.APITimeoutError(request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages")), "timed out"),
        (anthropic.APIConnectionError(request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages")), "could not reach"),
    ],
)
def test_errors_that_fail_one_request(error, fragment):
    client = FakeClient(error)
    result = AnthropicBackend(client).complete(request())
    assert result.status == STATUS_ERROR and fragment in result.detail
    assert len(client.calls) == 1  # the SDK retries; the pipeline adds no loop of its own


def test_unknown_backend_and_missing_replay_dir():
    with pytest.raises(ModelFatalError, match="unknown model backend"):
        make_backend("openai")
    with pytest.raises(ModelFatalError, match="replay-dir"):
        make_backend("replay")
