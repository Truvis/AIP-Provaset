"""The anthropic backend through the real SDK and a mock HTTP transport.

test_model_anthropic.py uses a fake client, which accepts any argument. Here
the installed SDK builds the HTTP request and parses the response, so a
parameter name the SDK does not know, or a response field it renames, shows
up. The transport answers in memory: no connection is made and the key is a
placeholder.
"""

from __future__ import annotations

import json
import os

import anthropic
import httpx2
import pytest

from provaforge.catalogue import load_catalogue
from provaforge.config import DEFAULT_MODEL
from provaforge.model import STATUS_ERROR, STATUS_OK, STATUS_REFUSAL, STATUS_SCHEMA_FAILED, ModelFatalError
from provaforge.model.anthropic_backend import AnthropicBackend
from provaforge.prompt import build_request

OUTPUT = {"requires": [], "exposure": None, "mitigations": [], "scenarios": [], "notes": "nothing"}
DOCS = [{"id": "e01", "kind": "cve_record", "url": "https://cveawg.mitre.org/api/cve/CVE-2099-0001", "text": "Description: a flaw."}]


def reply(stop_reason="end_turn", content=None, **fields):
    usage = {"input_tokens": 900, "output_tokens": 50, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 3000}
    usage.update(fields.pop("usage", {}))
    if content is None:
        content = [{"type": "thinking", "thinking": "", "signature": "c2ln"}, {"type": "text", "text": json.dumps(OUTPUT)}]
    document = {"id": "msg_test", "type": "message", "role": "assistant", "model": DEFAULT_MODEL, "content": content,
                "stop_reason": stop_reason, "stop_sequence": None, "usage": usage, **fields}
    return httpx2.Response(200, json=document, headers={"request-id": "req_wire"})


def error(status, kind, code=None):
    detail = {"type": kind, "message": "boom", **({"details": {"error_code": code}} if code else {})}
    return httpx2.Response(status, json={"type": "error", "error": detail}, headers={"request-id": "req_wire"})


class Wire:
    """The real SDK client over an in-memory transport that plays back responses and keeps the requests."""

    def __init__(self, *responses, max_retries=0):
        self.requests = []
        self._responses = list(responses)
        self.client = anthropic.Anthropic(
            api_key="placeholder", max_retries=max_retries,
            http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(self._answer)),
        )

    def _answer(self, request):
        self.requests.append(request)
        response = self._responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def complete(self, **options):
        request = build_request("CVE-2099-0001", DOCS, load_catalogue(), model=DEFAULT_MODEL, effort="medium", max_tokens=16000)
        return AnthropicBackend(self.client, **options).complete(request)


def test_the_request_on_the_wire():
    wire = Wire(reply())
    result = wire.complete()
    assert result.status == STATUS_OK and result.output == OUTPUT and result.request_id == "req_wire"
    assert result.usage["cache_read_input_tokens"] == 3000
    (request,) = wire.requests
    assert request.method == "POST" and request.url.path == "/v1/messages"
    assert request.headers["anthropic-beta"] == "server-side-fallback-2026-07-01"
    body = json.loads(request.content)
    # The whole list: a parameter added later has to be added here on purpose.
    assert set(body) == {"model", "max_tokens", "system", "messages", "thinking", "output_config", "fallbacks"}
    assert body["model"] == "claude-opus-5-6" and body["fallbacks"] == "default"
    assert body["thinking"] == {"type": "adaptive"}
    assert set(body["output_config"]) == {"effort", "format"} and body["output_config"]["effort"] == "medium"
    assert [m["role"] for m in body["messages"]] == ["user"]
    assert ["cache_control" in block for block in body["system"]] == [False, True]
    assert ["cache_control" in block for block in body["messages"][0]["content"]] == [True]


def test_the_request_without_the_refusal_fallback():
    wire = Wire(reply())
    assert wire.complete(refusal_fallback=False).ok
    (request,) = wire.requests
    assert "anthropic-beta" not in request.headers and "fallbacks" not in json.loads(request.content)


def test_the_output_schema_uses_json_schema_keywords_only():
    """The API answers 400 to a schema keyword it does not know, and wants closed objects."""
    wire = Wire(reply())
    wire.complete()
    schema = json.loads(wire.requests[0].content)["output_config"]["format"]["schema"]
    allowed = {"$defs", "$ref", "type", "properties", "required", "additionalProperties", "items", "anyOf", "enum", "const", "description"}

    def walk(node):
        assert set(node) <= allowed, set(node) - allowed
        if node.get("type") == "object":
            assert node["additionalProperties"] is False and set(node["required"]) == set(node["properties"])
        for child in [*node.get("$defs", {}).values(), *node.get("properties", {}).values(), *node.get("anyOf", [])]:
            walk(child)
        if "items" in node:
            walk(node["items"])

    walk(schema)


def test_responses_parsed_by_the_sdk():
    refusal = Wire(reply("refusal", content=[], stop_details={"type": "refusal", "category": "cyber", "explanation": "x"})).complete()
    assert refusal.status == STATUS_REFUSAL and "cyber" in refusal.detail and refusal.output is None

    served = Wire(reply(
        model="claude-opus-5-5",
        content=[{"type": "fallback", "from": {"model": DEFAULT_MODEL}, "to": {"model": "claude-opus-5-5"}},
                 {"type": "text", "text": json.dumps(OUTPUT)}],
        usage={"iterations": [{"type": "message", "model": DEFAULT_MODEL, "input_tokens": 1, "output_tokens": 0},
                              {"type": "fallback_message", "model": "claude-opus-5-5", "input_tokens": 1, "output_tokens": 1}]},
    )).complete()
    assert served.ok and served.fallback_used and served.model == "claude-opus-5-5"

    wire = Wire(reply("schema_enforcement_failed", content=[]), reply("schema_enforcement_failed", content=[]))
    assert wire.complete().status == STATUS_SCHEMA_FAILED and len(wire.requests) == 2


@pytest.mark.parametrize(
    "response, fragment",
    [
        (error(400, "invalid_request_error"), "30-day data retention"),
        (error(401, "authentication_error"), "ant auth login"),
        (error(402, "billing_error"), "billing problem"),
        (error(403, "permission_error"), "403"),
        (error(404, "not_found_error"), "not available to this account"),
        (error(429, "rate_limit_error", "enforced_spend_limit_reached"), "monthly spend limit"),
    ],
)
def test_errors_that_every_request_would_repeat_stop_the_batch(response, fragment):
    with pytest.raises(ModelFatalError, match=fragment):
        Wire(response).complete()


@pytest.mark.parametrize(
    "response, fragment",
    [
        (error(429, "rate_limit_error"), "429, rate_limit_error"),
        (error(429, "rate_limit_error", "schema_compilation_rate_limit_exceeded"), "429, rate_limit_error"),
        (error(413, "request_too_large"), "API error (413, request_too_large)"),
        (error(500, "api_error"), "server error (500, api_error)"),
        (error(504, "timeout_error"), "server error (504"),
        (error(529, "overloaded_error"), "server error (529, overloaded_error)"),
        (httpx2.ConnectError("refused"), "could not reach the API"),
        (httpx2.ReadTimeout("slow"), "timed out"),
    ],
)
def test_errors_that_fail_one_request(response, fragment):
    result = Wire(response).complete()
    assert result.status == STATUS_ERROR and fragment in result.detail


def test_retries_are_left_to_the_sdk():
    """max_retries is the SDK's own setting. The backend sends nothing on top of it."""
    overloaded = lambda: httpx2.Response(  # noqa: E731
        529, json={"type": "error", "error": {"type": "overloaded_error", "message": "x"}}, headers={"retry-after-ms": "1"}
    )
    wire = Wire(overloaded(), overloaded(), overloaded(), reply(), max_retries=2)
    assert wire.complete().status == STATUS_ERROR and len(wire.requests) == 3
    wire = Wire(overloaded(), reply(), max_retries=2)
    assert wire.complete().ok and len(wire.requests) == 2


@pytest.fixture
def no_credentials(monkeypatch, tmp_path):
    """No credential variables and an empty home directory, so a developer's own sign-in is never touched."""
    for name in list(os.environ):
        if name.startswith("ANTHROPIC_"):
            monkeypatch.delenv(name)
    for name in ("HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(tmp_path))


SIGN_IN = "ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart"


def test_without_a_credential_the_message_says_how_to_sign_in(no_credentials):
    """The zero-argument client that finds nothing fails when the first request is built."""
    request = build_request("CVE-2099-0001", DOCS, load_catalogue(), model=DEFAULT_MODEL, effort="medium", max_tokens=16000)
    with pytest.raises(ModelFatalError) as caught:
        AnthropicBackend().complete(request)
    assert SIGN_IN in str(caught.value)


def test_a_profile_that_does_not_exist_is_reported_the_same_way(no_credentials, monkeypatch):
    """The SDK raises this one in the client's constructor."""
    monkeypatch.setenv("ANTHROPIC_PROFILE", "absent")
    with pytest.raises(ModelFatalError) as caught:
        AnthropicBackend()
    assert "absent" in str(caught.value) and SIGN_IN in str(caught.value)


def test_credentials_that_cannot_be_loaded_are_not_a_traceback():
    class Broken:
        class beta:  # noqa: N801
            class messages:  # noqa: N801
                @staticmethod
                def create(**kwargs):
                    raise anthropic.CredentialsError("the profile file is damaged")

    request = build_request("CVE-2099-0001", DOCS, load_catalogue(), model=DEFAULT_MODEL, effort="medium", max_tokens=16000)
    with pytest.raises(ModelFatalError, match="could not be loaded.*ant auth login"):
        AnthropicBackend(Broken()).complete(request)
